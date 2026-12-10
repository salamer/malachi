use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Weak};
use std::time::Duration;

use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::engine::Engine;
use crate::runtime::{Runtime, allow_peer};
use crate::{Error, ErrorKind, Result, dns, inbound};

#[derive(Clone)]
pub(crate) struct RunScope {
    pub token: CancellationToken,
    pub tasks: TaskTracker,
    pub clients: Arc<Semaphore>,
    pub udp_flows: Arc<Semaphore>,
}

impl RunScope {
    pub fn new() -> Self {
        Self {
            token: CancellationToken::new(),
            tasks: TaskTracker::new(),
            clients: Arc::new(Semaphore::new(1024)),
            udp_flows: Arc::new(Semaphore::new(512)),
        }
    }

    pub async fn stop(self) {
        self.token.cancel();
        self.tasks.close();
        self.tasks.wait().await;
    }
}

struct ListenerTask {
    cancel: CancellationToken,
    task: Option<JoinHandle<()>>,
}

impl Drop for ListenerTask {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

pub(crate) struct Staged {
    desired: Vec<SocketAddr>,
    tcp: Vec<(SocketAddr, TcpListener)>,
    dns_addr: Option<SocketAddr>,
    dns_udp: Option<UdpSocket>,
}

#[derive(Default)]
pub(crate) struct Listeners {
    tcp: HashMap<SocketAddr, ListenerTask>,
    dns_udp: Option<(SocketAddr, ListenerTask)>,
}

impl Listeners {
    pub async fn stage(&self, runtime: &Runtime) -> Result<Staged> {
        let specs = runtime.listener_specs();
        if specs.is_empty() {
            return Err(Error::with_kind(
                ErrorKind::FailedPrecondition,
                "请配置至少一个 HTTP、SOCKS 或混合监听端口",
            ));
        }
        let mut desired: Vec<_> = specs.into_iter().map(|(_, addr)| addr).collect();
        let dns_addr = runtime.dns.enable.then_some(runtime.dns.listen);
        desired.extend(dns_addr);
        let mut tcp = Vec::new();
        for &addr in &desired {
            if !self.tcp.contains_key(&addr) {
                let listener = TcpListener::bind(addr).await.map_err(|err| {
                    Error::with_kind(
                        ErrorKind::BindFailed,
                        format!("绑定 TCP {addr} 失败：{err}"),
                    )
                })?;
                tcp.push((addr, listener));
            }
        }
        let dns_udp = if let Some(addr) = dns_addr
            && self.dns_udp.as_ref().is_none_or(|(old, _)| *old != addr)
        {
            Some(UdpSocket::bind(addr).await.map_err(|err| {
                Error::with_kind(
                    ErrorKind::BindFailed,
                    format!("绑定 DNS UDP {addr} 失败：{err}"),
                )
            })?)
        } else {
            None
        };
        Ok(Staged {
            desired,
            tcp,
            dns_addr,
            dns_udp,
        })
    }

    pub async fn commit(&mut self, staged: Staged, engine: Weak<Engine>, scope: &RunScope) {
        let mut retired = Vec::new();
        self.tcp.retain(|addr, live| {
            if staged.desired.contains(addr) {
                true
            } else {
                retire(live, &mut retired);
                false
            }
        });
        for (addr, listener) in staged.tcp {
            let cancel = scope.token.child_token();
            let task = tokio::spawn(accept_tcp(
                addr,
                listener,
                engine.clone(),
                scope.clone(),
                cancel.clone(),
            ));
            self.tcp.insert(
                addr,
                ListenerTask {
                    cancel,
                    task: Some(task),
                },
            );
        }
        if self.dns_udp.as_ref().map(|(addr, _)| *addr) != staged.dns_addr
            && let Some((_, mut old)) = self.dns_udp.take()
        {
            retire(&mut old, &mut retired);
        }
        if let (Some(addr), Some(socket)) = (staged.dns_addr, staged.dns_udp) {
            let cancel = scope.token.child_token();
            let task = tokio::spawn(serve_dns_udp(
                Arc::new(socket),
                addr,
                engine,
                cancel.clone(),
            ));
            self.dns_udp = Some((
                addr,
                ListenerTask {
                    cancel,
                    task: Some(task),
                },
            ));
        }
        join_retired(retired).await;
    }

    pub async fn stop(&mut self) {
        let mut retired = Vec::new();
        for (_, mut live) in self.tcp.drain() {
            retire(&mut live, &mut retired);
        }
        if let Some((_, mut live)) = self.dns_udp.take() {
            retire(&mut live, &mut retired);
        }
        join_retired(retired).await;
    }
}

fn retire(live: &mut ListenerTask, retired: &mut Vec<JoinHandle<()>>) {
    live.cancel.cancel();
    if let Some(task) = live.task.take() {
        retired.push(task);
    }
}

async fn join_retired(retired: Vec<JoinHandle<()>>) {
    for task in retired {
        let _ = task.await;
    }
}

async fn accept_tcp(
    addr: SocketAddr,
    listener: TcpListener,
    engine: Weak<Engine>,
    scope: RunScope,
    cancel: CancellationToken,
) {
    loop {
        let accepted = tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            result = listener.accept() => result,
        };
        let (socket, peer) = match accepted {
            Ok(pair) => pair,
            Err(_) => {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = tokio::time::sleep(Duration::from_millis(100)) => continue,
                }
            }
        };
        let Some(engine) = engine.upgrade() else {
            break;
        };
        let Some(active) = engine.active() else {
            continue;
        };
        let runtime = &active.config.runtime;
        if !allow_peer(runtime, peer.ip()) {
            continue;
        }
        let Ok(slot) = scope.clients.clone().try_acquire_owned() else {
            continue;
        };
        let _ = socket.set_nodelay(true);
        if runtime.dns.enable && runtime.dns.listen == addr {
            let dns = active.config.dns.clone();
            let token = cancel.clone();
            scope.tasks.spawn(async move {
                let _slot = slot;
                tokio::select! {
                    biased;
                    _ = token.cancelled() => {},
                    _ = dns::serve_tcp_stream(socket, dns) => {},
                }
            });
        } else if let Some((kind, _)) = runtime
            .listener_specs()
            .into_iter()
            .find(|(_, bound)| *bound == addr)
        {
            let run = scope.clone();
            scope.tasks.spawn(async move {
                let token = run.token.clone();
                let client = inbound::Client {
                    engine,
                    active,
                    run,
                    port: addr.port(),
                    permit: Arc::new(slot),
                };
                tokio::select! {
                    biased;
                    _ = token.cancelled() => {},
                    _ = inbound::handle(kind, socket, client) => {}
                }
            });
        }
    }
}

async fn serve_dns_udp(
    socket: Arc<UdpSocket>,
    addr: SocketAddr,
    engine: Weak<Engine>,
    cancel: CancellationToken,
) {
    let mut buf = [0u8; 4096];
    let mut work = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            result = work.join_next(), if !work.is_empty() => { let _ = result; }
            result = socket.recv_from(&mut buf) => {
                let Ok((len, peer)) = result else { break };
                if work.len() >= 64 { continue; }
                let Some(engine) = engine.upgrade() else { break };
                let Some(active) = engine.active() else { continue };
                let runtime = &active.config.runtime;
                if !runtime.dns.enable || runtime.dns.listen != addr || !allow_peer(runtime, peer.ip()) { continue; }
                let dns = active.config.dns.clone();
                let query = buf[..len].to_vec();
                let socket = socket.clone();
                work.spawn(async move {
                    if let Ok(response) = dns.answer_query(&query, true).await {
                        let _ = socket.send_to(&response, peer).await;
                    }
                });
            }
        }
    }
    work.shutdown().await;
}
