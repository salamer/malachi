use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use parking_lot::Mutex;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{broadcast, mpsc};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use crate::addr::{Host, Network, Target};
use crate::config::{self, ListenOverride, LogLevel, Mode};
use crate::dns::{self, DnsEngine};
use crate::httputil::{read_http_response, split_host_path};
use crate::inbound;
use crate::monitor::{now_ms, Monitor, TrafficHandle};
use crate::rules::Meta;
use crate::runtime::{self, chain_for, ListenerKind, Runtime};
use crate::snapshot::{ConnectionSnap, CoreEvent, DelaySnap, ListenSnap, Snapshot};
use crate::system_proxy::SystemProxy;
use crate::tlsutil::{self, client_config, server_name};
use crate::{bail, Error, Result, VERSION};

pub struct TcpSession {
    pub remote: Option<crate::outbound::Conn>,
    pub traffic: TrafficHandle,
    pub cancel: CancellationToken,
    _guard: ConnGuard,
}

struct ConnGuard {
    id: u64,
    monitor: Arc<Monitor>,
    cancels: Arc<Mutex<HashMap<u64, CancellationToken>>>,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.cancels.lock().remove(&self.id);
        self.monitor.close(self.id);
    }
}

pub struct UdpHub {
    pipes: HashMap<String, mpsc::Sender<(Target, Vec<u8>)>>,
    incoming: mpsc::Receiver<(Target, Vec<u8>)>,
    incoming_tx: mpsc::Sender<(Target, Vec<u8>)>,
    guards: Vec<ConnGuard>,
}

impl UdpHub {
    pub fn new() -> Self {
        let (incoming_tx, incoming) = mpsc::channel(128);
        Self {
            pipes: HashMap::new(),
            incoming,
            incoming_tx,
            guards: Vec::new(),
        }
    }

    pub async fn recv(&mut self) -> Option<(Target, Vec<u8>)> {
        self.incoming.recv().await
    }

    pub fn close(mut self) {
        self.pipes.clear();
        self.guards.clear();
    }
}

struct LiveListener {
    kind: ListenerKind,
    addr: SocketAddr,
    cancel: CancellationToken,
}

pub struct Engine {
    runtime: ArcSwap<Option<Arc<Runtime>>>,
    dns: Mutex<Arc<DnsEngine>>,
    mode_override: Mutex<Option<Mode>>,
    saved: Mutex<HashMap<String, String>>,
    delays: Mutex<HashMap<String, (Option<u32>, String)>>,
    monitor: Arc<Monitor>,
    events: broadcast::Sender<CoreEvent>,
    running: AtomicBool,
    profile: Mutex<String>,
    yaml: Mutex<String>,
    listen_override: Mutex<Option<ListenOverride>>,
    system: Mutex<SystemProxy>,
    listeners: Mutex<Vec<LiveListener>>,
    dns_cancel: Mutex<Option<(String, CancellationToken)>>,
    conn_token: Mutex<CancellationToken>,
    bg_token: Mutex<CancellationToken>,
    cancels: Arc<Mutex<HashMap<u64, CancellationToken>>>,
    bound: Mutex<ListenSnap>,
}

impl Engine {
    pub fn new(data_dir: PathBuf) -> Arc<Self> {
        let _ = std::fs::create_dir_all(&data_dir);
        let (events, _) = broadcast::channel(1024);
        let monitor = Arc::new(Monitor::new(events.clone()));
        let dns = Arc::new(DnsEngine::new(
            dns::DnsPlan::from_config(&crate::config::DnsConfig::default(), &HashMap::new())
                .expect("default dns"),
        ));
        let mut system = SystemProxy::new(data_dir.clone());
        if let Err(err) = system.recover_if_needed() {
            monitor.log(LogLevel::Warning, format!("恢复系统代理失败：{err}"));
        }
        let engine = Arc::new(Self {
            runtime: ArcSwap::new(Arc::new(None)),
            dns: Mutex::new(dns),
            mode_override: Mutex::new(None),
            saved: Mutex::new(HashMap::new()),
            delays: Mutex::new(HashMap::new()),
            monitor: monitor.clone(),
            events,
            running: AtomicBool::new(false),
            profile: Mutex::new(String::new()),
            yaml: Mutex::new(String::new()),
            listen_override: Mutex::new(None),
            system: Mutex::new(system),
            listeners: Mutex::new(Vec::new()),
            dns_cancel: Mutex::new(None),
            conn_token: Mutex::new(CancellationToken::new()),
            bg_token: Mutex::new(CancellationToken::new()),
            cancels: Arc::new(Mutex::new(HashMap::new())),
            bound: Mutex::new(ListenSnap::default()),
        });
        let ticker = engine.clone();
        tokio::spawn(async move { ticker.run_ticker().await });
        engine.monitor.log(LogLevel::Info, "Malachi 内核已就绪");
        engine
    }

    pub fn subscribe(&self) -> broadcast::Receiver<CoreEvent> {
        self.events.subscribe()
    }

    pub fn log_warn(&self, message: impl Into<String>) {
        self.monitor.log(LogLevel::Warning, message);
    }

    pub fn runtime_arc(&self) -> Result<Arc<Runtime>> {
        self.loaded()
            .ok_or_else(|| Error::new("尚未加载配置"))
    }

    fn loaded(&self) -> Option<Arc<Runtime>> {
        self.runtime.load().as_ref().as_ref().cloned()
    }

    pub fn meta(&self, peer: SocketAddr, inbound_port: u16, network: Network, target: Target) -> Meta {
        let target = self.restore_fake_ip(target);
        Meta {
            network,
            source_ip: peer.ip(),
            source_port: peer.port(),
            inbound_port,
            target,
        }
    }

    fn restore_fake_ip(&self, mut target: Target) -> Target {
        if let Host::Ip(ip) = &target.host {
            if let Some(domain) = self.dns.lock().fake_domain(*ip) {
                target.host = Host::Domain(domain);
            }
        }
        target
    }

    pub async fn validate(&self, yaml: &str) -> Result<String> {
        let config = config::parse_config(yaml)?;
        let _ = Runtime::compile(&config, &self.saved.lock())?;
        Ok(format!(
            "配置有效：{} 个节点，{} 个策略组，{} 条规则",
            config.proxies.len(),
            config.groups.len(),
            config.rules.len()
        ))
    }

    pub async fn apply(
        self: &Arc<Self>,
        yaml: &str,
        profile: &str,
        listen: Option<ListenOverride>,
    ) -> Result<Snapshot> {
        let mut config = config::parse_config(yaml)?;
        if let Some(listen) = &listen {
            config::apply_listen_override(&mut config, listen);
        }
        let runtime = Arc::new(Runtime::compile(&config, &self.saved.lock())?);
        let previous = self.runtime.load_full();
        self.runtime.store(Arc::new(Some(runtime.clone())));
        if self.running.load(Ordering::Relaxed) {
            if let Err(err) = self.rebind(&runtime).await {
                self.runtime.store(previous);
                return Err(err);
            }
        }
        self.dns.lock().update(runtime.dns.clone());
        *self.yaml.lock() = yaml.to_string();
        *self.profile.lock() = profile.to_string();
        *self.listen_override.lock() = listen;
        self.monitor.set_level(runtime.log_level);
        if self.running.load(Ordering::Relaxed) {
            self.restart_background(&runtime);
        }
        self.monitor.log(
            LogLevel::Info,
            format!(
                "已加载配置 {}：{} 个节点，{} 条规则",
                if profile.is_empty() { "未命名" } else { profile },
                runtime.proxy_order.len(),
                runtime.rules.len()
            ),
        );
        for warning in &runtime.warnings {
            self.monitor.log(LogLevel::Info, warning.clone());
        }
        Ok(self.snapshot())
    }

    pub async fn start(self: &Arc<Self>) -> Result<Snapshot> {
        let runtime = self.runtime_arc()?;
        if runtime.http_port.is_none() && runtime.socks_port.is_none() && runtime.mixed_port.is_none()
        {
            bail!("没有监听端口。请设置 HTTP、SOCKS 或混合端口");
        }
        if self.running.load(Ordering::Relaxed) {
            return Ok(self.snapshot());
        }
        self.rebind(&runtime).await?;
        self.running.store(true, Ordering::Relaxed);
        self.restart_background(&runtime);
        self.monitor.log(LogLevel::Info, "代理已启动");
        let _ = self.events.send(CoreEvent::Snapshot(self.snapshot()));
        Ok(self.snapshot())
    }

    pub async fn stop(&self) -> Result<Snapshot> {
        self.running.store(false, Ordering::Relaxed);
        self.bg_token.lock().cancel();
        *self.bg_token.lock() = CancellationToken::new();
        self.conn_token.lock().cancel();
        *self.conn_token.lock() = CancellationToken::new();
        for listener in self.listeners.lock().drain(..) {
            listener.cancel.cancel();
        }
        if let Some((_, cancel)) = self.dns_cancel.lock().take() {
            cancel.cancel();
        }
        if self.system.lock().active() {
            if let Err(err) = self.system.lock().disable() {
                self.monitor.log(LogLevel::Warning, format!("恢复系统代理失败：{err}"));
            }
        }
        self.monitor.log(LogLevel::Info, "代理已停止");
        Ok(self.snapshot())
    }

    pub async fn set_mode(&self, mode: &str) -> Result<Snapshot> {
        let mode = Mode::parse(mode)?;
        *self.mode_override.lock() = Some(mode);
        self.monitor.log(LogLevel::Info, format!("出站模式切换为 {}", mode.as_str()));
        Ok(self.snapshot())
    }

    pub async fn select(&self, group: &str, proxy: &str) -> Result<Snapshot> {
        let runtime = self.runtime_arc()?;
        runtime.select(group, proxy)?;
        self.saved.lock().insert(group.to_string(), proxy.to_string());
        self.monitor
            .log(LogLevel::Info, format!("策略组 {group} 选择 {proxy}"));
        Ok(self.snapshot())
    }

    pub async fn close_connection(&self, id: u64) -> Result<Snapshot> {
        if let Some(token) = self.cancels.lock().get(&id).cloned() {
            token.cancel();
            self.monitor.log(LogLevel::Info, format!("已关闭连接 {id}"));
        } else {
            bail!("连接 {id} 不存在或已经结束");
        }
        Ok(self.snapshot())
    }

    pub async fn set_log_level(&self, level: &str) -> Result<Snapshot> {
        self.monitor.set_level(LogLevel::parse(level)?);
        Ok(self.snapshot())
    }

    pub async fn set_system_proxy(&self, enabled: bool) -> Result<Snapshot> {
        if enabled {
            if !self.running.load(Ordering::Relaxed) {
                bail!("请先启动代理，再开启系统代理");
            }
            let listen = self.bound.lock().clone();
            let http = nonzero(listen.mixed_port)
                .or_else(|| nonzero(listen.http_port))
                .or_else(|| nonzero(listen.socks_port))
                .ok_or_else(|| Error::new("没有可用于系统代理的端口"))?;
            let socks = nonzero(listen.mixed_port)
                .or_else(|| nonzero(listen.socks_port))
                .or_else(|| nonzero(listen.http_port))
                .unwrap_or(http);
            self.system.lock().enable("127.0.0.1", http, socks)?;
            self.monitor.log(
                LogLevel::Info,
                format!("已开启系统代理，HTTP {http}，SOCKS {socks}"),
            );
        } else {
            self.system.lock().disable()?;
            self.monitor.log(LogLevel::Info, "已恢复系统代理");
        }
        Ok(self.snapshot())
    }

    pub async fn fetch_subscription(&self, url: &str, user_agent: &str) -> Result<String> {
        if !url.to_ascii_lowercase().starts_with("https://") {
            bail!("订阅只接受 HTTPS 地址");
        }
        let ua = if user_agent.is_empty() {
            "Malachi/0.1.0"
        } else {
            user_agent
        };
        let bytes = timeout(Duration::from_secs(20), https_get(url, ua))
            .await
            .map_err(|_| Error::new("下载订阅超时"))??;
        if bytes.len() > 8 * 1024 * 1024 {
            bail!("订阅内容超过 8MB");
        }
        config::decode_subscription(&bytes)
    }

    pub async fn test_delay(
        &self,
        name: &str,
        url: &str,
        timeout_ms: u32,
    ) -> Result<(Snapshot, Vec<DelaySnap>)> {
        let runtime = self.runtime_arc()?;
        let names = if name.is_empty() {
            runtime.proxy_order.clone()
        } else if let Some(group) = runtime.groups.get(name) {
            group.config.proxies.clone()
        } else if runtime.proxies.contains_key(name) || name == "DIRECT" {
            vec![name.to_string()]
        } else {
            bail!("没有名为 {name} 的节点或策略组");
        };
        let url = if url.is_empty() {
            "http://www.gstatic.com/generate_204"
        } else {
            url
        };
        let timeout_ms = if timeout_ms == 0 { 5000 } else { timeout_ms };
        let mut samples = Vec::new();
        for item in names {
            if item == "REJECT" {
                continue;
            }
            let sample = self.probe(&runtime, &item, url, timeout_ms, &[]).await;
            samples.push(sample);
        }
        self.refresh_winners(&runtime);
        Ok((self.snapshot(), samples))
    }

    pub async fn open_tcp(&self, meta: Meta) -> Result<TcpSession> {
        let runtime = self.runtime_arc()?;
        let dns = self.dns.lock().clone();
        let decision = runtime::choose(&runtime, &dns, self.mode(), &meta).await;
        let chain = chain_for(&runtime, &decision.proxy);
        let snap = ConnectionSnap {
            id: 0,
            network: meta.network.as_str().into(),
            source: format!("{}:{}", meta.source_ip, meta.source_port),
            destination: meta.target.display(),
            host: meta.target.host_display(),
            rule: decision.rule.clone(),
            proxy: decision.proxy.clone(),
            chain: chain.clone(),
            upload: 0,
            download: 0,
            start_unix_ms: now_ms(),
            end_unix_ms: 0,
            active: true,
        };
        let (id, traffic) = self.monitor.open(snap);
        let cancel = self.conn_token.lock().child_token();
        self.cancels.lock().insert(id, cancel.clone());
        let remote = if decision.proxy == "REJECT" || matches_reject(&runtime, &decision.proxy) {
            None
        } else {
            let dns = self.dns.lock().clone();
            let mut stack = Vec::new();
            match runtime::dial_tcp(&runtime, &dns, &decision.proxy, &meta.target, &mut stack).await {
                Ok(conn) => Some(conn),
                Err(err) => {
                    self.monitor
                        .log(LogLevel::Warning, format!("{} 连接失败：{err}", meta.target.display()));
                    self.monitor.close(id);
                    self.cancels.lock().remove(&id);
                    return Err(err);
                }
            }
        };
        if remote.is_none() {
            self.monitor
                .log(LogLevel::Info, format!("拒绝 {}，规则 {}", meta.target.display(), decision.rule));
        } else {
            self.monitor.log(
                LogLevel::Info,
                format!(
                    "{} {} → {}，规则 {}，经由 {}",
                    meta.network.as_str(),
                    meta.target.display(),
                    chain,
                    decision.rule,
                    decision.proxy
                ),
            );
        }
        Ok(TcpSession {
            remote,
            traffic,
            cancel,
            _guard: ConnGuard {
                id,
                monitor: self.monitor.clone(),
                cancels: self.cancels.clone(),
            },
        })
    }

    pub async fn udp_send(&self, hub: &mut UdpHub, meta: Meta, payload: &[u8]) -> Result<()> {
        let runtime = self.runtime_arc()?;
        let dns = self.dns.lock().clone();
        let decision = runtime::choose(&runtime, &dns, self.mode(), &meta).await;
        if decision.proxy == "REJECT" || matches_reject(&runtime, &decision.proxy) {
            bail!("UDP 被规则拒绝");
        }
        if !hub.pipes.contains_key(&decision.proxy) {
            let dns = self.dns.lock().clone();
            let mut stack = Vec::new();
            let transport =
                runtime::dial_udp(&runtime, &dns, &decision.proxy, &mut stack).await?;
            let chain = chain_for(&runtime, &decision.proxy);
            let (id, traffic) = self.monitor.open(ConnectionSnap {
                id: 0,
                network: "udp".into(),
                source: format!("{}:{}", meta.source_ip, meta.source_port),
                destination: meta.target.display(),
                host: meta.target.host_display(),
                rule: decision.rule.clone(),
                proxy: decision.proxy.clone(),
                chain,
                upload: 0,
                download: 0,
                start_unix_ms: now_ms(),
                end_unix_ms: 0,
                active: true,
            });
            let cancel = self.conn_token.lock().child_token();
            self.cancels.lock().insert(id, cancel.clone());
            let (tx, mut rx) = mpsc::channel::<(Target, Vec<u8>)>(64);
            let incoming = hub.incoming_tx.clone();
            let traffic_task = traffic.clone_counts();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        outgoing = rx.recv() => {
                            let Some((target, bytes)) = outgoing else { break };
                            traffic_task.add_upload(bytes.len() as u64);
                            if transport.send_to(&target, &bytes).await.is_err() {
                                break;
                            }
                        }
                        incoming_packet = transport.recv_from() => {
                            match incoming_packet {
                                Ok((target, bytes)) => {
                                    traffic_task.add_download(bytes.len() as u64);
                                    if incoming.send((target, bytes)).await.is_err() {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                    }
                }
            });
            hub.pipes.insert(decision.proxy.clone(), tx);
            hub.guards.push(ConnGuard {
                id,
                monitor: self.monitor.clone(),
                cancels: self.cancels.clone(),
            });
            let _ = traffic;
        }
        let tx = hub.pipes.get(&decision.proxy).expect("udp pipe");
        tx.send((meta.target, payload.to_vec()))
            .await
            .map_err(|_| Error::new("UDP 通道已关闭"))?;
        Ok(())
    }

    pub fn snapshot(&self) -> Snapshot {
        let runtime = self.loaded();
        let mode = self.mode_name();
        let delays = self.delays.lock().clone();
        let (proxies, groups, rules, warnings, has_config) = if let Some(runtime) = runtime.as_ref() {
            (
                runtime.proxy_snaps(&delays),
                runtime.group_snaps(),
                runtime.rule_snaps(),
                runtime.warnings.clone(),
                true,
            )
        } else {
            (Vec::new(), Vec::new(), Vec::new(), Vec::new(), false)
        };
        Snapshot {
            running: self.running.load(Ordering::Relaxed),
            mode,
            profile_name: self.profile.lock().clone(),
            system_proxy: self.system.lock().active(),
            traffic: self.monitor.traffic(),
            proxies,
            groups,
            rules,
            connections: self.monitor.connections(),
            logs: self.monitor.logs(),
            listen: self.bound.lock().clone(),
            has_config,
            warnings,
            version: VERSION.into(),
        }
    }

    fn mode(&self) -> Mode {
        if let Some(mode) = *self.mode_override.lock() {
            return mode;
        }
        self.loaded()
            .map(|runtime| runtime.config_mode)
            .unwrap_or(Mode::Rule)
    }

    fn mode_name(&self) -> String {
        self.mode().as_str().to_string()
    }

    async fn rebind(self: &Arc<Self>, runtime: &Runtime) -> Result<()> {
        let desired = runtime.listener_specs();
        if desired.is_empty() {
            bail!("没有监听端口");
        }
        let existing = self.listeners.lock().clone_keys();
        let mut fresh = Vec::new();
        for (kind, addr) in &desired {
            if existing.iter().any(|(k, a)| k == kind && a == addr) {
                continue;
            }
            match TcpListener::bind(*addr).await {
                Ok(listener) => fresh.push((*kind, listener)),
                Err(err) => {
                    bail!("绑定 {} {} 失败：{err}。原配置保持不变", kind.as_str(), addr);
                }
            }
        }
        let dns_key = if runtime.dns.enable {
            Some(runtime.dns.listen_label())
        } else {
            None
        };
        let mut dns_socket = None;
        let mut dns_tcp = None;
        if let Some(label) = &dns_key {
            let current = self.dns_cancel.lock().as_ref().map(|(key, _)| key.clone());
            if current.as_deref() != Some(label.as_str()) {
                let addr = format!("{}:{}", runtime.dns.listen_host, runtime.dns.listen_port);
                match UdpSocket::bind(&addr).await {
                    Ok(socket) => dns_socket = Some(socket),
                    Err(err) => bail!("绑定 DNS {addr} 失败：{err}。原配置保持不变"),
                }
                match TcpListener::bind(&addr).await {
                    Ok(listener) => dns_tcp = Some(listener),
                    Err(err) => bail!("绑定 DNS TCP {addr} 失败：{err}。原配置保持不变"),
                }
            }
        }
        let engine = self.clone();
        for (kind, listener) in fresh {
            let addr = listener.local_addr()?;
            let cancel = CancellationToken::new();
            let task_cancel = cancel.clone();
            let task_engine = engine.clone();
            tokio::spawn(async move {
                loop {
                    let accepted = tokio::select! {
                        _ = task_cancel.cancelled() => break,
                        result = listener.accept() => result,
                    };
                    let Ok((socket, _)) = accepted else { break };
                    let port = addr.port();
                    let engine = task_engine.clone();
                    tokio::spawn(inbound::handle(kind, socket, engine, port));
                }
            });
            self.listeners.lock().push(LiveListener { kind, addr, cancel });
        }
        let desired_set = desired.clone();
        let mut listeners = self.listeners.lock();
        listeners.retain(|listener| {
            let keep = desired_set
                .iter()
                .any(|(kind, addr)| *kind == listener.kind && *addr == listener.addr);
            if !keep {
                listener.cancel.cancel();
            }
            keep
        });
        drop(listeners);
        if dns_key.is_none() {
            if let Some((_, cancel)) = self.dns_cancel.lock().take() {
                cancel.cancel();
            }
        } else if let (Some(socket), Some(tcp)) = (dns_socket, dns_tcp) {
            if let Some((_, cancel)) = self.dns_cancel.lock().take() {
                cancel.cancel();
            }
            let cancel = CancellationToken::new();
            let dns = self.dns.lock().clone();
            let udp_cancel = cancel.clone();
            tokio::spawn(async move {
                dns::serve_udp(Arc::new(socket), dns, udp_cancel).await;
            });
            let dns = self.dns.lock().clone();
            let tcp_cancel = cancel.clone();
            tokio::spawn(async move {
                dns::serve_tcp(tcp, dns, tcp_cancel).await;
            });
            *self.dns_cancel.lock() = Some((dns_key.unwrap(), cancel));
        }
        let mut bound = ListenSnap {
            http_port: runtime.http_port.unwrap_or(0) as u32,
            socks_port: runtime.socks_port.unwrap_or(0) as u32,
            mixed_port: runtime.mixed_port.unwrap_or(0) as u32,
            allow_lan: runtime.allow_lan,
            bind: runtime.bind.to_string(),
            dns_enabled: runtime.dns.enable,
            dns_listen: if runtime.dns.enable {
                runtime.dns.listen_label()
            } else {
                String::new()
            },
        };
        for listener in self.listeners.lock().iter() {
            let port = listener.addr.port() as u32;
            match listener.kind {
                ListenerKind::Http => bound.http_port = port,
                ListenerKind::Socks => bound.socks_port = port,
                ListenerKind::Mixed => bound.mixed_port = port,
            }
            bound.bind = listener.addr.ip().to_string();
        }
        *self.bound.lock() = bound;
        self.running.store(true, Ordering::Relaxed);
        Ok(())
    }

    fn restart_background(self: &Arc<Self>, runtime: &Arc<Runtime>) {
        self.bg_token.lock().cancel();
        let token = CancellationToken::new();
        *self.bg_token.lock() = token.clone();
        for name in &runtime.group_order {
            let Some(group) = runtime.groups.get(name) else {
                continue;
            };
            if !matches!(
                group.config.kind,
                crate::config::GroupKind::UrlTest | crate::config::GroupKind::Fallback
            ) {
                continue;
            }
            let engine = self.clone();
            let runtime = runtime.clone();
            let group_name = name.clone();
            let cancel = token.clone();
            tokio::spawn(async move {
                engine.group_loop(runtime, group_name, cancel).await;
            });
        }
    }

    async fn group_loop(self: Arc<Self>, runtime: Arc<Runtime>, name: String, cancel: CancellationToken) {
        loop {
            let (lazy, used, interval, url, timeout_ms, expected) = {
                let Some(group) = runtime.groups.get(&name) else {
                    return;
                };
                (
                    group.config.lazy,
                    group.used.load(Ordering::Relaxed),
                    group.config.interval.max(Duration::from_secs(1)),
                    group.config.url.clone(),
                    group.config.timeout.as_millis() as u32,
                    group.config.expected_status.clone(),
                )
            };
            if lazy && !used {
                tokio::select! {
                    _ = cancel.cancelled() => return,
                    _ = tokio::time::sleep(Duration::from_millis(300)) => continue,
                }
            }
            let members = runtime
                .groups
                .get(&name)
                .map(|group| group.config.proxies.clone())
                .unwrap_or_default();
            for member in members {
                if member == "REJECT" {
                    continue;
                }
                let _ = self.probe(&runtime, &member, &url, timeout_ms.max(1000), &expected).await;
            }
            self.refresh_winners(&runtime);
            tokio::select! {
                _ = cancel.cancelled() => return,
                _ = tokio::time::sleep(interval) => {}
            }
        }
    }

    async fn probe(
        &self,
        runtime: &Runtime,
        name: &str,
        url: &str,
        timeout_ms: u32,
        expected: &[u16],
    ) -> DelaySnap {
        let dns = self.dns.lock().clone();
        let result = timeout(
            Duration::from_millis(timeout_ms as u64),
            probe_once(runtime, &dns, name, url, expected),
        )
        .await;
        let sample = match result {
            Ok(Ok(ms)) => DelaySnap {
                name: name.into(),
                delay_ms: ms,
                ok: true,
                error: String::new(),
            },
            Ok(Err(err)) => DelaySnap {
                name: name.into(),
                delay_ms: 0,
                ok: false,
                error: err.message,
            },
            Err(_) => DelaySnap {
                name: name.into(),
                delay_ms: 0,
                ok: false,
                error: "超时".into(),
            },
        };
        self.delays.lock().insert(
            name.to_string(),
            (
                sample.ok.then_some(sample.delay_ms),
                sample.error.clone(),
            ),
        );
        let _ = self.events.send(CoreEvent::Delay(sample.clone()));
        sample
    }

    fn refresh_winners(&self, runtime: &Runtime) {
        let delays = self.delays.lock().clone();
        for group in runtime.groups.values() {
            if group.config.kind == crate::config::GroupKind::UrlTest {
                let mut best: Option<(String, u32)> = None;
                for member in &group.config.proxies {
                    if let Some((Some(ms), _)) = delays.get(member) {
                        if best.as_ref().map(|(_, cur)| *ms < *cur).unwrap_or(true) {
                            best = Some((member.clone(), *ms));
                        }
                    }
                }
                if let Some((name, ms)) = best {
                    let current = group.winner.lock().clone();
                    let keep = delays.get(&current).and_then(|(ms, _)| *ms).map(|current_ms| {
                        current_ms <= ms.saturating_add(group.config.tolerance as u32)
                    });
                    if current.is_empty() || !keep.unwrap_or(false) {
                        *group.winner.lock() = name;
                    }
                }
            } else if group.config.kind == crate::config::GroupKind::Fallback {
                let current = group.winner.lock().clone();
                let current_ok = delays.get(&current).and_then(|(ms, _)| *ms).is_some();
                if !current_ok {
                    for member in &group.config.proxies {
                        if delays.get(member).and_then(|(ms, _)| *ms).is_some() {
                            *group.winner.lock() = member.clone();
                            break;
                        }
                    }
                }
            }
        }
    }

    async fn run_ticker(self: Arc<Self>) {
        let mut last = self.monitor.totals();
        let mut last_at = Instant::now();
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let now = self.monitor.totals();
            let elapsed = last_at.elapsed().as_secs_f64().max(0.2);
            let up = ((now.0.saturating_sub(last.0)) as f64 / elapsed) as u64;
            let down = ((now.1.saturating_sub(last.1)) as f64 / elapsed) as u64;
            self.monitor.note_speed(up, down);
            last = now;
            last_at = Instant::now();
            let _ = self.events.send(CoreEvent::Snapshot(self.snapshot()));
        }
    }
}

async fn probe_once(
    runtime: &Runtime,
    dns: &Arc<DnsEngine>,
    name: &str,
    url: &str,
    expected: &[u16],
) -> Result<u32> {
    let (host, port, path) = split_host_path(url)?;
    let target = Target::new(Host::parse(&host), port);
    let started = Instant::now();
    let mut stack = Vec::new();
    let mut conn = runtime::dial_tcp(runtime, dns, name, &target, &mut stack).await?;
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Malachi\r\nConnection: close\r\n\r\n"
    );
    conn.write_all(request.as_bytes()).await?;
    let response = read_http_response(&mut conn, false).await?;
    if !expected.is_empty() && !expected.contains(&response.status) {
        bail!("HTTP {}", response.status);
    }
    if expected.is_empty() && !(200..400).contains(&response.status) {
        bail!("HTTP {}", response.status);
    }
    Ok(started.elapsed().as_millis().min(u128::from(u32::MAX)) as u32)
}

fn matches_reject(runtime: &Runtime, name: &str) -> bool {
    if name == "REJECT" {
        return true;
    }
    if let Some(group) = runtime.groups.get(name) {
        if group.config.kind == crate::config::GroupKind::Select {
            return group.selected.lock().as_str() == "REJECT";
        }
    }
    false
}

fn nonzero(port: u32) -> Option<u16> {
    if port == 0 {
        None
    } else {
        Some(port as u16)
    }
}

async fn https_get(url: &str, ua: &str) -> Result<Vec<u8>> {
    let mut current = url.to_string();
    for _ in 0..4 {
        let parsed = url::Url::parse(&current).map_err(|err| Error::new(err.to_string()))?;
        if parsed.scheme() != "https" {
            bail!("订阅跳转到了非 HTTPS 地址");
        }
        let host = parsed.host_str().unwrap_or("").to_string();
        let port = parsed.port().unwrap_or(443);
        let mut path = parsed.path().to_string();
        if path.is_empty() {
            path = "/".into();
        }
        if let Some(query) = parsed.query() {
            path.push('?');
            path.push_str(query);
        }
        let addr = tlsutil::resolve_socket(&host, port, false).await?;
        let tcp = tokio::net::TcpStream::connect(addr).await?;
        let connector = tokio_rustls::TlsConnector::from(client_config(false, &[])?);
        let mut tls = connector
            .connect(server_name(&host)?, tcp)
            .await
            .map_err(|err| Error::new(format!("订阅 TLS 失败：{err}")))?;
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {ua}\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        );
        use tokio::io::AsyncWriteExt;
        tls.write_all(request.as_bytes()).await?;
        let response = read_http_response(&mut tls, true).await?;
        if matches!(response.status, 301 | 302 | 303 | 307 | 308) {
            let location = response
                .headers
                .iter()
                .find(|(name, _)| name == "location")
                .map(|(_, value)| value.clone())
                .ok_or_else(|| Error::new("订阅重定向缺少 Location"))?;
            current = parsed
                .join(&location)
                .map_err(|_| Error::new("无法解析订阅重定向"))?
                .to_string();
            continue;
        }
        if !(200..300).contains(&response.status) {
            bail!("订阅服务器返回 HTTP {}", response.status);
        }
        return Ok(response.body);
    }
    bail!("订阅重定向次数过多")
}

trait ListenerKeys {
    fn clone_keys(&self) -> Vec<(ListenerKind, SocketAddr)>;
}

impl ListenerKeys for Vec<LiveListener> {
    fn clone_keys(&self) -> Vec<(ListenerKind, SocketAddr)> {
        self.iter().map(|item| (item.kind, item.addr)).collect()
    }
}

impl TrafficHandle {
    fn clone_counts(&self) -> TrafficHandle {
        TrafficHandle {
            upload: self.upload.clone(),
            download: self.download.clone(),
            global_up: self.global_up.clone(),
            global_down: self.global_down.clone(),
        }
    }
}
