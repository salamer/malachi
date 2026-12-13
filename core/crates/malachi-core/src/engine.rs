use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use arc_swap::{ArcSwap, ArcSwapOption};
use parking_lot::Mutex;
use tokio::sync::{broadcast, mpsc};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::addr::{Host, Network, Target};
use crate::config::{self, GroupKind, ListenOverride, LogLevel, Mode};
use crate::dns::{DnsEngine, FakeRegistry};
use crate::listeners::{Listeners, RunScope};
use crate::monitor::{Monitor, TrafficHandle};
use crate::outbound::{Conn, UdpTransport};
use crate::probes::Probes;
use crate::rules::Meta;
use crate::runtime::{self, Runtime};
use crate::snapshot::{ConnectionSnap, CoreEvent, ListenSnap, StateSnap};
use crate::system_proxy::{ProxyTarget, SystemProxy};
use crate::{Error, ErrorKind, Result};

const SETUP_TIMEOUT: Duration = Duration::from_secs(20);
const UDP_IDLE: Duration = Duration::from_secs(60);
const MAX_ASSOCIATION_FLOWS: usize = 16;
const DEFAULT_PORT: u16 = 7890;

pub(crate) struct Generation {
    pub id: u64,
    pub profile: String,
    pub runtime: Runtime,
    pub dns: Arc<DnsEngine>,
    pub probes: Probes,
}

pub(crate) struct Active {
    pub config: Arc<Generation>,
    pub mode: Mode,
}

struct Control {
    run: Option<RunScope>,
    listeners: Listeners,
    system: SystemProxy,
    background: CancellationToken,
}

impl Drop for Control {
    fn drop(&mut self) {
        self.background.cancel();
        if let Some(run) = &self.run {
            run.token.cancel();
        }
    }
}

pub struct Engine {
    data_dir: PathBuf,
    active: ArcSwapOption<Active>,
    state: ArcSwap<StateSnap>,
    control: tokio::sync::Mutex<Control>,
    fake: Arc<FakeRegistry>,
    monitor: Arc<Monitor>,
    pub(crate) events: broadcast::Sender<CoreEvent>,
    pub(crate) probe_slots: Arc<tokio::sync::Semaphore>,
    cancels: Arc<Mutex<HashMap<u64, CancellationToken>>>,
}

fn selections(runtime: &Runtime) -> HashMap<String, String> {
    runtime
        .groups
        .iter()
        .filter(|(_, g)| g.config.kind == GroupKind::Select)
        .map(|(name, g)| (name.clone(), g.selected.lock().clone()))
        .collect()
}

impl Engine {
    fn selection_path(&self, profile: &str) -> PathBuf {
        use sha2::{Digest, Sha256};
        let key = hex::encode(Sha256::digest(profile.as_bytes()));
        self.data_dir.join("selections").join(format!("{key}.json"))
    }

    async fn load_selections(&self, profile: &str) -> HashMap<String, String> {
        if profile.is_empty() {
            return HashMap::new();
        }
        match crate::storage::read_bounded(&self.selection_path(profile), 1024 * 1024).await {
            Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
            Err(_) => HashMap::new(),
        }
    }

    pub async fn new(data_dir: PathBuf) -> Arc<Self> {
        let (events, _) = broadcast::channel(512);
        let monitor = Arc::new(Monitor::new(events.clone()));
        let mut system = SystemProxy::new(data_dir.clone());
        if let Err(err) = system.disable().await {
            monitor.log(LogLevel::Warning, format!("恢复系统代理失败：{err}"));
        }
        let initial = StateSnap {
            revision: 0,
            generation: 0,
            running: false,
            mode: Mode::Rule,
            profile_name: String::new(),
            system_proxy: system.state(),
            traffic: monitor.traffic(),
            configured_listen: None,
            active_listen: None,
            log_level: monitor.level(),
            warning_count: 0,
        };
        let engine = Arc::new(Self {
            data_dir: data_dir.clone(),
            active: ArcSwapOption::empty(),
            state: ArcSwap::from_pointee(initial),
            control: tokio::sync::Mutex::new(Control {
                run: None,
                listeners: Listeners::default(),
                system,
                background: CancellationToken::new(),
            }),
            fake: Arc::default(),
            monitor,
            events,
            probe_slots: Arc::new(tokio::sync::Semaphore::new(12)),
            cancels: Arc::default(),
        });
        tokio::spawn(tick(Arc::downgrade(&engine)));
        engine
    }

    pub fn subscribe(&self) -> broadcast::Receiver<CoreEvent> {
        self.events.subscribe()
    }

    pub fn state(&self) -> StateSnap {
        let mut state = (**self.state.load()).clone();
        state.traffic = self.monitor.traffic();
        state
    }

    pub async fn fetch_subscription(
        &self,
        url: &str,
        user_agent: &str,
    ) -> Result<(crate::profile::Format, String)> {
        crate::probes::fetch_subscription(url, user_agent).await
    }

    pub fn monitor(&self) -> &Monitor {
        &self.monitor
    }

    pub(crate) fn active(&self) -> Option<Arc<Active>> {
        self.active.load_full()
    }

    pub fn generation(&self) -> u64 {
        self.state.load().generation
    }

    pub fn apply(
        self: &Arc<Self>,
        yaml: &str,
        profile: &str,
        listen: Option<ListenOverride>,
    ) -> impl Future<Output = Result<StateSnap>> + Send {
        self.apply_owned(yaml.to_owned(), profile.to_owned(), listen)
    }

    pub async fn apply_owned(
        self: &Arc<Self>,
        yaml: String,
        profile: String,
        listen: Option<ListenOverride>,
    ) -> Result<StateSnap> {
        self.apply_cancellable(yaml, profile, listen, &CancellationToken::new())
            .await
    }

    /// FFI shutdown may interrupt resource downloads. Once the listener and
    /// system proxy commit begins, always finish it before restoring anything.
    pub async fn apply_cancellable(
        self: &Arc<Self>,
        yaml: String,
        profile: String,
        listen: Option<ListenOverride>,
        cancel: &CancellationToken,
    ) -> Result<StateSnap> {
        if profile.len() > 256 || profile.chars().any(char::is_control) {
            return Err(Error::new("配置名称长度或字符无效"));
        }
        let mut control = self.control.lock().await;
        let current = self.active();
        let previous = current
            .as_ref()
            .filter(|active| active.config.profile == profile);
        let saved = match previous {
            Some(active) => selections(&active.config.runtime),
            None => self.load_selections(&profile).await,
        };
        let mut config = tokio::task::spawn_blocking(move || config::parse_config(&yaml))
            .await
            .map_err(|_| Error::with_kind(ErrorKind::Internal, "配置解析任务中断"))?
            .map_err(|err| err.as_kind(ErrorKind::ConfigInvalid))?;
        if !config.has_listener_setting
            && listen.as_ref().is_none_or(|item| {
                item.http.is_none() && item.socks.is_none() && item.mixed.is_none()
            })
        {
            config.mixed_port = Some(DEFAULT_PORT);
        }
        if let Some(listen) = &listen {
            config::apply_listen_override(&mut config, listen);
        }
        if config.allow_lan && config.authentication.is_empty() && config.lan_allowed.is_empty() {
            config
                .warnings
                .push("已允许局域网访问，且未设置认证或来源网段限制".into());
        }
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(Error::new("已取消配置更新")),
            result = crate::ruleset::hydrate(&mut config,&self.data_dir) =>
                result.map_err(|err|err.as_kind(ErrorKind::ConfigInvalid))?,
        }
        let runtime = tokio::task::spawn_blocking(move || {
            config::validate_semantics(&config)?;
            Runtime::compile(&config, &saved)
        })
        .await
        .map_err(|_| Error::with_kind(ErrorKind::Internal, "配置编译任务中断"))?
        .map_err(|err| err.as_kind(ErrorKind::ConfigInvalid))?;

        if cancel.is_cancelled() {
            return Err(Error::new("已取消配置更新"));
        }
        let stage = if control.run.is_some() {
            Some(control.listeners.stage(&runtime).await?)
        } else {
            None
        };
        if control.system.enabled() {
            let target = ProxyTarget::for_runtime(&runtime)?;
            if let Err(err) = control.system.enable(target).await {
                self.publish(&control);
                return Err(err);
            }
        }

        let id = current.as_ref().map_or(1, |old| old.config.id + 1);
        // A listener override or managed refresh should not reset the UI mode.
        let mode = previous
            .filter(|old| old.config.runtime.config_mode == runtime.config_mode)
            .map_or(runtime.config_mode, |old| old.mode);
        let config = Arc::new(Generation {
            id,
            profile,
            dns: Arc::new(DnsEngine::new(runtime.dns.clone(), self.fake.clone())),
            runtime,
            probes: Probes::default(),
        });
        self.monitor.set_level(config.runtime.log_level);
        self.active.store(Some(Arc::new(Active {
            config: config.clone(),
            mode,
        })));
        control.background.cancel();
        if let (Some(stage), Some(run)) = (stage, control.run.clone()) {
            control
                .listeners
                .commit(stage, Arc::downgrade(self), &run)
                .await;
            control.background = self.start_probes(config);
        }
        Ok(self.publish(&control))
    }

    pub async fn start(self: &Arc<Self>) -> Result<StateSnap> {
        let mut control = self.control.lock().await;
        if control.run.is_some() {
            return Ok(self.state());
        }
        let active = self.require_active()?;
        let stage = control.listeners.stage(&active.config.runtime).await?;
        let run = RunScope::new();
        control
            .listeners
            .commit(stage, Arc::downgrade(self), &run)
            .await;
        control.run = Some(run);
        control.background = self.start_probes(active.config.clone());
        self.monitor.log(LogLevel::Info, "代理已启动");
        Ok(self.publish(&control))
    }

    pub async fn stop(&self) -> Result<StateSnap> {
        let mut control = self.control.lock().await;
        control.background.cancel();
        let run = control.run.take();
        if let Some(run) = &run {
            run.token.cancel();
        }
        control.listeners.stop().await;
        if let Some(run) = run {
            run.stop().await;
        }
        if let Some(active) = self.active() {
            active.config.runtime.close_idle_sessions();
        }
        let restored = control.system.disable().await;
        let state = self.publish(&control);
        if let Err(err) = restored {
            self.monitor
                .log(LogLevel::Warning, format!("恢复系统代理失败：{err}"));
            return Err(err);
        }
        Ok(state)
    }

    pub async fn set_mode(&self, mode: Mode) -> Result<StateSnap> {
        let control = self.control.lock().await;
        let active = self.require_active()?;
        self.active.store(Some(Arc::new(Active {
            config: active.config.clone(),
            mode,
        })));
        Ok(self.publish(&control))
    }

    pub async fn select(&self, group: &str, proxy: &str) -> Result<StateSnap> {
        let control = self.control.lock().await;
        let active = self.require_active()?;
        active.config.runtime.select(group, proxy)?;
        if !active.config.profile.is_empty() {
            let path = self.selection_path(&active.config.profile);
            let choices = selections(&active.config.runtime);
            let saved = match serde_json::to_vec(&choices) {
                Ok(bytes) => crate::storage::replace(&path, &bytes).await.is_ok(),
                Err(_) => false,
            };
            if !saved {
                self.monitor
                    .log(LogLevel::Warning, "策略已切换，但无法保存到磁盘");
            }
        }
        Ok(self.publish(&control))
    }

    pub fn close_connection(&self, id: u64) -> Result<()> {
        let token = self
            .cancels
            .lock()
            .get(&id)
            .cloned()
            .ok_or_else(|| Error::with_kind(ErrorKind::NotFound, "连接不存在或已结束"))?;
        token.cancel();
        Ok(())
    }

    pub async fn set_log_level(&self, level: LogLevel) -> StateSnap {
        let control = self.control.lock().await;
        self.monitor.set_level(level);
        self.publish(&control)
    }

    pub async fn set_system_proxy(&self, enabled: bool) -> Result<StateSnap> {
        let mut control = self.control.lock().await;
        let result = if enabled {
            if control.run.is_none() {
                return Err(Error::with_kind(
                    ErrorKind::FailedPrecondition,
                    "请先启动本机代理",
                ));
            }
            control
                .system
                .enable(ProxyTarget::for_runtime(
                    &self.require_active()?.config.runtime,
                )?)
                .await
        } else {
            control.system.disable().await
        };
        let state = self.publish(&control);
        result.map(|()| state)
    }

    pub(crate) fn require_active(&self) -> Result<Arc<Active>> {
        self.active()
            .ok_or_else(|| Error::with_kind(ErrorKind::FailedPrecondition, "尚未加载配置"))
    }

    fn publish(&self, control: &Control) -> StateSnap {
        let active = self.active();
        let configured_listen = active
            .as_ref()
            .map(|active| listen_view(&active.config.runtime));
        let running = control.run.is_some();
        let state = StateSnap {
            revision: self.state.load().revision + 1,
            generation: active.as_ref().map_or(0, |active| active.config.id),
            running,
            mode: active.as_ref().map_or(Mode::Rule, |active| active.mode),
            profile_name: active
                .as_ref()
                .map_or_else(String::new, |active| active.config.profile.clone()),
            system_proxy: control.system.state(),
            traffic: self.monitor.traffic(),
            configured_listen: configured_listen.clone(),
            active_listen: configured_listen.filter(|_| running),
            log_level: self.monitor.level(),
            warning_count: active
                .as_ref()
                .map_or(0, |active| active.config.runtime.warnings.len()),
        };
        self.state.store(Arc::new(state.clone()));
        let _ = self.events.send(CoreEvent::State(state.clone()));
        state
    }

    pub fn with_runtime<T>(&self, f: impl FnOnce(Option<(&Runtime, &Probes)>) -> T) -> T {
        let active = self.active();
        f(active
            .as_ref()
            .map(|active| (&active.config.runtime, &active.config.probes)))
    }

    pub(crate) fn meta(
        active: &Active,
        peer: SocketAddr,
        inbound_port: u16,
        network: Network,
        mut target: Target,
    ) -> Result<Meta> {
        if let Host::Ip(ip) = target.host
            && let Some(domain) = active.config.dns.restore_fake(ip)?
        {
            target.host = Host::Domain(domain);
        }
        if target.port == 0 {
            return Err(Error::new("目标端口必须大于零"));
        }
        Ok(Meta {
            network,
            source_ip: peer.ip(),
            source_port: peer.port(),
            inbound_port,
            target,
            user_agent: String::new(),
        })
    }

    pub(crate) async fn open_tcp(
        &self,
        active: &Active,
        scope: &RunScope,
        meta: &Meta,
    ) -> Result<TcpSession> {
        tokio::time::timeout(SETUP_TIMEOUT, self.connect_tcp(active, scope, meta))
            .await
            .map_err(|_| Error::with_kind(ErrorKind::Network, "TCP 建连超时"))?
    }

    async fn connect_tcp(
        &self,
        active: &Active,
        scope: &RunScope,
        meta: &Meta,
    ) -> Result<TcpSession> {
        let config = &active.config;
        let choice = runtime::choose(&config.runtime, &config.dns, active.mode, meta).await?;
        if choice.unmatched {
            self.monitor.log(LogLevel::Info, "规则未命中，使用 DIRECT");
        }
        let mut routes =
            runtime::routes(&config.runtime, choice.policy, &meta.target, Network::Tcp).into_iter();
        let first = routes
            .next()
            .ok_or_else(|| Error::new("策略组没有可用节点"))?;
        let (guard, traffic) = self.open_record(config.id, meta, &choice, first.clone(), scope);
        let mut last = Error::with_kind(ErrorKind::Network, "没有可用 TCP 出站");
        let attempts = routes.len() + 1;
        for chain in std::iter::once(first).chain(routes) {
            let leaf = chain.last().expect("route has a leaf");
            if leaf == "REJECT" {
                self.monitor.reroute(guard.id, chain);
                return Ok(TcpSession {
                    remote: None,
                    traffic,
                    guard,
                });
            }
            let deadline = attempt_timeout(attempts);
            let result = tokio::select! {
                biased;
                _ = guard.cancel.cancelled() => return Err(Error::new("连接已关闭")),
                result = tokio::time::timeout(deadline, runtime::dial_tcp_leaf(&config.runtime, &config.dns, leaf, &meta.target)) => result,
            };
            match result {
                Ok(Ok(remote)) => {
                    self.monitor.reroute(guard.id, chain);
                    return Ok(TcpSession {
                        remote: Some(remote),
                        traffic,
                        guard,
                    });
                }
                Ok(Err(err)) => last = err,
                Err(_) => last = Error::with_kind(ErrorKind::Network, "出站拨号超时"),
            }
        }
        Err(last)
    }

    fn open_record(
        &self,
        generation: u64,
        meta: &Meta,
        choice: &runtime::Decision<'_>,
        chain: Vec<String>,
        scope: &RunScope,
    ) -> (ConnectionGuard, TrafficHandle) {
        let (id, traffic) = self.monitor.open(ConnectionSnap {
            id: 0,
            network: meta.network,
            source: SocketAddr::new(meta.source_ip, meta.source_port).to_string(),
            destination: meta.target.display(),
            host: meta.target.host_display(),
            rule: choice.rule.into(),
            policy: choice.policy.into(),
            leaf: chain.last().cloned().unwrap_or_default(),
            chain,
            upload: 0,
            download: 0,
            start_unix_ms: 0,
            end_unix_ms: None,
            generation,
            revision: 0,
        });
        let cancel = scope.token.child_token();
        self.cancels.lock().insert(id, cancel.clone());
        (
            ConnectionGuard {
                id,
                cancel,
                monitor: self.monitor.clone(),
                cancels: self.cancels.clone(),
            },
            traffic,
        )
    }

    pub(crate) fn send_udp(
        self: &Arc<Self>,
        scope: &RunScope,
        hub: &mut UdpHub,
        active: &Arc<Active>,
        meta: Meta,
        payload: &[u8],
    ) {
        if payload.len() > 65507 {
            return;
        }
        hub.flows.retain(|_, flow| !flow.tx.is_closed());
        if let Some(flow) = hub.flows.get(&meta.target) {
            let _ = flow.tx.try_send(payload.to_vec());
            return;
        }
        if hub.flows.len() >= MAX_ASSOCIATION_FLOWS {
            return;
        }
        let Ok(slot) = scope.udp_flows.clone().try_acquire_owned() else {
            return;
        };
        let (tx, rx) = mpsc::channel(8);
        if tx.try_send(payload.to_vec()).is_err() {
            return;
        }
        let key = meta.target.clone();
        let active = active.clone();
        let run = scope.clone();
        let engine = self.clone();
        let incoming = hub.send_back.clone();
        let task = scope.tasks.spawn(async move {
            let _slot = slot;
            let result = tokio::select! {
                biased;
                _ = run.token.cancelled() => return,
                result = engine.connect_udp(&active, &run, &meta) => result,
            };
            match result {
                Ok((transport, traffic, guard)) => {
                    pump_udp(transport, traffic, guard, meta.target, rx, incoming).await
                }
                Err(err) => engine
                    .monitor
                    .log(LogLevel::Debug, format!("UDP 出站：{err}")),
            }
        });
        hub.flows.insert(key, UdpFlow { tx, task });
    }

    async fn connect_udp(
        &self,
        active: &Active,
        scope: &RunScope,
        meta: &Meta,
    ) -> Result<(UdpTransport, TrafficHandle, ConnectionGuard)> {
        tokio::time::timeout(SETUP_TIMEOUT, async {
            let config = &active.config;
            let choice = runtime::choose(&config.runtime, &config.dns, active.mode, meta).await?;
            if choice.unmatched {
                self.monitor.log(LogLevel::Info, "UDP 规则未命中，使用 DIRECT");
            }
            let mut routes = runtime::routes(&config.runtime, choice.policy, &meta.target, Network::Udp).into_iter();
            let first = routes.next().ok_or_else(|| Error::new("策略不支持 UDP"))?;
            let (guard, traffic) = self.open_record(config.id, meta, &choice, first.clone(), scope);
            let attempts = routes.len() + 1;
            let mut last = Error::with_kind(ErrorKind::Network, "没有可用 UDP 出站");
            for chain in std::iter::once(first).chain(routes) {
                let leaf = chain.last().expect("route has a leaf");
                if leaf == "REJECT" {
                    self.monitor.reroute(guard.id, chain);
                    return Err(Error::new("UDP 被规则拒绝"));
                }
                let result = tokio::select! {
                    biased;
                    _ = guard.cancel.cancelled() => return Err(Error::new("连接已关闭")),
                    result = tokio::time::timeout(attempt_timeout(attempts), runtime::dial_udp_leaf(&config.runtime, &config.dns, leaf, &meta.target)) => result,
                };
                match result {
                    Ok(Ok(transport)) => {
                        self.monitor.reroute(guard.id, chain);
                        return Ok((transport, traffic, guard));
                    }
                    Ok(Err(err)) => last = err,
                    Err(_) => last = Error::with_kind(ErrorKind::Network, "UDP 出站拨号超时"),
                }
            }
            Err(last)
        }).await.map_err(|_| Error::with_kind(ErrorKind::Network, "UDP 建连超时"))?
    }
}

fn attempt_timeout(attempts: usize) -> Duration {
    if attempts > 1 {
        Duration::from_secs(4)
    } else {
        Duration::from_secs(15)
    }
}

fn listen_view(runtime: &Runtime) -> ListenSnap {
    ListenSnap {
        http_port: runtime.http_port.unwrap_or(0),
        socks_port: runtime.socks_port.unwrap_or(0),
        mixed_port: runtime.mixed_port.unwrap_or(0),
        allow_lan: runtime.allow_lan,
        bind: runtime.bind.to_string(),
        dns_listen: runtime.dns.enable.then(|| runtime.dns.listen.to_string()),
    }
}

async fn tick(engine: Weak<Engine>) {
    let mut old = (0, 0);
    let mut last_at = Instant::now();
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let Some(engine) = engine.upgrade() else {
            return;
        };
        let current = engine.monitor.traffic();
        let elapsed = last_at.elapsed().as_secs_f64();
        engine.monitor.note_speed(
            (current.upload_total.saturating_sub(old.0) as f64 / elapsed) as u64,
            (current.download_total.saturating_sub(old.1) as f64 / elapsed) as u64,
        );
        old = (current.upload_total, current.download_total);
        last_at = Instant::now();
    }
}

pub(crate) struct TcpSession {
    pub remote: Option<Conn>,
    pub traffic: TrafficHandle,
    pub guard: ConnectionGuard,
}

pub(crate) struct ConnectionGuard {
    id: u64,
    pub cancel: CancellationToken,
    monitor: Arc<Monitor>,
    cancels: Arc<Mutex<HashMap<u64, CancellationToken>>>,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.cancels.lock().remove(&self.id);
        self.monitor.close(self.id);
    }
}

pub(crate) struct UdpHub {
    flows: HashMap<Target, UdpFlow>,
    pub received: mpsc::Receiver<(Target, Vec<u8>)>,
    send_back: mpsc::Sender<(Target, Vec<u8>)>,
}

impl UdpHub {
    pub fn new() -> Self {
        let (send_back, received) = mpsc::channel(16);
        Self {
            flows: HashMap::new(),
            received,
            send_back,
        }
    }
}

struct UdpFlow {
    tx: mpsc::Sender<Vec<u8>>,
    task: JoinHandle<()>,
}

impl Drop for UdpFlow {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn pump_udp(
    transport: UdpTransport,
    traffic: TrafficHandle,
    guard: ConnectionGuard,
    target: Target,
    mut outgoing: mpsc::Receiver<Vec<u8>>,
    incoming: mpsc::Sender<(Target, Vec<u8>)>,
) {
    let idle_at = Mutex::new(Instant::now());
    let upload = async {
        while let Some(bytes) = outgoing.recv().await {
            if transport.send_to(&target, &bytes).await.is_err() {
                break;
            }
            traffic.add_upload(bytes.len() as u64);
            *idle_at.lock() = Instant::now();
        }
    };
    let download = async {
        while let Ok((peer, bytes)) = transport.recv_from().await {
            traffic.add_download(bytes.len() as u64);
            *idle_at.lock() = Instant::now();
            if let Err(mpsc::error::TrySendError::Closed(_)) = incoming.try_send((peer, bytes)) {
                break;
            }
        }
    };
    let idle = async {
        loop {
            let elapsed = idle_at.lock().elapsed();
            if elapsed >= UDP_IDLE {
                break;
            }
            tokio::time::sleep(UDP_IDLE - elapsed).await;
        }
    };
    tokio::select! {
        biased;
        _ = guard.cancel.cancelled() => {},
        _ = upload => {},
        _ = download => {},
        _ = idle => {},
    }
}
