#[derive(Clone, Debug)]
pub struct TrafficSnap {
    pub upload_total: u64,
    pub download_total: u64,
    pub upload_speed: u64,
    pub download_speed: u64,
}

impl Default for TrafficSnap {
    fn default() -> Self {
        Self {
            upload_total: 0,
            download_total: 0,
            upload_speed: 0,
            download_speed: 0,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ProxySnap {
    pub name: String,
    pub kind: String,
    pub server: String,
    pub port: u32,
    pub delay_ms: u32,
    pub has_delay: bool,
    pub error: String,
    pub udp: bool,
}

#[derive(Clone, Debug)]
pub struct GroupSnap {
    pub name: String,
    pub kind: String,
    pub now: String,
    pub proxies: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct RuleSnap {
    pub kind: String,
    pub payload: String,
    pub target: String,
    pub text: String,
}

#[derive(Clone, Debug)]
pub struct ConnectionSnap {
    pub id: u64,
    pub network: String,
    pub source: String,
    pub destination: String,
    pub host: String,
    pub rule: String,
    pub proxy: String,
    pub chain: String,
    pub upload: u64,
    pub download: u64,
    pub start_unix_ms: i64,
    pub end_unix_ms: i64,
    pub active: bool,
}

#[derive(Clone, Debug)]
pub struct LogSnap {
    pub id: u64,
    pub unix_ms: i64,
    pub level: String,
    pub message: String,
}

#[derive(Clone, Debug)]
pub struct ListenSnap {
    pub http_port: u32,
    pub socks_port: u32,
    pub mixed_port: u32,
    pub allow_lan: bool,
    pub bind: String,
    pub dns_enabled: bool,
    pub dns_listen: String,
}

impl Default for ListenSnap {
    fn default() -> Self {
        Self {
            http_port: 0,
            socks_port: 0,
            mixed_port: 0,
            allow_lan: false,
            bind: "127.0.0.1".into(),
            dns_enabled: false,
            dns_listen: String::new(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct DelaySnap {
    pub name: String,
    pub delay_ms: u32,
    pub ok: bool,
    pub error: String,
}

#[derive(Clone, Debug)]
pub struct Snapshot {
    pub running: bool,
    pub mode: String,
    pub profile_name: String,
    pub system_proxy: bool,
    pub traffic: TrafficSnap,
    pub proxies: Vec<ProxySnap>,
    pub groups: Vec<GroupSnap>,
    pub rules: Vec<RuleSnap>,
    pub connections: Vec<ConnectionSnap>,
    pub logs: Vec<LogSnap>,
    pub listen: ListenSnap,
    pub has_config: bool,
    pub warnings: Vec<String>,
    pub version: String,
}

#[derive(Clone, Debug)]
pub enum CoreEvent {
    Log(LogSnap),
    Connection(ConnectionSnap),
    Delay(DelaySnap),
    Snapshot(Snapshot),
}
