use crate::config::{LogLevel, Mode};

#[derive(Clone, Debug, Default)]
pub struct TrafficSnap {
    pub upload_total: u64,
    pub download_total: u64,
    pub upload_speed: u64,
    pub download_speed: u64,
    pub rate_sample_id: u64,
}

#[derive(Clone, Debug)]
pub struct ProxySnap {
    pub name: String,
    pub kind: String,
    pub server: String,
    pub port: u16,
    pub delay_ms: Option<u32>,
    pub delay_sample_id: Option<u64>,
    pub error: String,
    pub udp: bool,
}

#[derive(Clone, Debug)]
pub struct GroupSnap {
    pub name: String,
    pub kind: String,
    pub now: String,
    pub member_count: usize,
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
    pub network: crate::addr::Network,
    pub source: String,
    pub destination: String,
    pub host: String,
    pub rule: String,
    pub policy: String,
    pub leaf: String,
    pub chain: Vec<String>,
    pub upload: u64,
    pub download: u64,
    pub start_unix_ms: i64,
    pub end_unix_ms: Option<i64>,
    pub generation: u64,
    pub revision: u64,
}

#[derive(Clone, Debug)]
pub struct LogSnap {
    pub id: u64,
    pub unix_ms: i64,
    pub level: LogLevel,
    pub message: String,
}

#[derive(Clone, Debug)]
pub struct ListenSnap {
    pub http_port: u16,
    pub socks_port: u16,
    pub mixed_port: u16,
    pub allow_lan: bool,
    pub bind: String,
    pub dns_listen: Option<String>,
}

#[derive(Clone, Debug)]
pub struct DelaySnap {
    pub name: String,
    pub sample_id: u64,
    pub delay_ms: Option<u32>,
    pub error: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SystemProxyState {
    Unsupported,
    Off,
    Enabled,
    RestorePending,
}

#[derive(Clone, Debug)]
pub struct StateSnap {
    pub revision: u64,
    pub generation: u64,
    pub running: bool,
    pub mode: Mode,
    pub profile_name: String,
    pub system_proxy: SystemProxyState,
    pub traffic: TrafficSnap,
    pub configured_listen: Option<ListenSnap>,
    pub active_listen: Option<ListenSnap>,
    pub log_level: LogLevel,
    pub warning_count: usize,
}

#[derive(Clone, Debug)]
pub enum CoreEvent {
    Log(LogSnap),
    Connection(ConnectionSnap),
    Delay { generation: u64, sample: DelaySnap },
    GroupsChanged(u64),
    State(StateSnap),
    Traffic(TrafficSnap),
}
