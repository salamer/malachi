use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use parking_lot::Mutex;
use tokio::net::TcpStream;

use crate::addr::{Host, Target};
use crate::config::{
    bind_ip, Config, GroupConfig, GroupKind, LbStrategy, Mode, ProxyConfig,
};
use crate::dns::{DnsEngine, DnsPlan};
use crate::outbound::{
    connect_direct_tcp, connect_http, connect_socks_tcp, connect_ss_tcp, connect_trojan_tcp,
    connect_vless_tcp, prepare_ss_key, AnyTlsPool, AnyTlsSettings, DirectUdp, SocksUdp, SsMethod,
    SsUdp, TrojanUdp, UdpTransport, VlessUdp, Conn,
};
use crate::rules::{Meta, MatchResult, Rule};
use crate::snapshot::{GroupSnap, ProxySnap, RuleSnap};
use crate::{bail, Error, Result};

pub struct Runtime {
    pub proxies: HashMap<String, Leaf>,
    pub proxy_order: Vec<String>,
    pub groups: HashMap<String, GroupRt>,
    pub group_order: Vec<String>,
    pub rules: Vec<Rule>,
    pub bind: IpAddr,
    pub http_port: Option<u16>,
    pub socks_port: Option<u16>,
    pub mixed_port: Option<u16>,
    pub allow_lan: bool,
    pub lan_allowed: Vec<ipnet::IpNet>,
    pub dns: DnsPlan,
    pub config_mode: Mode,
    pub log_level: crate::config::LogLevel,
    pub auth: Vec<(String, String)>,
    pub ipv6: bool,
    pub warnings: Vec<String>,
}

pub struct GroupRt {
    pub config: GroupConfig,
    pub selected: Mutex<String>,
    pub winner: Mutex<String>,
    pub rr: AtomicU64,
    pub used: AtomicBool,
}

pub enum Leaf {
    Shadowsocks {
        server: String,
        port: u16,
        method: SsMethod,
        key: Vec<u8>,
        udp: bool,
    },
    Trojan {
        server: String,
        port: u16,
        password: String,
        tls: crate::config::TlsOptions,
        udp: bool,
    },
    Vless {
        server: String,
        port: u16,
        uuid: String,
        tls: crate::config::TlsOptions,
        udp: bool,
    },
    AnyTls {
        server: String,
        port: u16,
        pool: Arc<AnyTlsPool>,
        udp: bool,
    },
    Http {
        server: String,
        port: u16,
        username: String,
        password: String,
        tls: crate::config::TlsOptions,
    },
    Socks {
        server: String,
        port: u16,
        username: String,
        password: String,
        tls: crate::config::TlsOptions,
        udp: bool,
    },
}

impl Leaf {
    fn kind(&self) -> &'static str {
        match self {
            Leaf::Shadowsocks { .. } => "shadowsocks",
            Leaf::Trojan { .. } => "trojan",
            Leaf::Vless { .. } => "vless",
            Leaf::AnyTls { .. } => "anytls",
            Leaf::Http { .. } => "http",
            Leaf::Socks { .. } => "socks5",
        }
    }

    fn server(&self) -> &str {
        match self {
            Leaf::Shadowsocks { server, .. }
            | Leaf::Trojan { server, .. }
            | Leaf::Vless { server, .. }
            | Leaf::Http { server, .. }
            | Leaf::Socks { server, .. } => server,
            Leaf::AnyTls { server, .. } => server,
        }
    }

    fn port(&self) -> u16 {
        match self {
            Leaf::Shadowsocks { port, .. }
            | Leaf::Trojan { port, .. }
            | Leaf::Vless { port, .. }
            | Leaf::Http { port, .. }
            | Leaf::Socks { port, .. }
            | Leaf::AnyTls { port, .. } => *port,
        }
    }

    pub fn udp(&self) -> bool {
        match self {
            Leaf::Shadowsocks { udp, .. }
            | Leaf::Trojan { udp, .. }
            | Leaf::Vless { udp, .. }
            | Leaf::AnyTls { udp, .. }
            | Leaf::Socks { udp, .. } => *udp,
            Leaf::Http { .. } => false,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Decision {
    pub proxy: String,
    pub chain: String,
    pub rule: String,
}

impl Runtime {
    pub fn compile(config: &Config, saved: &HashMap<String, String>) -> Result<Self> {
        let bind = bind_ip(config)?;
        let mut proxies = HashMap::new();
        let mut proxy_order = Vec::new();
        for proxy in &config.proxies {
            proxy_order.push(proxy.name().to_string());
            proxies.insert(proxy.name().to_string(), leaf_from(proxy, config.ipv6)?);
        }
        let mut groups = HashMap::new();
        let mut group_order = Vec::new();
        for group in &config.groups {
            group_order.push(group.name.clone());
            groups.insert(group.name.clone(), group_rt(group, saved));
        }
        if !groups.contains_key("GLOBAL") {
            let mut members = proxy_order.clone();
            members.push("DIRECT".into());
            let mut synthetic = GroupConfig {
                name: "GLOBAL".into(),
                kind: GroupKind::Select,
                proxies: members,
                url: "http://www.gstatic.com/generate_204".into(),
                interval: std::time::Duration::from_secs(300),
                timeout: std::time::Duration::from_secs(5),
                tolerance: 50,
                lazy: true,
                strategy: LbStrategy::ConsistentHashing,
                expected_status: Vec::new(),
                disable_udp: false,
            };
            let saved_global = saved.get("GLOBAL").cloned();
            if let Some(choice) = saved_global {
                if synthetic.proxies.iter().any(|item| item == &choice) {
                    // group_rt reads saved
                }
            }
            group_order.insert(0, "GLOBAL".into());
            groups.insert("GLOBAL".into(), group_rt(&synthetic, saved));
            let _ = &mut synthetic;
        }
        Ok(Self {
            proxies,
            proxy_order,
            groups,
            group_order,
            rules: config.rules.clone(),
            bind,
            http_port: config.http_port,
            socks_port: config.socks_port,
            mixed_port: config.mixed_port,
            allow_lan: config.allow_lan,
            lan_allowed: config.lan_allowed.clone(),
            dns: DnsPlan::from_config(&config.dns, &config.hosts)?,
            config_mode: config.mode,
            log_level: config.log_level,
            auth: config.authentication.clone(),
            ipv6: config.ipv6,
            warnings: config.warnings.clone(),
        })
    }

    pub fn listener_specs(&self) -> Vec<(ListenerKind, SocketAddr)> {
        let mut specs = Vec::new();
        if let Some(port) = self.http_port {
            specs.push((ListenerKind::Http, SocketAddr::new(self.bind, port)));
        }
        if let Some(port) = self.socks_port {
            specs.push((ListenerKind::Socks, SocketAddr::new(self.bind, port)));
        }
        if let Some(port) = self.mixed_port {
            specs.push((ListenerKind::Mixed, SocketAddr::new(self.bind, port)));
        }
        specs
    }

    pub fn proxy_snaps(&self, delays: &HashMap<String, (Option<u32>, String)>) -> Vec<ProxySnap> {
        self.proxy_order
            .iter()
            .filter_map(|name| {
                let leaf = self.proxies.get(name)?;
                let (delay_ms, error) = delays.get(name).cloned().unwrap_or((None, String::new()));
                let server = leaf.server().to_string();
                let port = leaf.port();
                Some(ProxySnap {
                    name: name.clone(),
                    kind: leaf.kind().to_string(),
                    server,
                    port: port as u32,
                    delay_ms: delay_ms.unwrap_or(0),
                    has_delay: delay_ms.is_some(),
                    error,
                    udp: leaf.udp(),
                })
            })
            .collect()
    }

    pub fn group_snaps(&self) -> Vec<GroupSnap> {
        self.group_order
            .iter()
            .filter_map(|name| {
                let group = self.groups.get(name)?;
                let now = match group.config.kind {
                    GroupKind::Select => group.selected.lock().clone(),
                    GroupKind::UrlTest | GroupKind::Fallback => {
                        let winner = group.winner.lock().clone();
                        if winner.is_empty() {
                            group.config.proxies.first().cloned().unwrap_or_default()
                        } else {
                            winner
                        }
                    }
                    GroupKind::LoadBalance => group.config.strategy.as_str().to_string(),
                };
                Some(GroupSnap {
                    name: name.clone(),
                    kind: group.config.kind.as_str().to_string(),
                    now,
                    proxies: group.config.proxies.clone(),
                })
            })
            .collect()
    }

    pub fn rule_snaps(&self) -> Vec<RuleSnap> {
        self.rules
            .iter()
            .map(|rule| RuleSnap {
                kind: rule.kind.name().to_string(),
                payload: rule.kind.payload(),
                target: rule.target.clone(),
                text: rule.text.clone(),
            })
            .collect()
    }

    pub fn select(&self, group: &str, proxy: &str) -> Result<()> {
        let Some(item) = self.groups.get(group) else {
            bail!("没有名为 {group} 的策略组");
        };
        if item.config.kind != GroupKind::Select {
            bail!("策略组 {group} 不是手动选择");
        }
        if !item.config.proxies.iter().any(|name| name == proxy) {
            bail!("策略组 {group} 里没有 {proxy}");
        }
        *item.selected.lock() = proxy.to_string();
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListenerKind {
    Http,
    Socks,
    Mixed,
}

impl ListenerKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ListenerKind::Http => "http",
            ListenerKind::Socks => "socks",
            ListenerKind::Mixed => "mixed",
        }
    }
}

fn group_rt(group: &GroupConfig, saved: &HashMap<String, String>) -> GroupRt {
    let selected = saved
        .get(&group.name)
        .filter(|name| group.proxies.iter().any(|item| item == *name))
        .cloned()
        .or_else(|| group.proxies.first().cloned())
        .unwrap_or_default();
    GroupRt {
        config: group.clone(),
        selected: Mutex::new(selected),
        winner: Mutex::new(String::new()),
        rr: AtomicU64::new(0),
        used: AtomicBool::new(false),
    }
}

fn leaf_from(proxy: &ProxyConfig, ipv6: bool) -> Result<Leaf> {
    match proxy {
        ProxyConfig::Shadowsocks {
            server,
            port,
            cipher,
            password,
            udp,
            ..
        } => {
            let method = SsMethod::parse(cipher)?;
            let key = prepare_ss_key(method, password)?;
            Ok(Leaf::Shadowsocks {
                server: server.clone(),
                port: *port,
                method,
                key,
                udp: *udp,
            })
        }
        ProxyConfig::Trojan {
            server,
            port,
            password,
            tls,
            udp,
            ..
        } => Ok(Leaf::Trojan {
            server: server.clone(),
            port: *port,
            password: password.clone(),
            tls: finish_tls(tls, server),
            udp: *udp,
        }),
        ProxyConfig::Vless {
            server,
            port,
            uuid,
            tls,
            udp,
            ..
        } => Ok(Leaf::Vless {
            server: server.clone(),
            port: *port,
            uuid: uuid.clone(),
            tls: finish_tls(tls, server),
            udp: *udp,
        }),
        ProxyConfig::AnyTls {
            server,
            port,
            password,
            tls,
            udp,
            idle_check,
            idle_timeout,
            min_idle,
            ..
        } => {
            let tls = finish_tls(tls, server);
            let pool = AnyTlsPool::new(AnyTlsSettings {
                server: server.clone(),
                port: *port,
                password: password.clone(),
                sni: tls.sni.clone(),
                skip_verify: tls.skip_cert_verify,
                alpn: tls.alpn.clone(),
                ipv6,
                idle_check: *idle_check,
                idle_timeout: *idle_timeout,
                min_idle: *min_idle,
            })?;
            Ok(Leaf::AnyTls {
                server: server.clone(),
                port: *port,
                pool,
                udp: *udp,
            })
        }
        ProxyConfig::Http {
            server,
            port,
            username,
            password,
            tls,
            ..
        } => Ok(Leaf::Http {
            server: server.clone(),
            port: *port,
            username: username.clone(),
            password: password.clone(),
            tls: finish_tls(tls, server),
        }),
        ProxyConfig::Socks {
            server,
            port,
            username,
            password,
            tls,
            udp,
            ..
        } => Ok(Leaf::Socks {
            server: server.clone(),
            port: *port,
            username: username.clone(),
            password: password.clone(),
            tls: finish_tls(tls, server),
            udp: *udp,
        }),
    }
}

fn finish_tls(tls: &crate::config::TlsOptions, server: &str) -> crate::config::TlsOptions {
    let mut tls = tls.clone();
    if tls.sni.is_empty() {
        if server.parse::<IpAddr>().is_err() {
            tls.sni = server.to_string();
        }
    }
    tls
}

pub async fn choose(runtime: &Runtime, dns: &DnsEngine, mode: Mode, meta: &Meta) -> Decision {
    match mode {
        Mode::Direct => Decision {
            proxy: "DIRECT".into(),
            chain: "DIRECT".into(),
            rule: "模式 direct".into(),
        },
        Mode::Global => Decision {
            proxy: "GLOBAL".into(),
            chain: "GLOBAL".into(),
            rule: "模式 global".into(),
        },
        Mode::Rule => {
            for rule in &runtime.rules {
                let mut resolved = Vec::new();
                loop {
                    match rule.matches_without_dns(meta, &resolved) {
                        MatchResult::Hit => {
                            return Decision {
                                proxy: rule.target.clone(),
                                chain: rule.target.clone(),
                                rule: rule.text.clone(),
                            };
                        }
                        MatchResult::Miss => break,
                        MatchResult::NeedResolve => {
                            resolved = match &meta.target.host {
                                Host::Ip(ip) => vec![*ip],
                                Host::Domain(domain) => {
                                    dns.lookup(domain, runtime.ipv6).await.unwrap_or_default()
                                }
                            };
                            if resolved.is_empty() {
                                break;
                            }
                        }
                    }
                }
            }
            Decision {
                proxy: "DIRECT".into(),
                chain: "DIRECT".into(),
                rule: "未命中".into(),
            }
        }
    }
}

#[async_recursion::async_recursion]
pub async fn dial_tcp(
    runtime: &Runtime,
    dns: &Arc<DnsEngine>,
    name: &str,
    target: &Target,
    stack: &mut Vec<String>,
) -> Result<Conn> {
    if stack.iter().any(|item| item == name) {
        bail!("策略组循环引用：{}", stack.join(" → "));
    }
    stack.push(name.to_string());
    let result = dial_tcp_inner(runtime, dns, name, target, stack).await;
    stack.pop();
    result
}

async fn dial_tcp_inner(
    runtime: &Runtime,
    dns: &Arc<DnsEngine>,
    name: &str,
    target: &Target,
    stack: &mut Vec<String>,
) -> Result<Conn> {
    if name == "DIRECT" {
        return connect_direct_tcp(dns, target, runtime.ipv6).await;
    }
    if name == "REJECT" {
        bail!("连接被规则拒绝");
    }
    if let Some(group) = runtime.groups.get(name) {
        return dial_group_tcp(runtime, dns, group, target, stack).await;
    }
    let Some(leaf) = runtime.proxies.get(name) else {
        bail!("找不到出站 {name}");
    };
    match leaf {
        Leaf::Shadowsocks {
            server,
            port,
            method,
            key,
            ..
        } => {
            let addr = crate::tlsutil::resolve_socket(server, *port, runtime.ipv6).await?;
            let tcp = TcpStream::connect(addr).await?;
            connect_ss_tcp(tcp, *method, key.clone(), target).await
        }
        Leaf::Trojan {
            server,
            port,
            password,
            tls,
            ..
        } => connect_trojan_tcp(server, *port, password, tls, target, runtime.ipv6).await,
        Leaf::Vless {
            server,
            port,
            uuid,
            tls,
            ..
        } => connect_vless_tcp(server, *port, uuid, tls, target, runtime.ipv6).await,
        Leaf::AnyTls { pool, .. } => pool.connect_tcp(target).await,
        Leaf::Http {
            server,
            port,
            username,
            password,
            tls,
        } => connect_http(server, *port, username, password, tls, target, runtime.ipv6).await,
        Leaf::Socks {
            server,
            port,
            username,
            password,
            tls,
            ..
        } => connect_socks_tcp(server, *port, username, password, tls, target, runtime.ipv6).await,
    }
}

async fn dial_group_tcp(
    runtime: &Runtime,
    dns: &Arc<DnsEngine>,
    group: &GroupRt,
    target: &Target,
    stack: &mut Vec<String>,
) -> Result<Conn> {
    let members = group.config.proxies.clone();
    if members.is_empty() {
        bail!("策略组 {} 没有成员", group.config.name);
    }
    match group.config.kind {
        GroupKind::Select => {
            let selected = group.selected.lock().clone();
            let name = if members.iter().any(|item| item == &selected) {
                selected
            } else {
                members[0].clone()
            };
            dial_tcp(runtime, dns, &name, target, stack).await
        }
        GroupKind::UrlTest => {
            group.used.store(true, Ordering::Relaxed);
            let winner = group.winner.lock().clone();
            let mut order = Vec::new();
            if members.iter().any(|item| item == &winner) {
                order.push(winner);
            }
            for member in &members {
                if !order.contains(member) {
                    order.push(member.clone());
                }
            }
            let mut last = Error::new(format!("自动测速组 {} 没有可用节点", group.config.name));
            for member in order {
                match dial_tcp(runtime, dns, &member, target, stack).await {
                    Ok(conn) => return Ok(conn),
                    Err(err) => last = err,
                }
            }
            Err(last)
        }
        GroupKind::Fallback => {
            group.used.store(true, Ordering::Relaxed);
            let winner = group.winner.lock().clone();
            let mut order = Vec::new();
            if members.iter().any(|item| item == &winner) {
                order.push(winner);
            }
            for member in &members {
                if !order.contains(member) {
                    order.push(member.clone());
                }
            }
            let mut last = Error::new(format!("故障转移组 {} 没有可用节点", group.config.name));
            for member in order {
                match dial_tcp(runtime, dns, &member, target, stack).await {
                    Ok(conn) => {
                        *group.winner.lock() = member;
                        return Ok(conn);
                    }
                    Err(err) => last = err,
                }
            }
            Err(last)
        }
        GroupKind::LoadBalance => {
            let index = match group.config.strategy {
                LbStrategy::RoundRobin => group.rr.fetch_add(1, Ordering::Relaxed) as usize,
                LbStrategy::ConsistentHashing => fnv(&target.host_display()) as usize,
            };
            let name = &members[index % members.len()];
            dial_tcp(runtime, dns, name, target, stack).await
        }
    }
}

#[async_recursion::async_recursion]
pub async fn dial_udp(
    runtime: &Runtime,
    dns: &Arc<DnsEngine>,
    name: &str,
    stack: &mut Vec<String>,
) -> Result<UdpTransport> {
    if stack.iter().any(|item| item == name) {
        bail!("策略组循环引用：{}", stack.join(" → "));
    }
    stack.push(name.to_string());
    let result = dial_udp_inner(runtime, dns, name, stack).await;
    stack.pop();
    result
}

async fn dial_udp_inner(
    runtime: &Runtime,
    dns: &Arc<DnsEngine>,
    name: &str,
    stack: &mut Vec<String>,
) -> Result<UdpTransport> {
    if name == "DIRECT" {
        return Ok(UdpTransport::Direct(
            DirectUdp::bind(dns.clone(), runtime.ipv6).await?,
        ));
    }
    if name == "REJECT" {
        bail!("连接被规则拒绝");
    }
    if let Some(group) = runtime.groups.get(name) {
        if group.config.disable_udp {
            bail!("策略组 {} 关闭了 UDP", group.config.name);
        }
        let member = match group.config.kind {
            GroupKind::Select => {
                let selected = group.selected.lock().clone();
                if group.config.proxies.iter().any(|item| item == &selected) {
                    selected
                } else {
                    group.config.proxies[0].clone()
                }
            }
            GroupKind::UrlTest | GroupKind::Fallback => {
                let winner = group.winner.lock().clone();
                if group.config.proxies.iter().any(|item| item == &winner) {
                    winner
                } else {
                    group.config.proxies[0].clone()
                }
            }
            GroupKind::LoadBalance => {
                let index = group.rr.fetch_add(1, Ordering::Relaxed) as usize;
                group.config.proxies[index % group.config.proxies.len()].clone()
            }
        };
        return dial_udp(runtime, dns, &member, stack).await;
    }
    let Some(leaf) = runtime.proxies.get(name) else {
        bail!("找不到出站 {name}");
    };
    if !leaf.udp() {
        bail!("节点 {name} 没有开启 UDP");
    }
    match leaf {
        Leaf::Shadowsocks {
            server,
            port,
            method,
            key,
            ..
        } => {
            let addr = crate::tlsutil::resolve_socket(server, *port, runtime.ipv6).await?;
            Ok(UdpTransport::Shadowsocks(
                SsUdp::bind(addr, *method, key.clone()).await?,
            ))
        }
        Leaf::Trojan {
            server,
            port,
            password,
            tls,
            ..
        } => Ok(UdpTransport::Trojan(
            TrojanUdp::connect(server, *port, password, tls, runtime.ipv6).await?,
        )),
        Leaf::Vless {
            server,
            port,
            uuid,
            tls,
            ..
        } => Ok(UdpTransport::Vless(VlessUdp::create(
            server.clone(),
            *port,
            uuid.clone(),
            tls.clone(),
            runtime.ipv6,
        ))),
        Leaf::AnyTls { pool, .. } => Ok(UdpTransport::AnyTls(pool.open_udp().await?)),
        Leaf::Socks {
            server,
            port,
            username,
            password,
            tls,
            ..
        } => Ok(UdpTransport::Socks(
            SocksUdp::associate(server, *port, username, password, tls, runtime.ipv6).await?,
        )),
        Leaf::Http { .. } => bail!("HTTP 上游不支持 UDP"),
    }
}

fn fnv(text: &str) -> u64 {
    let mut hash = 0xcbf29ce484222325u64;
    for byte in text.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

pub fn allow_peer(runtime: &Runtime, peer: IpAddr) -> bool {
    if peer.is_loopback() {
        return true;
    }
    if !runtime.allow_lan {
        return false;
    }
    if runtime.lan_allowed.is_empty() {
        return true;
    }
    runtime.lan_allowed.iter().any(|net| net.contains(&peer))
}

pub fn auth_ok(runtime: &Runtime, user: &str, password: &str) -> bool {
    if runtime.auth.is_empty() {
        return true;
    }
    runtime
        .auth
        .iter()
        .any(|(name, pass)| name == user && pass == password)
}

pub fn chain_for(runtime: &Runtime, name: &str) -> String {
    let mut seen = HashSet::new();
    let mut parts = Vec::new();
    let mut current = name.to_string();
    while seen.insert(current.clone()) {
        parts.push(current.clone());
        if current == "DIRECT" || current == "REJECT" {
            break;
        }
        if let Some(group) = runtime.groups.get(&current) {
            current = match group.config.kind {
                GroupKind::Select => group.selected.lock().clone(),
                GroupKind::UrlTest | GroupKind::Fallback => {
                    let winner = group.winner.lock().clone();
                    if winner.is_empty() {
                        group
                            .config
                            .proxies
                            .first()
                            .cloned()
                            .unwrap_or_else(|| "DIRECT".into())
                    } else {
                        winner
                    }
                }
                GroupKind::LoadBalance => break,
            };
            continue;
        }
        break;
    }
    parts.join(" → ")
}
