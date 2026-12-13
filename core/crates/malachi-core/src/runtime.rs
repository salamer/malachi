use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use parking_lot::Mutex;
use subtle::ConstantTimeEq;

use crate::addr::{Network, Target};
use crate::config::{
    Config, DnsFailure, GroupConfig, GroupKind, LbStrategy, Mode, ProxyConfig, bind_ip,
};
use crate::dns::{DnsEngine, DnsPlan};
use crate::geoip::GeoIpCn;
use crate::outbound::{
    AnyTlsPool, AnyTlsSettings, Conn, DirectUdp, SocksUdp, SsMethod, SsUdp, TrojanUdp,
    UdpTransport, VlessUdp, connect_direct_tcp, connect_http, connect_socks_tcp, connect_ss_tcp,
    connect_trojan_tcp, connect_vless_tcp, prepare_ss_key,
};
use crate::rules::{MatchResult, Meta, Rule};
use crate::snapshot::{GroupSnap, ProxySnap, RuleSnap};
use crate::{Result, bail};

pub struct Runtime {
    pub proxies: HashMap<String, Leaf>,
    pub proxy_order: Vec<String>,
    pub groups: HashMap<String, GroupRt>,
    pub group_order: Vec<String>,
    pub rules: Vec<Rule>,
    pub rule_sets: crate::rule_index::RuleSets,
    pub geoip_cn: GeoIpCn,
    pub bypass: Vec<String>,
    pub bind: IpAddr,
    pub http_port: Option<u16>,
    pub socks_port: Option<u16>,
    pub mixed_port: Option<u16>,
    pub allow_lan: bool,
    pub lan_allowed: Vec<ipnet::IpNet>,
    pub dns: DnsPlan,
    pub config_mode: Mode,
    pub probe_url: String,
    dns_failure: DnsFailure,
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
    pub first_use: tokio::sync::Notify,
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
pub struct Decision<'a> {
    pub policy: &'a str,
    pub rule: &'a str,
    pub unmatched: bool,
}

impl Runtime {
    pub fn compile(config: &Config, saved: &HashMap<String, String>) -> Result<Self> {
        let bind = bind_ip(config)?;
        let mut proxies = HashMap::new();
        let mut proxy_order = Vec::new();
        for proxy in &config.proxies {
            proxy_order.push(proxy.name().to_string());
            proxies.insert(proxy.name().to_string(), leaf_from(proxy, config)?);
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
            let synthetic = GroupConfig {
                name: "GLOBAL".into(),
                kind: GroupKind::Select,
                proxies: members,
                url: config.probe_url.clone(),
                interval: std::time::Duration::from_secs(300),
                timeout: std::time::Duration::from_secs(5),
                tolerance: 50,
                lazy: true,
                strategy: LbStrategy::ConsistentHashing,
                expected_status: Vec::new(),
                disable_udp: false,
            };
            group_order.insert(0, "GLOBAL".into());
            groups.insert("GLOBAL".into(), group_rt(&synthetic, saved));
        }
        Ok(Self {
            proxies,
            proxy_order,
            groups,
            group_order,
            rules: config.rules.clone(),
            rule_sets: config.rule_sets.clone(),
            geoip_cn: config.geoip_cn.clone(),
            bypass: config.bypass.clone(),
            bind,
            http_port: config.http_port,
            socks_port: config.socks_port,
            mixed_port: config.mixed_port,
            allow_lan: config.allow_lan,
            lan_allowed: config.lan_allowed.clone(),
            dns: DnsPlan::from_config(&config.dns, &config.hosts)?,
            config_mode: config.mode,
            probe_url: config.probe_url.clone(),
            dns_failure: config.dns_failure,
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

    pub fn proxy_snap(
        &self,
        name: &str,
        delay: Option<&crate::snapshot::DelaySnap>,
    ) -> Option<ProxySnap> {
        let leaf = self.proxies.get(name)?;
        Some(ProxySnap {
            name: name.into(),
            kind: leaf.kind().into(),
            server: leaf.server().into(),
            port: leaf.port(),
            delay_ms: delay.and_then(|sample| sample.delay_ms),
            delay_sample_id: delay.map(|sample| sample.sample_id),
            error: delay.map_or_else(String::new, |sample| sample.error.clone()),
            udp: leaf.udp(),
        })
    }

    pub fn group_snap(&self, name: &str) -> Option<GroupSnap> {
        let group = self.groups.get(name)?;
        let now = match group.config.kind {
            GroupKind::Select => group.selected.lock().clone(),
            GroupKind::UrlTest | GroupKind::Fallback => group.winner.lock().clone(),
            GroupKind::LoadBalance => group.config.strategy.as_str().into(),
        };
        Some(GroupSnap {
            name: name.into(),
            kind: group.config.kind.as_str().into(),
            now,
            member_count: group.config.proxies.len(),
        })
    }

    pub fn rule_snap(rule: &Rule) -> RuleSnap {
        RuleSnap {
            kind: rule.kind.name().into(),
            payload: rule.kind.payload(),
            target: rule.target.clone(),
            text: rule.text.clone(),
        }
    }

    pub fn close_idle_sessions(&self) {
        for leaf in self.proxies.values() {
            if let Leaf::AnyTls { pool, .. } = leaf {
                pool.close_idle();
            }
        }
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
        first_use: tokio::sync::Notify::new(),
    }
}

fn leaf_from(proxy: &ProxyConfig, config: &Config) -> Result<Leaf> {
    let ipv6 = config.ipv6;
    let server_of = |server: &str| -> Result<String> {
        if config.host_for_proxy {
            let host = rewrite_proxy_host(server, &config.host_aliases)?;
            if let Some(ips) = config.hosts.get(&host) {
                return ips
                    .iter()
                    .find(|ip| ipv6 || ip.is_ipv4())
                    .map(ToString::to_string)
                    .ok_or_else(|| crate::Error::new("节点的 Host 映射没有可用地址"));
            }
            return Ok(host);
        }
        Ok(server.to_owned())
    };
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
            let server = server_of(server)?;
            Ok(Leaf::Shadowsocks {
                server,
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
        } => {
            let original = server;
            let server = server_of(server)?;
            Ok(Leaf::Trojan {
                server: server.clone(),
                port: *port,
                password: password.clone(),
                tls: finish_tls(tls, original),
                udp: *udp,
            })
        }
        ProxyConfig::Vless {
            server,
            port,
            uuid,
            tls,
            udp,
            ..
        } => {
            let original = server;
            let server = server_of(server)?;
            Ok(Leaf::Vless {
                server: server.clone(),
                port: *port,
                uuid: uuid.clone(),
                tls: finish_tls(tls, original),
                udp: *udp,
            })
        }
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
            let original = server;
            let server = server_of(server)?;
            let tls = finish_tls(tls, original);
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
        } => {
            let original = server;
            let server = server_of(server)?;
            Ok(Leaf::Http {
                server: server.clone(),
                port: *port,
                username: username.clone(),
                password: password.clone(),
                tls: finish_tls(tls, original),
            })
        }
        ProxyConfig::Socks {
            server,
            port,
            username,
            password,
            tls,
            udp,
            ..
        } => {
            let original = server;
            let server = server_of(server)?;
            Ok(Leaf::Socks {
                server: server.clone(),
                port: *port,
                username: username.clone(),
                password: password.clone(),
                tls: finish_tls(tls, original),
                udp: *udp,
            })
        }
    }
}

fn rewrite_proxy_host(server: &str, aliases: &HashMap<String, String>) -> Result<String> {
    let mut current = server.trim_end_matches('.').to_ascii_lowercase();
    let mut seen = HashSet::new();
    for _ in 0..8 {
        if !seen.insert(current.clone()) {
            bail!("节点 Host 映射存在循环");
        }
        let Some(next) = aliases.get(&current) else {
            return Ok(current);
        };
        current = next.trim_end_matches('.').to_ascii_lowercase();
    }
    if aliases.contains_key(&current) {
        bail!("节点 Host 映射超过 8 层");
    }
    Ok(current)
}

fn finish_tls(tls: &crate::config::TlsOptions, server: &str) -> crate::config::TlsOptions {
    let mut tls = tls.clone();
    if tls.sni.is_empty() && server.parse::<IpAddr>().is_err() {
        tls.sni = server.to_string();
    }
    tls
}

pub async fn choose<'a>(
    runtime: &'a Runtime,
    dns: &DnsEngine,
    mode: Mode,
    meta: &Meta,
) -> Result<Decision<'a>> {
    if mode != Mode::Rule {
        let (policy, rule) = if mode == Mode::Direct {
            ("DIRECT", "模式 direct")
        } else {
            ("GLOBAL", "模式 global")
        };
        return Ok(Decision {
            policy,
            rule,
            unmatched: false,
        });
    }
    let mut resolved = Vec::new();
    let mut looked_up = false;
    let owned;
    let host = match &meta.target.host {
        crate::addr::Host::Domain(s) if !s.bytes().any(|b| b.is_ascii_uppercase()) => {
            s.trim_end_matches('.')
        }
        _ => {
            owned = meta
                .target
                .host_display()
                .trim_end_matches('.')
                .to_ascii_lowercase();
            &owned
        }
    };
    for rule in &runtime.rules {
        let decide =
            |ips: &[IpAddr]| rule.decide(meta, host, ips, &runtime.rule_sets, &runtime.geoip_cn);
        let mut matched = decide(&resolved);
        if matched == MatchResult::NeedResolve && !looked_up {
            looked_up = true;
            match dns.lookup(host, runtime.ipv6).await {
                Ok(ips) => {
                    resolved = ips;
                    matched = decide(&resolved);
                }
                Err(err) => match runtime.dns_failure {
                    DnsFailure::Continue => continue,
                    DnsFailure::Reject => return Err(err.as_kind(crate::ErrorKind::Network)),
                    DnsFailure::Final => {
                        if let Some(last) = runtime
                            .rules
                            .last()
                            .filter(|r| matches!(r.kind, crate::rules::RuleKind::Match))
                        {
                            return Ok(Decision {
                                policy: last.target(),
                                rule: "FINAL,dns-failed",
                                unmatched: false,
                            });
                        }
                        return Err(err.as_kind(crate::ErrorKind::Network));
                    }
                },
            }
        }
        if matched == MatchResult::Hit {
            return Ok(Decision {
                policy: rule.target(),
                rule: rule.text(),
                unmatched: false,
            });
        }
    }
    Ok(Decision {
        policy: "DIRECT",
        rule: "未命中",
        unmatched: true,
    })
}

pub const MAX_ROUTE_ATTEMPTS: usize = 8;

pub fn routes(
    runtime: &Runtime,
    policy: &str,
    target: &Target,
    network: Network,
) -> Vec<Vec<String>> {
    let mut plan = RoutePlan {
        runtime,
        network,
        host: target.host_display(),
        routes: Vec::new(),
        path: Vec::new(),
        remaining: 4096,
    };
    plan.push(policy);
    plan.routes
}

struct RoutePlan<'a> {
    runtime: &'a Runtime,
    network: Network,
    host: String,
    routes: Vec<Vec<String>>,
    path: Vec<String>,
    remaining: usize,
}

impl RoutePlan<'_> {
    fn push(&mut self, name: &str) {
        if self.routes.len() >= MAX_ROUTE_ATTEMPTS || self.remaining == 0 {
            return;
        }
        self.remaining -= 1;
        self.path.push(name.to_owned());
        match self.runtime.groups.get(name) {
            Some(group) if self.network != Network::Udp || !group.config.disable_udp => {
                self.push_group(group);
            }
            None => {
                let supported = self.network == Network::Tcp
                    || matches!(name, "DIRECT" | "REJECT")
                    || self.runtime.proxies.get(name).is_some_and(Leaf::udp);
                if supported
                    && !self
                        .routes
                        .iter()
                        .any(|route| route.last() == self.path.last())
                {
                    self.routes.push(self.path.clone());
                }
            }
            _ => {}
        }
        self.path.pop();
    }

    fn push_group(&mut self, group: &GroupRt) {
        let members = &group.config.proxies;
        match group.config.kind {
            GroupKind::Select => self.push(&group.selected.lock().clone()),
            GroupKind::UrlTest | GroupKind::Fallback => {
                if !group.used.swap(true, Ordering::Relaxed) {
                    group.first_use.notify_one();
                }
                let winner = group.winner.lock().clone();
                if !winner.is_empty() {
                    self.push(&winner);
                }
                for member in members.iter().filter(|member| **member != winner) {
                    if self.routes.len() == MAX_ROUTE_ATTEMPTS || self.remaining == 0 {
                        break;
                    }
                    self.push(member);
                }
            }
            GroupKind::LoadBalance => {
                let chosen = match group.config.strategy {
                    LbStrategy::RoundRobin => {
                        let index =
                            group.rr.fetch_add(1, Ordering::Relaxed) as usize % members.len();
                        &members[index]
                    }
                    LbStrategy::ConsistentHashing => members
                        .iter()
                        .max_by_key(|member| rendezvous(&self.host, member))
                        .expect("validated members"),
                };
                self.push(chosen);
            }
        }
    }
}

fn rendezvous(host: &str, member: &str) -> u64 {
    let mut input = blake3::Hasher::new();
    input.update(host.as_bytes());
    input.update(&[0]);
    input.update(member.as_bytes());
    let hash = input.finalize();
    u64::from_le_bytes(hash.as_bytes()[..8].try_into().expect("hash prefix"))
}

pub async fn dial_tcp_leaf(
    runtime: &Runtime,
    dns: &Arc<DnsEngine>,
    name: &str,
    target: &Target,
) -> Result<Conn> {
    if name == "DIRECT" {
        return connect_direct_tcp(dns, target, runtime.ipv6).await;
    }
    let Some(leaf) = runtime.proxies.get(name) else {
        bail!("无法拨号：{name}");
    };
    match leaf {
        Leaf::Shadowsocks {
            server,
            port,
            method,
            key,
            ..
        } => {
            let tcp = crate::tlsutil::connect_host(server, *port, runtime.ipv6).await?;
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

pub async fn dial_udp_leaf(
    runtime: &Runtime,
    dns: &Arc<DnsEngine>,
    name: &str,
    target: &Target,
) -> Result<UdpTransport> {
    if name == "DIRECT" {
        return Ok(UdpTransport::Direct(
            DirectUdp::connect(dns, target, runtime.ipv6).await?,
        ));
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
        } => Ok(UdpTransport::Vless(
            VlessUdp::connect(server, *port, uuid, tls, target, runtime.ipv6).await?,
        )),
        Leaf::AnyTls { pool, .. } => Ok(UdpTransport::AnyTls(pool.open_udp(target).await?)),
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
        .any(|(name, pass)| name == user && bool::from(pass.as_bytes().ct_eq(password.as_bytes())))
}
