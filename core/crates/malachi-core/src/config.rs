use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use ipnet::IpNet;
use serde_yaml::Value;

use crate::rules::Rule;
use crate::{bail, Error, Result};

#[derive(Clone, Debug)]
pub struct ListenOverride {
    pub http: Option<u16>,
    pub socks: Option<u16>,
    pub mixed: Option<u16>,
    pub allow_lan: Option<bool>,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub http_port: Option<u16>,
    pub socks_port: Option<u16>,
    pub mixed_port: Option<u16>,
    pub allow_lan: bool,
    pub bind_address: Option<IpAddr>,
    pub lan_allowed: Vec<IpNet>,
    pub mode: Mode,
    pub log_level: LogLevel,
    pub ipv6: bool,
    pub authentication: Vec<(String, String)>,
    pub hosts: HashMap<String, Vec<IpAddr>>,
    pub dns: DnsConfig,
    pub proxies: Vec<ProxyConfig>,
    pub groups: Vec<GroupConfig>,
    pub rules: Vec<Rule>,
    pub warnings: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Rule,
    Global,
    Direct,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Rule => "rule",
            Mode::Global => "global",
            Mode::Direct => "direct",
        }
    }

    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "rule" => Ok(Mode::Rule),
            "global" => Ok(Mode::Global),
            "direct" => Ok(Mode::Direct),
            other => bail!("不支持的模式 \"{other}\"，只能是 rule、global 或 direct"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    Debug,
    Info,
    Warning,
    Error,
    Silent,
}

impl LogLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            LogLevel::Debug => "debug",
            LogLevel::Info => "info",
            LogLevel::Warning => "warning",
            LogLevel::Error => "error",
            LogLevel::Silent => "silent",
        }
    }

    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "debug" | "trace" => Ok(LogLevel::Debug),
            "info" => Ok(LogLevel::Info),
            "warning" | "warn" => Ok(LogLevel::Warning),
            "error" => Ok(LogLevel::Error),
            "silent" | "off" => Ok(LogLevel::Silent),
            other => bail!("不支持的日志级别 \"{other}\""),
        }
    }
}

#[derive(Clone, Debug)]
pub struct DnsConfig {
    pub enable: bool,
    pub listen: String,
    pub enhanced_mode: EnhancedMode,
    pub fake_ip_range: String,
    pub fake_ip_filter: Vec<String>,
    pub nameserver: Vec<String>,
    pub fallback: Vec<String>,
    pub default_nameserver: Vec<String>,
    pub nameserver_policy: Vec<(String, Vec<String>)>,
    pub respect_rules: bool,
    pub ipv6: bool,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            enable: false,
            listen: "127.0.0.1:1053".into(),
            enhanced_mode: EnhancedMode::RedirHost,
            fake_ip_range: "198.18.0.1/16".into(),
            fake_ip_filter: Vec::new(),
            nameserver: vec!["1.1.1.1".into(), "8.8.8.8".into()],
            fallback: Vec::new(),
            default_nameserver: vec!["1.1.1.1".into(), "8.8.8.8".into()],
            nameserver_policy: Vec::new(),
            respect_rules: false,
            ipv6: false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnhancedMode {
    FakeIp,
    RedirHost,
}

#[derive(Clone, Debug)]
pub struct TlsOptions {
    pub enabled: bool,
    pub sni: String,
    pub skip_cert_verify: bool,
    pub alpn: Vec<String>,
}

impl Default for TlsOptions {
    fn default() -> Self {
        Self {
            enabled: false,
            sni: String::new(),
            skip_cert_verify: false,
            alpn: Vec::new(),
        }
    }
}

#[derive(Clone, Debug)]
pub enum ProxyConfig {
    Shadowsocks {
        name: String,
        server: String,
        port: u16,
        cipher: String,
        password: String,
        udp: bool,
    },
    Trojan {
        name: String,
        server: String,
        port: u16,
        password: String,
        tls: TlsOptions,
        udp: bool,
    },
    Vless {
        name: String,
        server: String,
        port: u16,
        uuid: String,
        tls: TlsOptions,
        udp: bool,
    },
    AnyTls {
        name: String,
        server: String,
        port: u16,
        password: String,
        tls: TlsOptions,
        udp: bool,
        idle_check: Duration,
        idle_timeout: Duration,
        min_idle: usize,
    },
    Http {
        name: String,
        server: String,
        port: u16,
        username: String,
        password: String,
        tls: TlsOptions,
    },
    Socks {
        name: String,
        server: String,
        port: u16,
        username: String,
        password: String,
        tls: TlsOptions,
        udp: bool,
    },
}

impl ProxyConfig {
    pub fn name(&self) -> &str {
        match self {
            ProxyConfig::Shadowsocks { name, .. }
            | ProxyConfig::Trojan { name, .. }
            | ProxyConfig::Vless { name, .. }
            | ProxyConfig::AnyTls { name, .. }
            | ProxyConfig::Http { name, .. }
            | ProxyConfig::Socks { name, .. } => name,
        }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            ProxyConfig::Shadowsocks { .. } => "shadowsocks",
            ProxyConfig::Trojan { .. } => "trojan",
            ProxyConfig::Vless { .. } => "vless",
            ProxyConfig::AnyTls { .. } => "anytls",
            ProxyConfig::Http { .. } => "http",
            ProxyConfig::Socks { .. } => "socks5",
        }
    }

    pub fn server(&self) -> &str {
        match self {
            ProxyConfig::Shadowsocks { server, .. }
            | ProxyConfig::Trojan { server, .. }
            | ProxyConfig::Vless { server, .. }
            | ProxyConfig::AnyTls { server, .. }
            | ProxyConfig::Http { server, .. }
            | ProxyConfig::Socks { server, .. } => server,
        }
    }

    pub fn port(&self) -> u16 {
        match self {
            ProxyConfig::Shadowsocks { port, .. }
            | ProxyConfig::Trojan { port, .. }
            | ProxyConfig::Vless { port, .. }
            | ProxyConfig::AnyTls { port, .. }
            | ProxyConfig::Http { port, .. }
            | ProxyConfig::Socks { port, .. } => *port,
        }
    }

    pub fn udp(&self) -> bool {
        match self {
            ProxyConfig::Shadowsocks { udp, .. }
            | ProxyConfig::Trojan { udp, .. }
            | ProxyConfig::Vless { udp, .. }
            | ProxyConfig::AnyTls { udp, .. }
            | ProxyConfig::Socks { udp, .. } => *udp,
            ProxyConfig::Http { .. } => false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupKind {
    Select,
    UrlTest,
    Fallback,
    LoadBalance,
}

impl GroupKind {
    pub fn as_str(self) -> &'static str {
        match self {
            GroupKind::Select => "select",
            GroupKind::UrlTest => "url-test",
            GroupKind::Fallback => "fallback",
            GroupKind::LoadBalance => "load-balance",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LbStrategy {
    RoundRobin,
    ConsistentHashing,
}

impl LbStrategy {
    pub fn as_str(self) -> &'static str {
        match self {
            LbStrategy::RoundRobin => "round-robin",
            LbStrategy::ConsistentHashing => "consistent-hashing",
        }
    }
}

#[derive(Clone, Debug)]
pub struct GroupConfig {
    pub name: String,
    pub kind: GroupKind,
    pub proxies: Vec<String>,
    pub url: String,
    pub interval: Duration,
    pub timeout: Duration,
    pub tolerance: u64,
    pub lazy: bool,
    pub strategy: LbStrategy,
    pub expected_status: Vec<u16>,
    pub disable_udp: bool,
}

pub fn parse_config(yaml: &str) -> Result<Config> {
    let value: Value = serde_yaml::from_str(yaml)?;
    let Some(root) = value.as_mapping() else {
        bail!("配置根节点必须是映射");
    };
    let mut warnings = Vec::new();
    check_root_keys(root, &mut warnings)?;

    let mut config = Config {
        http_port: optional_port(root, "port")?,
        socks_port: optional_port(root, "socks-port")?,
        mixed_port: optional_port(root, "mixed-port")?,
        allow_lan: optional_bool(root, "allow-lan")?.unwrap_or(false),
        bind_address: None,
        lan_allowed: Vec::new(),
        mode: Mode::Rule,
        log_level: LogLevel::Info,
        ipv6: optional_bool(root, "ipv6")?.unwrap_or(false),
        authentication: Vec::new(),
        hosts: HashMap::new(),
        dns: DnsConfig {
            ipv6: optional_bool(root, "ipv6")?.unwrap_or(false),
            ..DnsConfig::default()
        },
        proxies: Vec::new(),
        groups: Vec::new(),
        rules: Vec::new(),
        warnings,
    };

    if let Some(mode) = optional_string(root, "mode")? {
        config.mode = Mode::parse(&mode)?;
    }
    if let Some(level) = optional_string(root, "log-level")? {
        config.log_level = LogLevel::parse(&level)?;
    }
    if let Some(bind) = optional_string(root, "bind-address")? {
        if bind == "*" {
            config.bind_address = Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        } else {
            config.bind_address = Some(
                bind.parse::<IpAddr>()
                    .map_err(|_| Error::new(format!("bind-address 无法解析：{bind}")))?,
            );
        }
    }
    if let Some(value) = root.get(Value::String("lan-allowed-ips".into())) {
        config.lan_allowed = parse_cidr_list(value, "lan-allowed-ips")?;
    }
    if let Some(value) = root.get(Value::String("authentication".into())) {
        config.authentication = parse_authentication(value)?;
    }
    if let Some(value) = root.get(Value::String("hosts".into())) {
        config.hosts = parse_hosts(value)?;
    }
    if let Some(value) = root.get(Value::String("dns".into())) {
        config.dns = parse_dns(value, config.ipv6)?;
    }
    if let Some(value) = root.get(Value::String("proxies".into())) {
        config.proxies = parse_proxies(value)?;
    }
    if let Some(value) = root.get(Value::String("proxy-groups".into())) {
        config.groups = parse_groups(value)?;
    }
    if let Some(value) = root.get(Value::String("rules".into())) {
        config.rules = parse_rules(value)?;
    }

    validate_semantics(&config)?;
    Ok(config)
}

pub fn apply_listen_override(config: &mut Config, listen: &ListenOverride) {
    if let Some(port) = listen.http {
        config.http_port = nonzero(port);
    }
    if let Some(port) = listen.socks {
        config.socks_port = nonzero(port);
    }
    if let Some(port) = listen.mixed {
        config.mixed_port = nonzero(port);
    }
    if let Some(allow) = listen.allow_lan {
        config.allow_lan = allow;
    }
}

fn nonzero(port: u16) -> Option<u16> {
    if port == 0 {
        None
    } else {
        Some(port)
    }
}

fn validate_semantics(config: &Config) -> Result<()> {
    if let Some(ip) = config.bind_address {
        if !config.allow_lan && !ip.is_loopback() && !ip.is_unspecified() {
            bail!("allow-lan 为 false 时不能把 bind-address 设为 {ip}");
        }
    }
    let mut ports = Vec::new();
    for (name, port) in [
        ("port", config.http_port),
        ("socks-port", config.socks_port),
        ("mixed-port", config.mixed_port),
    ] {
        if let Some(port) = port {
            if ports.iter().any(|(_, existing)| *existing == port) {
                bail!("{name} 与其他监听端口重复：{port}");
            }
            ports.push((name, port));
        }
    }

    let mut names = HashSet::new();
    for proxy in &config.proxies {
        let name = proxy.name();
        if name.eq_ignore_ascii_case("DIRECT") || name.eq_ignore_ascii_case("REJECT") {
            bail!("节点名 \"{name}\" 是保留字");
        }
        if name == "GLOBAL" {
            bail!("节点名 GLOBAL 被全局模式占用");
        }
        if !names.insert(name.to_string()) {
            bail!("节点名重复：{name}");
        }
    }
    let mut group_names = HashSet::new();
    for group in &config.groups {
        if group.name.eq_ignore_ascii_case("DIRECT") || group.name.eq_ignore_ascii_case("REJECT")
        {
            bail!("策略组名 \"{}\" 是保留字", group.name);
        }
        if !group_names.insert(group.name.clone()) {
            bail!("策略组名重复：{}", group.name);
        }
        if names.contains(&group.name) {
            bail!("策略组 \"{}\" 与节点重名", group.name);
        }
        if group.proxies.is_empty() {
            bail!("策略组 \"{}\" 没有成员", group.name);
        }
        for member in &group.proxies {
            if member == "DIRECT" || member == "REJECT" {
                continue;
            }
            let known = names.contains(member)
                || config.groups.iter().any(|item| &item.name == member);
            if !known {
                bail!("策略组 \"{}\" 引用了不存在的成员 \"{member}\"", group.name);
            }
        }
    }
    detect_cycles(config)?;
    for rule in &config.rules {
        let target = rule.target();
        if target != "DIRECT" && target != "REJECT" && !names.contains(target) && !group_names.contains(target)
        {
            bail!("规则 \"{}\" 指向不存在的策略 \"{target}\"", rule.text());
        }
    }
    Ok(())
}

fn detect_cycles(config: &Config) -> Result<()> {
    let mut visiting = HashSet::new();
    let mut visited = HashSet::new();
    for group in &config.groups {
        visit_group(config, &group.name, &mut visiting, &mut visited)?;
    }
    Ok(())
}

fn visit_group(
    config: &Config,
    name: &str,
    visiting: &mut HashSet<String>,
    visited: &mut HashSet<String>,
) -> Result<()> {
    if visited.contains(name) {
        return Ok(());
    }
    if !visiting.insert(name.to_string()) {
        bail!("策略组存在循环引用：{name}");
    }
    if let Some(group) = config.groups.iter().find(|item| item.name == name) {
        for member in &group.proxies {
            if config.groups.iter().any(|item| &item.name == member) {
                visit_group(config, member, visiting, visited)?;
            }
        }
    }
    visiting.remove(name);
    visited.insert(name.to_string());
    Ok(())
}

fn check_root_keys(root: &serde_yaml::Mapping, warnings: &mut Vec<String>) -> Result<()> {
    const FATAL: &[&str] = &[
        "tun",
        "redir-port",
        "tproxy-port",
        "ebpf",
        "iptables",
        "listeners",
        "script",
        "interface-name",
        "routing-mark",
    ];
    const IGNORED: &[&str] = &[
        "external-controller",
        "secret",
        "external-ui",
        "external-ui-url",
        "external-doh-server",
        "profile",
        "experimental",
        "unified-delay",
        "tcp-concurrent",
        "find-process-mode",
        "geodata-mode",
        "geox-url",
        "geo-auto-update",
        "geo-update-interval",
        "geodata-loader",
        "global-client-fingerprint",
        "sniffer",
        "keep-alive-idle",
        "keep-alive-interval",
        "disable-keep-alive",
        "cfw-bypass",
        "cfw-latency-timeout",
        "cfw-latency-url",
        "cfw-conn-break-strategy",
        "cfw-child-process",
    ];
    for key in root.keys() {
        let Some(name) = key.as_str() else {
            continue;
        };
        if FATAL.contains(&name) && !is_empty_value(root.get(key).unwrap()) {
            bail!("不支持的配置项 \"{name}\"。当前版本没有 TUN、透明代理或脚本，配置未生效");
        }
        if name == "proxy-providers" || name == "rule-providers" || name == "sub-rules" {
            if !is_empty_value(root.get(key).unwrap()) {
                bail!("不支持 \"{name}\"。请把节点和规则直接写在配置里，不能静默忽略");
            }
        }
        if name == "skip-auth-prefixes" && !is_empty_value(root.get(key).unwrap()) {
            bail!("不支持 skip-auth-prefixes");
        }
        if IGNORED.contains(&name) {
            warnings.push(format!("已忽略不影响出站选择的字段 {name}"));
        }
    }
    Ok(())
}

fn is_empty_value(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Sequence(items) => items.is_empty(),
        Value::Mapping(items) => items.is_empty(),
        Value::String(text) => text.is_empty(),
        Value::Bool(_) | Value::Number(_) | Value::Tagged(_) => false,
    }
}

fn parse_dns(value: &Value, ipv6: bool) -> Result<DnsConfig> {
    let Some(map) = value.as_mapping() else {
        bail!("dns 必须是映射");
    };
    for key in map.keys() {
        let Some(name) = key.as_str() else {
            continue;
        };
        if matches!(
            name,
            "use-hosts" | "use-system-hosts" | "listen" | "enable" | "ipv6"
                | "enhanced-mode" | "fake-ip-range" | "fake-ip-filter" | "nameserver"
                | "fallback" | "fallback-filter" | "default-nameserver" | "nameserver-policy"
                | "respect-rules" | "proxy-server-nameserver" | "direct-nameserver"
                | "direct-nameserver-follow-policy"
        ) {
            continue;
        }
        if name.contains("geosite") || name.contains("geoip") {
            bail!("DNS 配置包含不支持的字段 {name}");
        }
    }
    if let Some(filter) = map.get(Value::String("fallback-filter".into())) {
        reject_geo_filter(filter)?;
    }
    if map.get(Value::String("proxy-server-nameserver".into())).is_some() {
        bail!("不支持 dns.proxy-server-nameserver");
    }
    let mut dns = DnsConfig {
        enable: optional_bool(map, "enable")?.unwrap_or(false),
        listen: optional_string(map, "listen")?.unwrap_or_else(|| "127.0.0.1:1053".into()),
        enhanced_mode: EnhancedMode::RedirHost,
        fake_ip_range: optional_string(map, "fake-ip-range")?
            .unwrap_or_else(|| "198.18.0.1/16".into()),
        fake_ip_filter: string_list(map, "fake-ip-filter")?,
        nameserver: string_list(map, "nameserver")?,
        fallback: string_list(map, "fallback")?,
        default_nameserver: string_list(map, "default-nameserver")?,
        nameserver_policy: Vec::new(),
        respect_rules: optional_bool(map, "respect-rules")?.unwrap_or(false),
        ipv6: optional_bool(map, "ipv6")?.unwrap_or(ipv6),
    };
    if dns.nameserver.is_empty() {
        dns.nameserver = vec!["1.1.1.1".into(), "8.8.8.8".into()];
    }
    if dns.default_nameserver.is_empty() {
        dns.default_nameserver = vec!["1.1.1.1".into(), "8.8.8.8".into()];
    }
    if let Some(mode) = optional_string(map, "enhanced-mode")? {
        dns.enhanced_mode = match mode.to_ascii_lowercase().as_str() {
            "fake-ip" => EnhancedMode::FakeIp,
            "redir-host" => EnhancedMode::RedirHost,
            other => bail!("不支持的 dns.enhanced-mode \"{other}\""),
        };
    }
    validate_dns_server_list(&dns.nameserver, "nameserver")?;
    validate_dns_server_list(&dns.fallback, "fallback")?;
    validate_dns_server_list(&dns.default_nameserver, "default-nameserver")?;
    for filter in &dns.fake_ip_filter {
        if filter.to_ascii_lowercase().contains("geosite:") || filter.to_ascii_lowercase().contains("geoip:")
        {
            bail!("fake-ip-filter 不支持 \"{filter}\"。请改成域名或通配符");
        }
    }
    parse_fake_range(&dns.fake_ip_range)?;
    if let Some(policy) = map.get(Value::String("nameserver-policy".into())) {
        let Some(mapping) = policy.as_mapping() else {
            bail!("nameserver-policy 必须是映射");
        };
        for (key, value) in mapping {
            let Some(pattern) = key.as_str() else {
                bail!("nameserver-policy 的键必须是字符串");
            };
            let lower = pattern.to_ascii_lowercase();
            if lower.contains("geosite:") || lower.contains("geoip:") {
                bail!("不支持的 nameserver-policy \"{pattern}\"");
            }
            let servers = match value {
                Value::Sequence(_) => strings_from_sequence(value, "nameserver-policy")?,
                Value::String(text) => vec![text.clone()],
                _ => bail!("nameserver-policy.{pattern} 必须是字符串或列表"),
            };
            validate_dns_server_list(&servers, "nameserver-policy")?;
            dns.nameserver_policy.push((pattern.to_string(), servers));
        }
    }
    if !dns.listen.is_empty() {
        parse_host_port(&dns.listen, 53).map_err(|err| {
            Error::new(format!("dns.listen 无效：{}", err.message))
        })?;
    }
    if dns.respect_rules {
        bail!("不支持 dns.respect-rules: true。打开后 DNS 会改走出站策略，当前版本不会把它悄悄改成直连");
    }
    Ok(dns)
}

pub fn parse_fake_range(value: &str) -> Result<(Ipv4Addr, u8)> {
    let Some((addr, prefix)) = value.split_once('/') else {
        bail!("fake-ip-range 必须是 IPv4 CIDR，例如 198.18.0.1/16");
    };
    let addr: Ipv4Addr = addr
        .parse()
        .map_err(|_| Error::new(format!("fake-ip-range 地址无效：{value}")))?;
    let prefix: u8 = prefix
        .parse()
        .map_err(|_| Error::new(format!("fake-ip-range 前缀无效：{value}")))?;
    if prefix > 32 || prefix == 0 {
        bail!("fake-ip-range 前缀必须在 1 到 32 之间");
    }
    let mask = u32::MAX << (32 - prefix);
    let network = Ipv4Addr::from(u32::from(addr) & mask);
    Ok((network, prefix))
}

fn reject_geo_filter(value: &Value) -> Result<()> {
    let Some(map) = value.as_mapping() else {
        bail!("fallback-filter 必须是映射");
    };
    if optional_bool(map, "geoip")?.unwrap_or(false) {
        bail!("不支持 dns.fallback-filter.geoip。去掉 GeoIP 过滤后再加载，不能把它当成直连");
    }
    if map.get(Value::String("geoip-code".into())).is_some()
        || map.get(Value::String("geosite".into())).is_some()
    {
        bail!("不支持 dns.fallback-filter 里的 GeoIP / GeoSite");
    }
    Ok(())
}

fn validate_dns_server_list(list: &[String], field: &str) -> Result<()> {
    for item in list {
        validate_dns_server(item).map_err(|err| Error::new(format!("dns.{field} \"{item}\"：{}", err.message)))?;
    }
    Ok(())
}

pub fn validate_dns_server(item: &str) -> Result<()> {
    let lower = item.to_ascii_lowercase();
    if lower.contains("geosite:") || lower.contains("geoip:") {
        bail!("不支持 Geo 数据库");
    }
    if lower.starts_with("dhcp://") || lower.starts_with("quic://") {
        bail!("不支持该 DNS 方案");
    }
    if lower == "system" {
        return Ok(());
    }
    if lower.starts_with("https://") {
        let url = url::Url::parse(item).map_err(|err| Error::new(format!("DoH 地址无效：{err}")))?;
        if url.host_str().is_none() {
            bail!("DoH 地址缺少主机名");
        }
        return Ok(());
    }
    if let Some(rest) = lower
        .strip_prefix("udp://")
        .or_else(|| lower.strip_prefix("tcp://"))
        .or_else(|| lower.strip_prefix("tls://"))
    {
        let original = &item[item.len() - rest.len()..];
        parse_host_port(original, if lower.starts_with("tls://") { 853 } else { 53 })?;
        return Ok(());
    }
    if item.contains("://") {
        bail!("不支持的 DNS 方案");
    }
    parse_host_port(item, 53)?;
    Ok(())
}

pub fn parse_host_port(value: &str, default_port: u16) -> Result<(String, u16)> {
    if let Some(rest) = value.strip_prefix('[') {
        let Some((host, port)) = rest.split_once("]:") else {
            if rest.ends_with(']') {
                return Ok((rest.trim_end_matches(']').to_string(), default_port));
            }
            bail!("无法解析地址 {value}");
        };
        let port: u16 = port
            .parse()
            .map_err(|_| Error::new(format!("端口无效：{port}")))?;
        return Ok((host.to_string(), port));
    }
    if let Some((host, port)) = value.rsplit_once(':') {
        if !host.is_empty() && !port.is_empty() && !host.contains(':') {
            let port: u16 = port
                .parse()
                .map_err(|_| Error::new(format!("端口无效：{port}")))?;
            return Ok((host.to_string(), port));
        }
    }
    if value.is_empty() {
        bail!("地址为空");
    }
    Ok((value.to_string(), default_port))
}

fn parse_proxies(value: &Value) -> Result<Vec<ProxyConfig>> {
    let Some(list) = value.as_sequence() else {
        bail!("proxies 必须是列表");
    };
    let mut proxies = Vec::new();
    for item in list {
        proxies.push(parse_proxy(item)?);
    }
    Ok(proxies)
}

fn parse_proxy(value: &Value) -> Result<ProxyConfig> {
    let Some(map) = value.as_mapping() else {
        bail!("代理节点必须是映射");
    };
    let kind = required_string(map, "type")?;
    let name = required_string(map, "name")?;
    reject_proxy_features(map, &name)?;
    let server = required_string(map, "server")?;
    let port = required_port(map, "port")?;
    let udp = optional_bool(map, "udp")?.unwrap_or(true);
    match kind.to_ascii_lowercase().as_str() {
        "ss" | "shadowsocks" => {
            let cipher = required_string(map, "cipher")?;
            let password = required_scalar(map, "password")?;
            validate_ss_cipher(&cipher)?;
            if cipher.starts_with("2022-") && password.contains(':') {
                bail!("节点 {name} 使用了 Shadowsocks 2022 多用户身份头（iPSK:uPSK），当前版本只接受单个 PSK");
            }
            Ok(ProxyConfig::Shadowsocks {
                name,
                server,
                port,
                cipher,
                password,
                udp,
            })
        }
        "trojan" => Ok(ProxyConfig::Trojan {
            name,
            server,
            port,
            password: required_scalar(map, "password")?,
            tls: parse_tls(map, true)?,
            udp,
        }),
        "vless" => {
            let flow = optional_string(map, "flow")?.unwrap_or_default();
            if !flow.is_empty() {
                bail!("节点 {name} 的 VLESS flow \"{flow}\" 不属于基础 VLESS");
            }
            if let Some(encryption) = optional_string(map, "encryption")? {
                if !encryption.is_empty() && encryption != "none" {
                    bail!("节点 {name} 的 VLESS encryption \"{encryption}\" 不受支持");
                }
            }
            let network = optional_string(map, "network")?.unwrap_or_else(|| "tcp".into());
            if network != "tcp" && network != "raw" {
                bail!("节点 {name} 的 VLESS 传输 \"{network}\" 不受支持，只实现了基础 TCP");
            }
            let uuid = required_string(map, "uuid")?;
            uuid::Uuid::parse_str(&uuid)
                .map_err(|_| Error::new(format!("节点 {name} 的 UUID 无效")))?;
            let mut tls = parse_tls(map, false)?;
            if optional_bool(map, "tls")?.unwrap_or(false) {
                tls.enabled = true;
            }
            Ok(ProxyConfig::Vless {
                name,
                server,
                port,
                uuid,
                tls,
                udp,
            })
        }
        "anytls" => {
            let mut tls = parse_tls(map, true)?;
            tls.enabled = true;
            Ok(ProxyConfig::AnyTls {
                name,
                server,
                port,
                password: required_scalar(map, "password")?,
                tls,
                udp,
                idle_check: duration_field(map, "idle-session-check-interval", 30)?,
                idle_timeout: duration_field(map, "idle-session-timeout", 30)?,
                min_idle: optional_u64(map, "min-idle-session")?.unwrap_or(0) as usize,
            })
        }
        "http" => {
            let mut tls = parse_tls(map, false)?;
            if optional_bool(map, "tls")?.unwrap_or(false) {
                tls.enabled = true;
            }
            Ok(ProxyConfig::Http {
                name,
                server,
                port,
                username: optional_scalar(map, "username")?.unwrap_or_default(),
                password: optional_scalar(map, "password")?.unwrap_or_default(),
                tls,
            })
        }
        "socks" | "socks5" => {
            let mut tls = parse_tls(map, false)?;
            if optional_bool(map, "tls")?.unwrap_or(false) {
                tls.enabled = true;
            }
            Ok(ProxyConfig::Socks {
                name,
                server,
                port,
                username: optional_scalar(map, "username")?.unwrap_or_default(),
                password: optional_scalar(map, "password")?.unwrap_or_default(),
                tls,
                udp,
            })
        }
        "vmess" | "vless-reality" | "hysteria" | "hysteria2" | "tuic" | "wireguard" | "ssh"
        | "mieru" | "snell" | "trojan-go" => {
            bail!("节点 {name} 的类型 \"{kind}\" 不受支持，配置未生效")
        }
        other => bail!("节点 {name} 的类型 \"{other}\" 不受支持，配置未生效"),
    }
}

fn validate_ss_cipher(cipher: &str) -> Result<()> {
    match cipher.to_ascii_lowercase().as_str() {
        "aes-128-gcm" | "aes-256-gcm" | "chacha20-ietf-poly1305" | "chacha20-poly1305"
        | "2022-blake3-aes-128-gcm" | "2022-blake3-aes-256-gcm" => Ok(()),
        other => bail!("不支持的 Shadowsocks 加密方式 \"{other}\"。支持 AEAD 与 2022-blake3-aes-128/256-gcm"),
    }
}

fn reject_proxy_features(map: &serde_yaml::Mapping, name: &str) -> Result<()> {
    const FATAL: &[&str] = &[
        "plugin",
        "plugin-opts",
        "obfs",
        "obfs-opts",
        "ws-opts",
        "grpc-opts",
        "h2-opts",
        "http-opts",
        "reality-opts",
        "smux",
        "brutal-opts",
        "dialer-proxy",
        "interface-name",
        "routing-mark",
    ];
    for key in FATAL {
        if map.get(Value::String((*key).into())).is_some() {
            bail!("节点 {name} 使用了不支持的字段 {key}");
        }
    }
    if optional_bool(map, "udp-over-tcp")?.unwrap_or(false) {
        bail!("节点 {name} 打开了 udp-over-tcp，当前版本不支持该选项");
    }
    if let Some(network) = optional_string(map, "network")? {
        let lower = network.to_ascii_lowercase();
        if lower != "tcp" && lower != "raw" {
            bail!("节点 {name} 的传输 \"{network}\" 不受支持");
        }
    }
    Ok(())
}

fn parse_tls(map: &serde_yaml::Mapping, default_enabled: bool) -> Result<TlsOptions> {
    let mut tls = TlsOptions {
        enabled: default_enabled,
        sni: optional_string(map, "sni")?
            .or(optional_string(map, "servername")?)
            .unwrap_or_default(),
        skip_cert_verify: optional_bool(map, "skip-cert-verify")?.unwrap_or(false),
        alpn: string_list(map, "alpn")?,
    };
    if tls.sni.is_empty() {
        if let Some(peer) = optional_string(map, "peer")? {
            tls.sni = peer;
        }
    }
    let _ = tls;
    Ok(TlsOptions {
        enabled: default_enabled,
        sni: optional_string(map, "sni")?
            .or(optional_string(map, "servername")?)
            .unwrap_or_default(),
        skip_cert_verify: optional_bool(map, "skip-cert-verify")?.unwrap_or(false),
        alpn: string_list(map, "alpn")?,
    })
}

fn parse_groups(value: &Value) -> Result<Vec<GroupConfig>> {
    let Some(list) = value.as_sequence() else {
        bail!("proxy-groups 必须是列表");
    };
    let mut groups = Vec::new();
    for item in list {
        groups.push(parse_group(item)?);
    }
    Ok(groups)
}

fn parse_group(value: &Value) -> Result<GroupConfig> {
    let Some(map) = value.as_mapping() else {
        bail!("策略组必须是映射");
    };
    if map.get(Value::String("use".into())).is_some()
        || optional_bool(map, "include-all")?.unwrap_or(false)
        || optional_bool(map, "include-all-proxies")?.unwrap_or(false)
    {
        bail!(
            "策略组 \"{}\" 使用了代理集合（use / include-all），当前版本不支持",
            optional_string(map, "name")?.unwrap_or_default()
        );
    }
    let name = required_string(map, "name")?;
    let kind_text = required_string(map, "type")?;
    let kind = match kind_text.to_ascii_lowercase().as_str() {
        "select" => GroupKind::Select,
        "url-test" => GroupKind::UrlTest,
        "fallback" => GroupKind::Fallback,
        "load-balance" => GroupKind::LoadBalance,
        "relay" | "url-test-filter" => {
            bail!("策略组 {name} 的类型 \"{kind_text}\" 不受支持")
        }
        other => bail!("策略组 {name} 的类型 \"{other}\" 不受支持"),
    };
    let mut proxies = string_list(map, "proxies")?;
    if let Some(filter) = optional_string(map, "filter")? {
        let regex = regex::Regex::new(&filter)
            .map_err(|err| Error::new(format!("策略组 {name} 的 filter 无效：{err}")))?;
        proxies.retain(|item| regex.is_match(item));
    }
    if let Some(filter) = optional_string(map, "exclude-filter")? {
        let regex = regex::Regex::new(&filter)
            .map_err(|err| Error::new(format!("策略组 {name} 的 exclude-filter 无效：{err}")))?;
        proxies.retain(|item| !regex.is_match(item));
    }
    let strategy = match optional_string(map, "strategy")?
        .unwrap_or_else(|| "consistent-hashing".into())
        .to_ascii_lowercase()
        .as_str()
    {
        "round-robin" => LbStrategy::RoundRobin,
        "consistent-hashing" => LbStrategy::ConsistentHashing,
        other => bail!("策略组 {name} 的负载均衡策略 \"{other}\" 不受支持"),
    };
    Ok(GroupConfig {
        name,
        kind,
        proxies,
        url: optional_string(map, "url")?
            .unwrap_or_else(|| "http://www.gstatic.com/generate_204".into()),
        interval: duration_field(map, "interval", 300)?,
        timeout: duration_field(map, "timeout", 5)?,
        tolerance: optional_u64(map, "tolerance")?.unwrap_or(50),
        lazy: optional_bool(map, "lazy")?.unwrap_or(true),
        strategy,
        expected_status: parse_status_list(map)?,
        disable_udp: optional_bool(map, "disable-udp")?.unwrap_or(false),
    })
}

fn parse_status_list(map: &serde_yaml::Mapping) -> Result<Vec<u16>> {
    let Some(value) = map.get(Value::String("expected-status".into())) else {
        return Ok(Vec::new());
    };
    let text = match value {
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        Value::Sequence(items) => {
            let mut out = Vec::new();
            for item in items {
                out.push(number_to_status(item)?);
            }
            return Ok(out);
        }
        _ => bail!("expected-status 格式无效"),
    };
    let mut out = Vec::new();
    for part in text.split(|ch| ch == '/' || ch == ',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let status: u16 = part
            .parse()
            .map_err(|_| Error::new(format!("expected-status 无法解析：{part}")))?;
        out.push(status);
    }
    Ok(out)
}

fn number_to_status(value: &Value) -> Result<u16> {
    value
        .as_u64()
        .and_then(|item| u16::try_from(item).ok())
        .or_else(|| value.as_str().and_then(|text| text.parse().ok()))
        .ok_or_else(|| Error::new("expected-status 里有无效状态码"))
}

fn parse_rules(value: &Value) -> Result<Vec<Rule>> {
    let Some(list) = value.as_sequence() else {
        bail!("rules 必须是列表");
    };
    let mut rules = Vec::new();
    for item in list {
        let Some(text) = item.as_str() else {
            bail!("规则必须是字符串");
        };
        rules.push(Rule::parse(text)?);
    }
    Ok(rules)
}

fn parse_authentication(value: &Value) -> Result<Vec<(String, String)>> {
    let Some(list) = value.as_sequence() else {
        bail!("authentication 必须是列表");
    };
    let mut users = Vec::new();
    for item in list {
        let Some(text) = item.as_str() else {
            bail!("authentication 的每一项必须是 user:pass");
        };
        let Some((user, pass)) = text.split_once(':') else {
            bail!("authentication \"{text}\" 缺少冒号");
        };
        if user.is_empty() {
            bail!("authentication 用户名为空");
        }
        users.push((user.to_string(), pass.to_string()));
    }
    Ok(users)
}

fn parse_hosts(value: &Value) -> Result<HashMap<String, Vec<IpAddr>>> {
    let Some(map) = value.as_mapping() else {
        bail!("hosts 必须是映射");
    };
    let mut hosts = HashMap::new();
    for (key, item) in map {
        let Some(domain) = key.as_str() else {
            bail!("hosts 的域名必须是字符串");
        };
        let mut ips = Vec::new();
        match item {
            Value::String(text) => ips.push(parse_ip(text)?),
            Value::Sequence(list) => {
                for entry in list {
                    let Some(text) = entry.as_str() else {
                        bail!("hosts.{domain} 里的地址必须是字符串");
                    };
                    ips.push(parse_ip(text)?);
                }
            }
            _ => bail!("hosts.{domain} 必须是 IP 或 IP 列表"),
        }
        hosts.insert(domain.to_ascii_lowercase(), ips);
    }
    Ok(hosts)
}

fn parse_ip(value: &str) -> Result<IpAddr> {
    value
        .parse()
        .map_err(|_| Error::new(format!("无法解析 IP {value}")))
}

fn parse_cidr_list(value: &Value, field: &str) -> Result<Vec<IpNet>> {
    let Some(list) = value.as_sequence() else {
        bail!("{field} 必须是列表");
    };
    let mut nets = Vec::new();
    for item in list {
        let Some(text) = item.as_str() else {
            bail!("{field} 的每一项必须是 CIDR");
        };
        nets.push(
            text.parse::<IpNet>()
                .map_err(|_| Error::new(format!("{field} 无法解析 {text}")))?,
        );
    }
    Ok(nets)
}

fn duration_field(map: &serde_yaml::Mapping, key: &str, default_secs: u64) -> Result<Duration> {
    let Some(value) = map.get(Value::String(key.into())) else {
        return Ok(Duration::from_secs(default_secs));
    };
    Ok(Duration::from_secs(parse_duration_secs(value, key)?))
}

fn parse_duration_secs(value: &Value, key: &str) -> Result<u64> {
    match value {
        Value::Number(number) => number
            .as_u64()
            .ok_or_else(|| Error::new(format!("{key} 不是正整数"))),
        Value::String(text) => {
            let text = text.trim();
            if let Some(num) = text.strip_suffix("ms") {
                let ms: u64 = num
                    .trim()
                    .parse()
                    .map_err(|_| Error::new(format!("{key} 无法解析")))?;
                return Ok((ms / 1000).max(1));
            }
            if let Some(num) = text.strip_suffix('s') {
                return num
                    .trim()
                    .parse()
                    .map_err(|_| Error::new(format!("{key} 无法解析")));
            }
            if let Some(num) = text.strip_suffix('m') {
                let minutes: u64 = num
                    .trim()
                    .parse()
                    .map_err(|_| Error::new(format!("{key} 无法解析")))?;
                return Ok(minutes.saturating_mul(60));
            }
            text.parse()
                .map_err(|_| Error::new(format!("{key} 无法解析：{text}")))
        }
        _ => bail!("{key} 必须是数字或时长"),
    }
}

fn optional_port(map: &serde_yaml::Mapping, key: &str) -> Result<Option<u16>> {
    let Some(value) = map.get(Value::String(key.into())) else {
        return Ok(None);
    };
    if value.is_null() {
        return Ok(None);
    }
    let port = value
        .as_u64()
        .ok_or_else(|| Error::new(format!("{key} 必须是端口号")))?;
    if port > u16::MAX as u64 {
        bail!("{key} 超出端口范围");
    }
    if port == 0 {
        return Ok(None);
    }
    Ok(Some(port as u16))
}

fn required_port(map: &serde_yaml::Mapping, key: &str) -> Result<u16> {
    optional_port(map, key)?.ok_or_else(|| Error::new(format!("缺少 {key}")))
}

fn required_string(map: &serde_yaml::Mapping, key: &str) -> Result<String> {
    optional_string(map, key)?.ok_or_else(|| Error::new(format!("缺少 {key}")))
}

fn optional_string(map: &serde_yaml::Mapping, key: &str) -> Result<Option<String>> {
    let Some(value) = map.get(Value::String(key.into())) else {
        return Ok(None);
    };
    if value.is_null() {
        return Ok(None);
    }
    scalar_string(value).map(Some).ok_or_else(|| Error::new(format!("{key} 必须是字符串")))
}

fn required_scalar(map: &serde_yaml::Mapping, key: &str) -> Result<String> {
    optional_scalar(map, key)?.ok_or_else(|| Error::new(format!("缺少 {key}")))
}

fn optional_scalar(map: &serde_yaml::Mapping, key: &str) -> Result<Option<String>> {
    let Some(value) = map.get(Value::String(key.into())) else {
        return Ok(None);
    };
    if value.is_null() {
        return Ok(None);
    }
    scalar_string(value)
        .map(Some)
        .ok_or_else(|| Error::new(format!("{key} 必须是标量")))
}

fn scalar_string(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(flag) => Some(flag.to_string()),
        _ => None,
    }
}

fn optional_bool(map: &serde_yaml::Mapping, key: &str) -> Result<Option<bool>> {
    let Some(value) = map.get(Value::String(key.into())) else {
        return Ok(None);
    };
    if value.is_null() {
        return Ok(None);
    }
    value
        .as_bool()
        .map(Some)
        .ok_or_else(|| Error::new(format!("{key} 必须是布尔值")))
}

fn optional_u64(map: &serde_yaml::Mapping, key: &str) -> Result<Option<u64>> {
    let Some(value) = map.get(Value::String(key.into())) else {
        return Ok(None);
    };
    if value.is_null() {
        return Ok(None);
    }
    match value {
        Value::Number(number) => number
            .as_u64()
            .map(Some)
            .ok_or_else(|| Error::new(format!("{key} 必须是整数"))),
        Value::String(text) => text
            .parse::<u64>()
            .map(Some)
            .map_err(|_| Error::new(format!("{key} 必须是整数"))),
        _ => bail!("{key} 必须是整数"),
    }
}

fn string_list(map: &serde_yaml::Mapping, key: &str) -> Result<Vec<String>> {
    let Some(value) = map.get(Value::String(key.into())) else {
        return Ok(Vec::new());
    };
    if value.is_null() {
        return Ok(Vec::new());
    }
    strings_from_sequence(value, key)
}

fn strings_from_sequence(value: &Value, key: &str) -> Result<Vec<String>> {
    let Some(list) = value.as_sequence() else {
        bail!("{key} 必须是列表");
    };
    let mut out = Vec::new();
    for item in list {
        let Some(text) = scalar_string(item) else {
            bail!("{key} 的每一项必须是字符串");
        };
        out.push(text);
    }
    Ok(out)
}

pub fn bind_ip(config: &Config) -> Result<IpAddr> {
    if let Some(ip) = config.bind_address {
        if ip.is_unspecified() && !config.allow_lan {
            return Ok(IpAddr::V4(Ipv4Addr::LOCALHOST));
        }
        if !config.allow_lan && !ip.is_loopback() {
            bail!("未开启 allow-lan，不能监听 {ip}");
        }
        return Ok(ip);
    }
    if config.allow_lan {
        Ok(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
    } else {
        Ok(IpAddr::V4(Ipv4Addr::LOCALHOST))
    }
}

/// Decode a subscription body that is either YAML or base64-wrapped YAML.
pub fn decode_subscription(body: &[u8]) -> Result<String> {
    let text = String::from_utf8(body.to_vec()).unwrap_or_else(|_| String::new());
    let trimmed = text.trim().trim_start_matches('\u{feff}');
    if looks_like_yaml(trimmed) {
        parse_config(trimmed)?;
        return Ok(trimmed.to_string());
    }
    let compact: String = trimmed.chars().filter(|ch| !ch.is_whitespace()).collect();
    let decoded = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &compact)
        .or_else(|_| {
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD_NO_PAD, &compact)
        })
        .or_else(|_| {
            base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE, &compact)
        })
        .map_err(|_| Error::new("订阅内容既不是 YAML，也不是 Base64 编码的 YAML"))?;
    let yaml = String::from_utf8(decoded).map_err(|_| Error::new("订阅解码后不是 UTF-8"))?;
    let yaml = yaml.trim().trim_start_matches('\u{feff}').to_string();
    if !looks_like_yaml(&yaml) {
        bail!("订阅解码后仍然不是 Clash YAML");
    }
    parse_config(&yaml)?;
    Ok(yaml)
}

fn looks_like_yaml(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("proxies:")
        || lower.contains("proxy-groups:")
        || lower.contains("rules:")
        || lower.contains("mixed-port:")
        || lower.contains("socks-port:")
        || lower.contains("port:")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_vmess_and_keeps_message() {
        let yaml = r#"
mixed-port: 7890
proxies:
  - name: bad
    type: vmess
    server: 127.0.0.1
    port: 1
    uuid: 11111111-1111-1111-1111-111111111111
    cipher: auto
rules:
  - MATCH,bad
"#;
        let err = parse_config(yaml).unwrap_err();
        assert!(err.message.contains("vmess"), "{}", err.message);
    }

    #[test]
    fn rejects_geoip_rule() {
        let yaml = "mixed-port: 7890\nrules:\n  - GEOIP,CN,DIRECT\n  - MATCH,DIRECT\n";
        let err = parse_config(yaml).unwrap_err();
        assert!(err.message.contains("GEOIP"), "{}", err.message);
    }

    #[test]
    fn accepts_direct_config() {
        let yaml = r#"
mixed-port: 7890
allow-lan: false
mode: rule
rules:
  - MATCH,DIRECT
"#;
        let config = parse_config(yaml).unwrap();
        assert_eq!(config.mixed_port, Some(7890));
        assert!(!config.allow_lan);
        assert_eq!(config.rules.len(), 1);
    }
}
