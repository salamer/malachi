use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use ipnet::IpNet;
use serde_yaml::Value;

use crate::rules::Rule;
use crate::{Error, Result, bail};

#[derive(Clone, Debug, Default)]
pub struct ListenOverride {
    pub http: Option<u16>,
    pub socks: Option<u16>,
    pub mixed: Option<u16>,
    pub allow_lan: Option<bool>,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub(crate) has_listener_setting: bool,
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
    pub probe_url: String,
    pub dns_failure: DnsFailure,
    pub rule_providers: HashMap<String, RuleProvider>,
    pub rule_sets: crate::rule_index::RuleSets,
    pub geoip_cn: crate::geoip::GeoIpCn,
    pub host_aliases: HashMap<String, String>,
    pub host_for_proxy: bool,
    pub bypass: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct RuleProvider {
    pub url: String,
    pub interval: Duration,
    pub policy: String,
    pub no_resolve: bool,
    pub domains_only: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsFailure {
    Continue,
    Reject,
    Final,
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
            nameserver: vec!["system".into()],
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

#[derive(Clone, Debug, Default)]
pub struct TlsOptions {
    pub enabled: bool,
    pub sni: String,
    pub skip_cert_verify: bool,
    pub alpn: Vec<String>,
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

pub const MAX_PROFILE_BYTES: usize = 8 * 1024 * 1024;
const MAX_PROXIES: usize = 4096;
const MAX_GROUPS: usize = 512;
const MAX_RULES: usize = 32768;
const MAX_GROUP_DEPTH: usize = 16;

pub fn parse_config(yaml: &str) -> Result<Config> {
    if yaml.len() > MAX_PROFILE_BYTES {
        bail!("配置超过 8 MiB");
    }
    let options = serde_saphyr::options! {
        strict_booleans: true,
        leading_zero_numbers_as_strings: true,
        alias_limits: serde_saphyr::alias_limits! {
            max_total_replayed_events: 80_000,
            max_replay_stack_depth: 16,
            max_alias_expansions_per_anchor: 512,
        },
        budget: serde_saphyr::budget! {
            max_depth: 64,
            max_events: 300_000,
            max_nodes: 200_000,
            max_total_scalar_bytes: MAX_PROFILE_BYTES,
            max_recorded_anchor_bytes: 64 * 1024,
        },
    };
    let value: Value =
        serde_saphyr::from_str_with_options(yaml.trim_start_matches('\u{feff}'), options)?;
    let Some(root) = value.as_mapping() else {
        bail!("配置根节点必须是映射");
    };
    let mut warnings = Vec::new();
    check_root_keys(root, &mut warnings)?;

    let mut config = Config {
        has_listener_setting: ["port", "socks-port", "mixed-port"]
            .into_iter()
            .any(|key| root.contains_key(key)),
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
        probe_url: optional_string(root, "proxy-test-url")?
            .unwrap_or_else(|| "http://www.gstatic.com/generate_204".into()),
        dns_failure: match optional_string(root, "dns-failure")?.as_deref() {
            None | Some("continue") => DnsFailure::Continue,
            Some("reject") => DnsFailure::Reject,
            Some("final") => DnsFailure::Final,
            _ => bail!("dns-failure 必须是 continue、reject 或 final"),
        },
        rule_providers: HashMap::new(),
        rule_sets: HashMap::new(),
        geoip_cn: crate::geoip::GeoIpCn::default(),
        host_aliases: HashMap::new(),
        host_for_proxy: false,
        bypass: Vec::new(),
        warnings,
    };

    crate::httputil::parse_web_url(&config.probe_url, false)?;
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
        config.groups = parse_groups(value, &config.probe_url)?;
    }
    if let Some(value) = root.get(Value::String("rules".into())) {
        config.rules = parse_rules(value)?;
    }
    if let Some(value) = root.get(Value::String("rule-providers".into())) {
        config.rule_providers = parse_rule_providers(value)?;
    }
    if let Some(value) = root.get(Value::String("host-aliases".into())) {
        config.host_aliases = parse_host_aliases(value)?;
    }
    config.host_for_proxy = optional_bool(root, "host-for-proxy")?.unwrap_or(false);
    if let Some(value) = root.get(Value::String("proxy-bypass".into())) {
        config.bypass = string_list_value(value, "proxy-bypass")?;
    }
    for rule in &config.rules {
        if let crate::rules::RuleKind::RuleSet(name) = &rule.kind
            && !config.rule_providers.contains_key(name)
        {
            bail!("RULE-SET {name} 没有对应的 rule-providers");
        }
    }

    let unverified = config
        .proxies
        .iter()
        .filter(|proxy| match proxy {
            ProxyConfig::Trojan { tls, .. }
            | ProxyConfig::Vless { tls, .. }
            | ProxyConfig::AnyTls { tls, .. }
            | ProxyConfig::Http { tls, .. }
            | ProxyConfig::Socks { tls, .. } => tls.skip_cert_verify,
            ProxyConfig::Shadowsocks { .. } => false,
        })
        .count();
    if unverified > 0 {
        config
            .warnings
            .push(format!("{unverified} 个节点配置了 skip-cert-verify"));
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
    if port == 0 { None } else { Some(port) }
}

pub(crate) fn validate_semantics(config: &Config) -> Result<()> {
    let bind = bind_ip(config)?;
    let mut ports = HashSet::new();
    for port in [config.http_port, config.socks_port, config.mixed_port]
        .into_iter()
        .flatten()
    {
        if !ports.insert(port) {
            bail!("监听端口重复：{port}");
        }
    }
    if config.dns.enable {
        let addr = dns_listen(&config.dns)?;
        if !config.allow_lan && !addr.ip().is_loopback() {
            bail!("DNS 监听非回环地址需要 allow-lan: true");
        }
        if ports.contains(&addr.port())
            && (addr.ip() == bind || addr.ip().is_unspecified() || bind.is_unspecified())
        {
            bail!("DNS TCP 和代理监听端口冲突：{}", addr.port());
        }
    }
    let mut nodes = HashSet::new();
    for proxy in &config.proxies {
        let name = proxy.name();
        check_name(name)?;
        if name.eq_ignore_ascii_case("DIRECT")
            || name.eq_ignore_ascii_case("REJECT")
            || name == "GLOBAL"
        {
            bail!("节点名 {name} 是保留字");
        }
        if !nodes.insert(name) {
            bail!("节点名重复：{name}");
        }
    }
    let mut groups = HashMap::new();
    let mut memberships = 0;
    for group in &config.groups {
        let name = group.name.as_str();
        check_name(name)?;
        if name.eq_ignore_ascii_case("DIRECT")
            || name.eq_ignore_ascii_case("REJECT")
            || nodes.contains(name)
            || groups.insert(name, group).is_some()
        {
            bail!("策略组名称冲突：{name}");
        }
        if group.proxies.is_empty() || group.proxies.len() > MAX_PROXIES {
            bail!("策略组 {name} 的成员数必须在 1 至 {MAX_PROXIES} 之间");
        }
        memberships += group.proxies.len();
    }
    if memberships > 32768 {
        bail!("策略组成员引用超过 32768 项");
    }
    let known = |name: &str| {
        matches!(name, "DIRECT" | "REJECT") || nodes.contains(name) || groups.contains_key(name)
    };
    for group in &config.groups {
        for member in &group.proxies {
            if !known(member) {
                bail!("策略组 {} 引用了不存在的成员 {member}", group.name);
            }
        }
    }
    let mut visiting = HashSet::new();
    let mut depths = HashMap::new();
    for &name in groups.keys() {
        group_depth(name, &groups, &mut visiting, &mut depths)?;
    }
    for rule in &config.rules {
        if !known(rule.target()) && rule.target() != "GLOBAL" {
            bail!("规则指向不存在的策略 {}", rule.target());
        }
    }
    Ok(())
}

fn group_depth<'a>(
    name: &'a str,
    groups: &HashMap<&str, &'a GroupConfig>,
    visiting: &mut HashSet<&'a str>,
    depths: &mut HashMap<&'a str, usize>,
) -> Result<usize> {
    if let Some(depth) = depths.get(name) {
        return Ok(*depth);
    }
    if visiting.len() >= MAX_GROUP_DEPTH || !visiting.insert(name) {
        bail!("策略组 {name} 存在循环引用或嵌套超过 {MAX_GROUP_DEPTH} 层");
    }
    let mut depth = 1;
    for member in &groups[name].proxies {
        if let Some(group) = groups.get(member.as_str()) {
            depth = depth.max(1 + group_depth(&group.name, groups, visiting, depths)?);
        }
    }
    if depth > MAX_GROUP_DEPTH {
        bail!("策略组 {name} 嵌套超过 {MAX_GROUP_DEPTH} 层");
    }
    visiting.remove(name);
    depths.insert(name, depth);
    Ok(depth)
}

fn check_name(name: &str) -> Result<()> {
    if name.trim().is_empty() || name.len() > 256 || name.chars().any(char::is_control) {
        bail!("节点或策略组名必须是 1 至 256 字节且不能包含控制字符");
    }
    Ok(())
}

fn check_root_keys(root: &serde_yaml::Mapping, warnings: &mut Vec<String>) -> Result<()> {
    const SUPPORTED: &[&str] = &[
        "port",
        "socks-port",
        "mixed-port",
        "allow-lan",
        "bind-address",
        "lan-allowed-ips",
        "mode",
        "log-level",
        "ipv6",
        "authentication",
        "hosts",
        "dns",
        "proxies",
        "proxy-groups",
        "rules",
        "proxy-test-url",
        "dns-failure",
        "rule-providers",
        "host-aliases",
        "host-for-proxy",
        "proxy-bypass",
    ];
    const UI_ONLY: &[&str] = &["external-ui", "external-ui-url", "external-ui-name"];
    for (key, value) in root {
        let name = key
            .as_str()
            .ok_or_else(|| Error::new("配置字段名必须是字符串"))?;
        if SUPPORTED.contains(&name) {
            continue;
        }
        if UI_ONLY.contains(&name) {
            warnings.push(format!("界面字段 {name} 已忽略"));
        } else if !is_empty_value(value) {
            bail!("不支持的配置项 {name}");
        }
    }
    Ok(())
}

fn check_keys(map: &serde_yaml::Mapping, context: &str, allowed: &[&str]) -> Result<()> {
    for key in map.keys() {
        let name = key
            .as_str()
            .ok_or_else(|| Error::new("配置字段名必须是字符串"))?;
        if !allowed.contains(&name) {
            bail!("{context} 包含不支持的字段 {name}");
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
    check_keys(
        map,
        "dns",
        &[
            "enable",
            "listen",
            "ipv6",
            "enhanced-mode",
            "fake-ip-range",
            "fake-ip-filter",
            "nameserver",
            "fallback",
            "default-nameserver",
            "nameserver-policy",
            "respect-rules",
            "use-hosts",
            "use-system-hosts",
            "fallback-filter",
        ],
    )?;
    if optional_bool(map, "use-hosts")? == Some(false)
        || optional_bool(map, "use-system-hosts")? == Some(false)
    {
        bail!("不支持关闭 dns.use-hosts 或 dns.use-system-hosts");
    }
    if let Some(filter) = map.get("fallback-filter") {
        let filter = filter
            .as_mapping()
            .ok_or_else(|| Error::new("fallback-filter 必须是映射"))?;
        check_keys(filter, "fallback-filter", &["geoip"])?;
        if optional_bool(filter, "geoip")?.unwrap_or(false) {
            bail!("不支持 dns.fallback-filter.geoip");
        }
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
        dns.nameserver = vec!["system".into()];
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
        if filter.to_ascii_lowercase().contains("geosite:")
            || filter.to_ascii_lowercase().contains("geoip:")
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
    dns_listen(&dns)?;
    if dns.respect_rules {
        bail!(
            "不支持 dns.respect-rules: true。打开后 DNS 会改走出站策略，当前版本不会把它悄悄改成直连"
        );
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
    if !(8..=30).contains(&prefix) {
        bail!("fake-ip-range 前缀必须在 8 到 30 之间");
    }
    let mask = u32::MAX << (32 - prefix);
    let network = Ipv4Addr::from(u32::from(addr) & mask);
    Ok((network, prefix))
}

pub(crate) fn dns_listen(dns: &DnsConfig) -> Result<std::net::SocketAddr> {
    let listen = if dns.listen.is_empty() {
        "127.0.0.1:1053"
    } else {
        &dns.listen
    };
    let addr: std::net::SocketAddr = if let Some(port) = listen.strip_prefix(':') {
        format!("127.0.0.1:{port}").parse()
    } else {
        listen.parse()
    }
    .map_err(|_| Error::new("dns.listen 必须是 IP:端口"))?;
    if addr.port() == 0 {
        bail!("dns.listen 端口必须大于零");
    }
    Ok(addr)
}

fn validate_dns_server_list(list: &[String], field: &str) -> Result<()> {
    if list.len() > 8 {
        bail!("dns.{field} 最多支持 8 个服务器");
    }
    for item in list {
        validate_dns_server(item)
            .map_err(|err| Error::new(format!("dns.{field}：{}", err.message)))?;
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
        let url =
            url::Url::parse(item).map_err(|err| Error::new(format!("DoH 地址无效：{err}")))?;
        if url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
            || url.port() == Some(0)
        {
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
        let (host, port) =
            parse_host_port(original, if lower.starts_with("tls://") { 853 } else { 53 })?;
        return validate_endpoint(&host, port);
    }
    if item.contains("://") {
        bail!("不支持的 DNS 方案");
    }
    let (host, port) = parse_host_port(item, 53)?;
    validate_endpoint(&host, port)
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
    if let Some((host, port)) = value.rsplit_once(':')
        && !host.is_empty()
        && !port.is_empty()
        && !host.contains(':')
    {
        let port: u16 = port
            .parse()
            .map_err(|_| Error::new(format!("端口无效：{port}")))?;
        return Ok((host.to_string(), port));
    }
    if value.is_empty() {
        bail!("地址为空");
    }
    Ok((value.to_string(), default_port))
}

fn validate_endpoint(host: &str, port: u16) -> Result<()> {
    if port == 0 || crate::addr::parse_host(host).is_err() {
        bail!("服务器地址或端口无效");
    }
    Ok(())
}

fn parse_proxies(value: &Value) -> Result<Vec<ProxyConfig>> {
    let Some(list) = value.as_sequence() else {
        bail!("proxies 必须是列表");
    };
    if list.len() > MAX_PROXIES {
        bail!("节点超过 {MAX_PROXIES} 个");
    }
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
    let kind = required_string(map, "type")?.to_ascii_lowercase();
    let name = required_string(map, "name")?;
    check_name(&name)?;
    check_proxy_keys(map, &name, &kind)?;
    let server = crate::addr::parse_host(&required_string(map, "server")?)?.display();
    let port = required_port(map, "port")?;
    let udp = optional_bool(map, "udp")?.unwrap_or(true);
    if kind == "http" && optional_bool(map, "udp")? == Some(true) {
        bail!("HTTP 节点不支持 UDP");
    }
    match kind.to_ascii_lowercase().as_str() {
        "ss" | "shadowsocks" => {
            let cipher = required_string(map, "cipher")?;
            let password = required_scalar(map, "password")?;
            validate_ss_cipher(&cipher)?;
            if cipher.starts_with("2022-") && password.contains(':') {
                bail!(
                    "节点 {name} 使用了 Shadowsocks 2022 多用户身份头（iPSK:uPSK），当前版本只接受单个 PSK"
                );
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
            if let Some(encryption) = optional_string(map, "encryption")?
                && !encryption.is_empty()
                && encryption != "none"
            {
                bail!("节点 {name} 的 VLESS encryption \"{encryption}\" 不受支持");
            }
            let network = optional_string(map, "network")?.unwrap_or_else(|| "tcp".into());
            if network != "tcp" && network != "raw" {
                bail!("节点 {name} 的 VLESS 传输 \"{network}\" 不受支持，只实现了基础 TCP");
            }
            let uuid = required_string(map, "uuid")?;
            uuid::Uuid::parse_str(&uuid)
                .map_err(|_| Error::new(format!("节点 {name} 的 UUID 无效")))?;
            let tls = parse_tls(map, false)?;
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
            let tls = parse_tls(map, true)?;
            Ok(ProxyConfig::AnyTls {
                name,
                server,
                port,
                password: required_scalar(map, "password")?,
                tls,
                udp,
                idle_check: duration_field(map, "idle-session-check-interval", 30)?,
                idle_timeout: duration_field(map, "idle-session-timeout", 30)?,
                min_idle: {
                    let count = optional_u64(map, "min-idle-session")?.unwrap_or(0);
                    if count > 16 {
                        bail!("min-idle-session 不能超过 16");
                    }
                    count as usize
                },
            })
        }
        "http" => {
            let tls = parse_tls(map, false)?;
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
            let tls = parse_tls(map, false)?;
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
        "aes-128-gcm"
        | "aes-256-gcm"
        | "chacha20-ietf-poly1305"
        | "chacha20-poly1305"
        | "2022-blake3-aes-128-gcm"
        | "2022-blake3-aes-256-gcm" => Ok(()),
        other => bail!(
            "不支持的 Shadowsocks 加密方式 \"{other}\"。支持 AEAD 与 2022-blake3-aes-128/256-gcm"
        ),
    }
}

fn check_proxy_keys(map: &serde_yaml::Mapping, name: &str, kind: &str) -> Result<()> {
    let extra: &[&str] = match kind {
        "ss" | "shadowsocks" => &["cipher", "password"],
        "trojan" => &["password"],
        "vless" => &["uuid", "flow", "encryption"],
        "anytls" => &[
            "password",
            "idle-session-check-interval",
            "idle-session-timeout",
            "min-idle-session",
        ],
        "http" | "socks" | "socks5" => &["username", "password"],
        _ => bail!("节点 {name} 的类型 {kind} 不受支持"),
    };
    let mut allowed = vec!["type", "name", "server", "port", "udp", "network"];
    allowed.extend_from_slice(extra);
    if !matches!(kind, "ss" | "shadowsocks") {
        allowed.extend_from_slice(&[
            "tls",
            "sni",
            "servername",
            "peer",
            "skip-cert-verify",
            "alpn",
        ]);
    }
    check_keys(map, &format!("节点 {name}"), &allowed)?;
    if let Some(network) = optional_string(map, "network")?
        && !matches!(network.as_str(), "tcp" | "raw")
    {
        bail!("节点 {name} 的传输 {network} 不受支持");
    }
    Ok(())
}

fn parse_tls(map: &serde_yaml::Mapping, required: bool) -> Result<TlsOptions> {
    let enabled = optional_bool(map, "tls")?.unwrap_or(required);
    if required && !enabled {
        bail!("该节点类型必须开启 TLS");
    }
    let mut sni = String::new();
    for key in ["sni", "servername", "peer"] {
        if let Some(value) = optional_string(map, key)? {
            if value.is_empty() {
                continue;
            }
            let value = crate::addr::parse_host(&value)?.display();
            if !sni.is_empty() && sni != value {
                bail!("TLS 服务器名字段相互冲突");
            }
            sni = value;
        }
    }
    let alpn = string_list(map, "alpn")?;
    if alpn.len() > 16 || alpn.iter().any(|p| p.is_empty() || p.len() > 255) {
        bail!("TLS ALPN 列表无效");
    }
    let skip_cert_verify = optional_bool(map, "skip-cert-verify")?.unwrap_or(false);
    if !enabled && (skip_cert_verify || !sni.is_empty() || !alpn.is_empty()) {
        bail!("需开启 TLS 才能使用 SNI、ALPN 或 skip-cert-verify");
    }
    Ok(TlsOptions {
        enabled,
        sni,
        skip_cert_verify,
        alpn,
    })
}

fn parse_groups(value: &Value, default_url: &str) -> Result<Vec<GroupConfig>> {
    let Some(list) = value.as_sequence() else {
        bail!("proxy-groups 必须是列表");
    };
    if list.len() > MAX_GROUPS {
        bail!("策略组超过 {MAX_GROUPS} 个");
    }
    let mut groups = Vec::new();
    for item in list {
        groups.push(parse_group(item, default_url)?);
    }
    Ok(groups)
}

fn parse_group(value: &Value, default_url: &str) -> Result<GroupConfig> {
    let Some(map) = value.as_mapping() else {
        bail!("策略组必须是映射");
    };
    check_keys(
        map,
        "策略组",
        &[
            "name",
            "type",
            "proxies",
            "filter",
            "exclude-filter",
            "strategy",
            "url",
            "interval",
            "timeout",
            "tolerance",
            "lazy",
            "expected-status",
            "disable-udp",
            "icon",
            "hidden",
        ],
    )?;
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
    let url = optional_string(map, "url")?.unwrap_or_else(|| default_url.to_owned());
    crate::httputil::parse_web_url(&url, false)?;
    let timeout = match map.get("timeout") {
        None => Duration::from_secs(5),
        Some(value) if value.as_u64().is_some() => {
            Duration::from_millis(value.as_u64().unwrap_or_default())
        }
        Some(value) => Duration::from_secs(parse_duration_secs(value, "timeout")?),
    };
    if !(Duration::from_millis(100)..=Duration::from_secs(30)).contains(&timeout) {
        bail!("策略组 timeout 必须在 100 至 30000 毫秒之间");
    }
    let tolerance = optional_u64(map, "tolerance")?.unwrap_or(50);
    if tolerance > 30000 {
        bail!("策略组 tolerance 不能超过 30000 毫秒");
    }
    Ok(GroupConfig {
        name,
        kind,
        proxies,
        url,
        interval: duration_field(map, "interval", 300)?,
        timeout,
        tolerance,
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
    for part in text.split(['/', ',']) {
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

fn parse_rule_providers(value: &Value) -> Result<HashMap<String, RuleProvider>> {
    let Some(map) = value.as_mapping() else {
        bail!("rule-providers 必须是映射");
    };
    if map.len() > 512 {
        bail!("规则集超过 512 个");
    }
    let mut providers = HashMap::new();
    for (key, item) in map {
        let Some(name) = key.as_str() else {
            bail!("规则集名称必须是字符串");
        };
        check_name(name)?;
        let Some(item) = item.as_mapping() else {
            bail!("规则集 {name} 必须是映射");
        };
        check_keys(
            item,
            "规则集",
            &[
                "type",
                "url",
                "interval",
                "policy",
                "no-resolve",
                "domains-only",
            ],
        )?;
        if optional_string(item, "type")?.is_some_and(|value| value != "http") {
            bail!("规则集 {name} 需要 http 类型和 HTTPS 地址");
        }
        let url = required_string(item, "url")?;
        crate::httputil::parse_web_url(&url, true)
            .map_err(|_| Error::new("规则集需要有效的 HTTPS 地址"))?;
        let policy = required_string(item, "policy")?;
        check_name(&policy)?;
        let seconds = optional_u64(item, "interval")?.unwrap_or(86_400);
        let provider = RuleProvider {
            url,
            policy,
            interval: Duration::from_secs(seconds.max(60)),
            no_resolve: optional_bool(item, "no-resolve")?.unwrap_or(false),
            domains_only: optional_bool(item, "domains-only")?.unwrap_or(false),
        };
        if providers.insert(name.to_owned(), provider).is_some() {
            bail!("规则集名称重复");
        }
    }
    Ok(providers)
}

fn parse_host_aliases(value: &Value) -> Result<HashMap<String, String>> {
    let Some(map) = value.as_mapping() else {
        bail!("host-aliases 必须是映射");
    };
    let mut aliases = HashMap::new();
    for (key, item) in map {
        let Some(name) = key.as_str() else {
            bail!("host-aliases 的域名必须是字符串");
        };
        let Some(target) = item.as_str() else {
            bail!("host-aliases.{name} 必须是域名");
        };
        if target.parse::<IpAddr>().is_ok() || target.is_empty() {
            bail!("host-aliases.{name} 必须是域名");
        }
        aliases.insert(name.to_ascii_lowercase(), target.to_ascii_lowercase());
    }
    Ok(aliases)
}

fn string_list_value(value: &Value, key: &str) -> Result<Vec<String>> {
    let Some(list) = value.as_sequence() else {
        bail!("{key} 必须是列表");
    };
    let mut out = Vec::new();
    for item in list {
        let Some(text) = item.as_str() else {
            bail!("{key} 的每一项必须是字符串");
        };
        out.push(text.to_string());
    }
    Ok(out)
}

fn parse_rules(value: &Value) -> Result<Vec<Rule>> {
    let Some(list) = value.as_sequence() else {
        bail!("rules 必须是列表");
    };
    if list.len() > MAX_RULES {
        bail!("规则超过 {MAX_RULES} 条");
    }
    let mut rules = Vec::new();
    for item in list {
        let Some(text) = item.as_str() else {
            bail!("规则必须是字符串");
        };
        if text.len() > 1024 || text.chars().any(char::is_control) {
            bail!("规则长度或字符无效");
        }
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
            bail!("authentication 项缺少冒号");
        };
        if user.is_empty() || pass.is_empty() || user.len() > 255 || pass.len() > 255 {
            bail!("认证用户名或密码长度无效");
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
    scalar_string(value)
        .map(Some)
        .ok_or_else(|| Error::new(format!("{key} 必须是字符串")))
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
    fn accepts_cn_geoip_and_rejects_other_countries() {
        let yaml = "mixed-port: 7890\nrules:\n  - GEOIP,CN,DIRECT\n  - MATCH,DIRECT\n";
        let config = parse_config(yaml).unwrap();
        assert!(matches!(
            config.rules[0].kind,
            crate::rules::RuleKind::GeoIp { .. }
        ));
        let err = parse_config("mixed-port: 7890\nrules:\n  - GEOIP,US,DIRECT\n").unwrap_err();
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
