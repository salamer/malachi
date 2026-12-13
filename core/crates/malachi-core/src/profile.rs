use std::collections::HashSet;
use std::net::IpAddr;

use base64::Engine as _;
use serde_yaml::{Mapping, Value};

use crate::config::{MAX_PROFILE_BYTES, parse_config};
use crate::rules::Rule;
use crate::runtime::Runtime;
use crate::{Error, Result, bail};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Auto,
    ClashYaml,
    Surge,
}

#[derive(Debug)]
pub struct Diagnostic {
    pub warning: bool,
    pub code: &'static str,
    pub path: String,
    pub line: Option<u32>,
    pub message: String,
}

#[derive(Debug)]
pub struct Inspection {
    pub format: Format,
    pub applicable: bool,
    pub diagnostics: Vec<Diagnostic>,
    pub yaml: Option<String>,
    pub proxy_count: usize,
    pub group_count: usize,
    pub rule_count: usize,
}

const MAX_DIAGNOSTICS: usize = 256;

impl Inspection {
    fn add(
        &mut self,
        warning: bool,
        code: &'static str,
        path: &str,
        line: Option<u32>,
        message: impl Into<String>,
    ) {
        if !warning {
            self.applicable = false;
        }
        if self.diagnostics.len() == MAX_DIAGNOSTICS - 1 {
            self.diagnostics.push(Diagnostic {
                warning: true,
                code: "DIAGNOSTICS_TRUNCATED",
                path: String::new(),
                line: None,
                message: "已达到诊断条数上限".into(),
            });
        } else if self.diagnostics.len() < MAX_DIAGNOSTICS {
            self.diagnostics.push(Diagnostic {
                warning,
                code,
                path: path.into(),
                line,
                message: crate::monitor::limit_text(message.into(), 1024),
            });
        }
    }
}

pub fn detect_format(text: &str) -> Format {
    for line in text.trim_start_matches('\u{feff}').lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with([';', '#']) || line.starts_with("//") {
            continue;
        }
        return if line.starts_with('[') && line.ends_with(']') {
            Format::Surge
        } else {
            Format::ClashYaml
        };
    }
    Format::ClashYaml
}

pub fn inspect(text: &str, format: Format, nodes_only: bool) -> Inspection {
    let format = if format == Format::Auto {
        detect_format(text)
    } else {
        format
    };
    let mut report = Inspection {
        format,
        applicable: true,
        diagnostics: Vec::new(),
        yaml: None,
        proxy_count: 0,
        group_count: 0,
        rule_count: 0,
    };
    if text.len() > MAX_PROFILE_BYTES {
        report.add(false, "PROFILE_TOO_LARGE", "", None, "配置超过 8 MiB");
        return report;
    }
    if nodes_only && format != Format::Surge {
        report.add(
            false,
            "INVALID_IMPORT_OPTION",
            "",
            None,
            "节点与策略组转换仅用于 Surge",
        );
        return report;
    }
    let converted = if format == Format::Surge {
        convert_surge(text, nodes_only, &mut report)
    } else {
        None
    };
    if !report.applicable {
        return report;
    }
    let yaml = converted.as_deref().unwrap_or(text);
    let result = parse_config(yaml).and_then(|config| {
        Runtime::compile(&config, &Default::default())?;
        Ok(config)
    });
    match result {
        Ok(config) => {
            report.proxy_count = config.proxies.len();
            report.group_count = config.groups.len();
            report.rule_count = config.rules.len();
            for warning in config.warnings {
                report.add(true, "CONFIG_WARNING", "", None, warning);
            }
            report.yaml = converted;
        }
        Err(err) => report.add(false, "CONFIG_INVALID", "", None, err.message),
    }
    report
}

struct Row<'a> {
    section: &'a str,
    line: u32,
    text: &'a str,
}

fn convert_surge(text: &str, nodes_only: bool, report: &mut Inspection) -> Option<String> {
    if text
        .trim_start_matches('\u{feff}')
        .trim_start()
        .starts_with("#!MANAGED-CONFIG")
    {
        report.add(
            true,
            "SURGE_MANAGED",
            "General",
            Some(1),
            "这是托管配置。完整导入后可在配置页启用 HTTPS 更新。",
        );
    }
    let mut section = "";
    let mut rows = Vec::new();
    let mut recognized = false;
    for (index, line) in text.trim_start_matches('\u{feff}').lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with([';', '#']) || line.starts_with("//") {
            continue;
        }
        if let Some(name) = line
            .strip_prefix('[')
            .and_then(|line| line.strip_suffix(']'))
        {
            section = name.trim();
            recognized |= ["Proxy", "Proxy Group", "Rule", "General", "Host"]
                .iter()
                .any(|name| section.eq_ignore_ascii_case(name));
            continue;
        }
        rows.push(Row {
            section,
            line: index as u32 + 1,
            text: line,
        });
    }
    if !recognized {
        report.add(false, "SURGE_SECTION", "", None, "没有识别到 Surge 配置段");
        return None;
    }
    let mut direct_aliases = HashSet::new();
    let mut proxies = Vec::new();
    let mut groups = Vec::new();
    let mut rules = Vec::new();
    let mut general = General::default();
    let mut hosts = Mapping::new();
    let mut aliases = Mapping::new();
    let mut providers = Mapping::new();
    let mut skipped = HashSet::new();
    let mut node_names = HashSet::new();
    let mut icon_count = 0;
    for row in &rows {
        let result = match row.section.to_ascii_lowercase().as_str() {
            "proxy" => {
                let result = row_proxy(row.text, &mut node_names, &mut direct_aliases);
                if let Ok(Some(node)) = &result {
                    proxies.push(node.clone());
                }
                result.map(|_| ())
            }
            "proxy group" => row_group(row.text).map(|(group, icon)| {
                groups.push(group);
                icon_count += usize::from(icon);
            }),
            _ if nodes_only && !row.section.is_empty() => {
                if skipped.insert(row.section) {
                    report.add(
                        true,
                        "SURGE_SECTION_OMITTED",
                        row.section,
                        Some(row.line),
                        "该段未导入",
                    );
                }
                if row.section.eq_ignore_ascii_case("rule") {
                    let kind = row
                        .text
                        .split(',')
                        .next()
                        .unwrap_or_default()
                        .trim()
                        .to_ascii_uppercase();
                    if matches!(
                        kind.as_str(),
                        "RULE-SET" | "DOMAIN-SET" | "GEOIP" | "GEOSITE"
                    ) {
                        report.add(
                            true,
                            "SURGE_RULE_OMITTED",
                            "Rule",
                            Some(row.line),
                            format!("已省略 {kind}"),
                        );
                    }
                }
                Ok(())
            }
            "rule" => Ok(()),
            "general" => {
                if row
                    .text
                    .split_once('=')
                    .is_some_and(|(key, _)| key.trim() == "hijack-dns")
                {
                    report.add(
                        true,
                        "SURGE_LOCAL_DNS",
                        "General",
                        Some(row.line),
                        "只提供本机 DNS 监听，未接管系统或其他应用的 53 端口。",
                    );
                }
                general.parse(row.text)
            }
            "host" => row_host(row.text, &mut hosts, &mut aliases),
            "" => Err(Error::new("段标题之前有内容")),
            _ => Err(Error::new("该 Surge 配置段超出支持范围")),
        };
        if let Err(err) = result {
            report.add(
                false,
                "SURGE_UNSUPPORTED",
                row.section,
                Some(row.line),
                err.message,
            );
        }
    }
    let General {
        mut root,
        mut dns,
        mut prelude,
        mut bypass,
        host_for_proxy,
        block_quic,
        ..
    } = general;
    let collisions: HashSet<_> = groups
        .iter()
        .filter_map(|group| group.get("name").and_then(Value::as_str))
        .filter(|name| direct_aliases.contains(*name))
        .collect();
    if !collisions.is_empty() {
        report.add(
            false,
            "SURGE_NAME_COLLISION",
            "Proxy Group",
            None,
            "直连别名与策略组重名",
        );
    }
    for group in &mut groups {
        if let Some(members) = group.get_mut("proxies").and_then(Value::as_sequence_mut) {
            for member in members {
                if member
                    .as_str()
                    .is_some_and(|name| direct_aliases.contains(name) || is_builtin(name))
                {
                    *member = Value::String(
                        normalize_policy(member.as_str().unwrap(), &direct_aliases).into(),
                    );
                }
            }
        }
    }
    if nodes_only {
        rules.push(Value::String("MATCH,REJECT".into()));
        report.add(
            true,
            "SURGE_RULES_REPLACED",
            "Rule",
            None,
            "导入配置默认拒绝流量。请显式设置选路规则或切换到全局模式",
        );
    } else {
        let mut dedup = HashSet::new();
        prelude.retain(|rule| dedup.insert(rule.clone()));
        dedup.clear();
        bypass.retain(|entry| dedup.insert(entry.clone()));
        rules.extend(prelude.into_iter().map(Value::String));
        if block_quic {
            rules.push(Value::String("QUIC,REJECT".into()));
        }
        let mut used_names = HashSet::new();
        let mut final_seen = false;
        let mut dns_failure = "reject";
        for row in rows
            .iter()
            .filter(|row| row.section.eq_ignore_ascii_case("rule"))
        {
            let mut line = strip_rule_comment(row.text);
            if final_seen {
                report.add(
                    false,
                    "SURGE_AFTER_FINAL",
                    "Rule",
                    Some(row.line),
                    "FINAL 必须是最后一条规则",
                );
                continue;
            }
            if line
                .split_once(',')
                .is_some_and(|(kind, _)| kind.trim().eq_ignore_ascii_case("FINAL"))
            {
                final_seen = true;
                if let Some((rest, flag)) = line.rsplit_once(',')
                    && flag.trim().eq_ignore_ascii_case("dns-failed")
                {
                    line = rest;
                    dns_failure = "final";
                }
            }
            match row_rule(line, &direct_aliases, &mut used_names, &mut providers) {
                Ok(rule) => rules.push(Value::String(rule)),
                Err(err) => report.add(
                    false,
                    "SURGE_RULE_UNSUPPORTED",
                    "Rule",
                    Some(row.line),
                    err.message,
                ),
            }
        }
        if !final_seen {
            report.add(
                false,
                "SURGE_MISSING_FINAL",
                "Rule",
                None,
                "缺少 FINAL 规则。请指定默认策略，或只导入节点和策略组。",
            );
        }
        put(&mut root, "dns-failure", Value::String(dns_failure.into()));
    }
    if icon_count > 0 {
        report.add(
            true,
            "SURGE_ICON_OMITTED",
            "Proxy Group",
            None,
            format!("{icon_count} 个策略组的 icon-url 已忽略"),
        );
    }
    report.proxy_count = proxies.len();
    report.group_count = groups.len();
    report.rule_count = rules.len();
    if !report.applicable {
        return None;
    }
    put(&mut root, "mixed-port", Value::Number(7890.into()));
    put(&mut root, "allow-lan", Value::Bool(false));
    put(&mut root, "mode", Value::String("rule".into()));
    put(&mut root, "proxies", Value::Sequence(proxies));
    put(&mut root, "proxy-groups", Value::Sequence(groups));
    put(&mut root, "rules", Value::Sequence(rules));
    if !hosts.is_empty() {
        put(&mut root, "hosts", Value::Mapping(hosts));
    }
    if !aliases.is_empty() {
        put(&mut root, "host-aliases", Value::Mapping(aliases));
    }
    if host_for_proxy {
        put(&mut root, "host-for-proxy", Value::Bool(true));
    }
    if !bypass.is_empty() {
        put(
            &mut root,
            "proxy-bypass",
            Value::Sequence(bypass.into_iter().map(Value::String).collect()),
        );
    }
    if !providers.is_empty() {
        put(&mut root, "rule-providers", Value::Mapping(providers));
    }
    if let Some(encrypted) = dns.remove("encrypted") {
        put(&mut dns, "nameserver", encrypted);
    }
    if !dns.is_empty() {
        put(&mut dns, "enable", Value::Bool(true));
        put(&mut dns, "listen", Value::String("127.0.0.1:1053".into()));
        put(
            &mut dns,
            "enhanced-mode",
            Value::String("redir-host".into()),
        );
        put(&mut root, "dns", Value::Mapping(dns));
    }
    match serde_yaml::to_string(&root) {
        Ok(yaml) => Some(yaml),
        Err(_) => {
            report.add(false, "CONVERSION_FAILED", "", None, "生成 YAML 失败");
            None
        }
    }
}

fn row_proxy(
    text: &str,
    names: &mut HashSet<String>,
    aliases: &mut HashSet<String>,
) -> Result<Option<Value>> {
    let (name, text) = setting(text)?;
    if !names.insert(name.into()) {
        bail!("节点名重复");
    }
    let fields = comma_fields(text)?;
    let kind = fields
        .first()
        .map(|field| field.to_ascii_lowercase())
        .unwrap_or_default();
    if kind == "direct" && fields.len() == 1 {
        aliases.insert(name.into());
        return Ok(None);
    }
    let extra: &[&str] = match kind.as_str() {
        "anytls" => &[
            "password",
            "idle-session-check-interval",
            "idle-session-timeout",
            "min-idle-session",
        ],
        "trojan" => &["password"],
        "ss" => &["password", "encrypt-method"],
        "http" | "https" | "socks5" | "socks5-tls" => &["username", "password"],
        _ => bail!("该 Surge 节点类型不受支持"),
    };
    if fields.len() < 3 {
        bail!("节点缺少主机或端口");
    }
    let mut node = Mapping::new();
    put(&mut node, "name", Value::String(name.into()));
    put(&mut node, "server", Value::String(fields[1].clone()));
    let port: u16 = fields[2].parse().map_err(|_| Error::new("节点端口无效"))?;
    put(&mut node, "port", Value::Number(port.into()));
    let scheme_uses_tls = matches!(kind.as_str(), "https" | "socks5-tls");
    let yaml_kind = match kind.as_str() {
        "https" => "http",
        "socks5-tls" => "socks5",
        other => other,
    };
    put(&mut node, "type", Value::String(yaml_kind.into()));
    let mut keys = HashSet::new();
    for field in fields.iter().skip(3) {
        let (key, value) = setting(field)?;
        if !keys.insert(key) {
            bail!("节点选项重复");
        }
        let (key, value) = match key {
            "tls" | "skip-cert-verify" | "udp-relay" => {
                let flag = value
                    .parse::<bool>()
                    .map_err(|_| Error::new("节点布尔选项无效"))?;
                (
                    if key == "udp-relay" { "udp" } else { key },
                    Value::Bool(flag),
                )
            }
            "sni" => (key, Value::String(value.into())),
            "encrypt-method" if extra.contains(&key) => ("cipher", Value::String(value.into())),
            _ if extra.contains(&key) => (key, Value::String(value.into())),
            _ => bail!("该 Surge 节点包含未支持的选项"),
        };
        put(&mut node, key, value);
    }
    if scheme_uses_tls {
        if node.get("tls") == Some(&Value::Bool(false)) {
            bail!("节点 TLS 设置与协议冲突");
        }
        put(&mut node, "tls", Value::Bool(true));
    }
    Ok(Some(Value::Mapping(node)))
}

fn row_group(text: &str) -> Result<(Value, bool)> {
    let (name, raw) = setting(text)?;
    let fields = comma_fields(raw)?;
    let mut fields = fields.into_iter();
    let kind = fields.next().unwrap_or_default().to_ascii_lowercase();
    if !matches!(
        kind.as_str(),
        "select" | "url-test" | "fallback" | "load-balance"
    ) {
        bail!("不支持该 Surge 策略组类型");
    }
    let mut members = Vec::new();
    let mut icon = false;
    let mut group = Mapping::new();
    let mut seen = HashSet::new();
    for field in fields {
        if field.contains('=') {
            let (key, value) = setting(&field)?;
            let key = key.to_ascii_lowercase();
            if !seen.insert(key.clone()) {
                bail!("策略组选项重复");
            }
            match key.as_str() {
                "icon-url" => icon = true,
                "url" if matches!(kind.as_str(), "url-test" | "fallback") => {
                    crate::httputil::parse_web_url(value, false)?;
                    put(&mut group, "url", Value::String(value.into()));
                }
                "interval" if matches!(kind.as_str(), "url-test" | "fallback") => {
                    let seconds = value
                        .parse::<u64>()
                        .map_err(|_| Error::new("策略组间隔无效"))?;
                    if !(1..=31_536_000).contains(&seconds) {
                        bail!("策略组间隔超出范围");
                    }
                    put(&mut group, "interval", Value::Number(seconds.into()));
                }
                "tolerance" if kind == "url-test" => {
                    let ms = value
                        .parse::<u64>()
                        .map_err(|_| Error::new("策略组容差无效"))?;
                    put(&mut group, "tolerance", Value::Number(ms.into()));
                }
                _ => bail!("该 Surge 策略组包含未支持的选项"),
            }
        } else if !field.is_empty() {
            members.push(Value::String(field));
        }
    }
    if kind == "url-test" && !seen.contains("tolerance") {
        put(&mut group, "tolerance", Value::Number(100.into()));
    }
    put(&mut group, "name", Value::String(name.into()));
    put(&mut group, "type", Value::String(kind));
    put(&mut group, "proxies", Value::Sequence(members));
    Ok((Value::Mapping(group), icon))
}

pub(crate) fn strip_rule_comment(line: &str) -> &str {
    let mut quoted = false;
    let mut space = false;
    for (index, ch) in line.char_indices() {
        if ch == '"' {
            quoted = !quoted;
        }
        if !quoted && space && (matches!(ch, '#' | ';') || line[index..].starts_with("//")) {
            return line[..index].trim_end();
        }
        space = ch.is_whitespace();
    }
    line
}

fn row_rule(
    text: &str,
    aliases: &HashSet<String>,
    used_names: &mut HashSet<String>,
    providers: &mut Mapping,
) -> Result<String> {
    let mut fields = comma_fields(text)?;
    let Some(first) = fields.first_mut() else {
        bail!("空规则");
    };
    *first = first.to_ascii_uppercase();
    if first == "RULE-SET" || first == "DOMAIN-SET" {
        return rule_set(text, aliases, used_names, providers);
    }
    if first == "GEOSITE" {
        bail!("不支持 Surge {first}");
    }
    if first == "DEST-PORT" {
        *first = "DST-PORT".into();
    }
    if first == "PROTOCOL" {
        *first = "NETWORK".into();
    }
    if first == "FINAL" {
        *first = "MATCH".into();
    }
    let policy = fields.len().saturating_sub(
        if fields
            .last()
            .is_some_and(|s| s.eq_ignore_ascii_case("no-resolve"))
        {
            2
        } else {
            1
        },
    );
    fields[policy] = normalize_policy(&fields[policy], aliases).into();
    let rule = fields.join(",");
    Rule::parse(&rule)
        .map_err(|_| Error::new(format!("不支持或无法解析 Surge {} 规则", fields[0])))?;
    Ok(rule)
}

fn rule_set(
    text: &str,
    aliases: &HashSet<String>,
    used_names: &mut HashSet<String>,
    providers: &mut Mapping,
) -> Result<String> {
    let fields = comma_fields(text)?;
    if fields.len() < 3 {
        bail!("RULE-SET 需要地址和策略");
    }
    let url = fields[1].trim();
    let parsed = crate::httputil::parse_web_url(url, true)?;
    let policy = normalize_policy(fields[2].trim(), aliases);
    let domains_only = fields[0].eq_ignore_ascii_case("DOMAIN-SET");
    let mut interval = 86_400u64;
    let mut no_resolve = false;
    let mut interval_seen = false;
    for field in fields.iter().skip(3) {
        if field.eq_ignore_ascii_case("no-resolve") && !no_resolve {
            no_resolve = true;
            continue;
        }
        let (key, value) = setting(field)?;
        if key.eq_ignore_ascii_case("update-interval") && !interval_seen {
            interval_seen = true;
            interval = if value == "-1" {
                u64::MAX
            } else {
                value
                    .parse()
                    .map_err(|_| Error::new("update-interval 无效"))?
            };
        } else {
            bail!("RULE-SET 包含未支持或重复的选项");
        }
    }
    // Do not expose a query token or an opaque path component in a rule view.
    let file = parsed
        .path_segments()
        .and_then(|mut parts| parts.next_back())
        .unwrap_or_default();
    let mut name = file
        .strip_suffix(".list")
        .or_else(|| file.strip_suffix(".txt"))
        .unwrap_or("rules")
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || *ch == '-' || *ch == '_')
        .take(48)
        .collect::<String>();
    if name.is_empty() {
        name = "rules".into();
    }
    let base = name.clone();
    let mut suffix = 2u32;
    while !used_names.insert(name.clone()) {
        name = format!("{base}-{suffix}");
        suffix += 1;
    }
    let mut provider = Mapping::new();
    put(&mut provider, "type", Value::String("http".into()));
    if no_resolve {
        put(&mut provider, "no-resolve", Value::Bool(true));
    }
    if domains_only {
        put(&mut provider, "domains-only", Value::Bool(true));
    }
    put(&mut provider, "url", Value::String(url.into()));
    put(&mut provider, "interval", Value::Number(interval.into()));
    put(&mut provider, "policy", Value::String(policy.into()));
    providers.insert(Value::String(name.clone()), Value::Mapping(provider));
    Ok(format!("RULE-SET,{name},{policy}"))
}

#[derive(Default)]
struct General {
    seen: HashSet<String>,
    root: Mapping,
    dns: Mapping,
    prelude: Vec<String>,
    bypass: Vec<String>,
    host_for_proxy: bool,
    block_quic: bool,
}

impl General {
    fn parse(&mut self, text: &str) -> Result<()> {
        let Self {
            seen,
            root,
            dns,
            prelude,
            bypass,
            host_for_proxy,
            block_quic,
        } = self;
        let (key, value) = setting(text)?;
        if !seen.insert(key.into()) {
            bail!("General 配置项重复");
        }
        match key {
            "loglevel" => put(
                root,
                "log-level",
                Value::String(if value == "notify" { "info" } else { value }.into()),
            ),
            "dns-server" | "encrypted-dns-server" => {
                let mut list = Vec::new();
                for item in comma_fields(value)? {
                    if key == "encrypted-dns-server"
                        && !(item.starts_with("https://") || item.starts_with("tls://"))
                    {
                        bail!("加密 DNS 需要 HTTPS 或 TLS 地址");
                    }
                    list.push(Value::String(item));
                }
                if key == "dns-server" {
                    put(dns, "default-nameserver", Value::Sequence(list.clone()));
                    put(dns, "nameserver", Value::Sequence(list));
                } else {
                    put(dns, "encrypted", Value::Sequence(list));
                }
            }
            "skip-proxy" | "tun-excluded-routes" => {
                for item in comma_fields(value)? {
                    bypass.push(item.clone());
                    if let Some(rule) = direct_rule(&item) {
                        prelude.push(rule);
                    }
                }
            }
            "block-quic" => {
                if value.eq_ignore_ascii_case("all") {
                    *block_quic = true;
                } else if !value.eq_ignore_ascii_case("false") && value != "0" {
                    bail!("block-quic 目前只支持 all");
                }
            }
            "hijack-dns" => {
                if value.trim() != "*:53" && value.trim() != "0.0.0.0:53" {
                    bail!("hijack-dns 目前按 *:53 处理");
                }
            }
            "use-local-host-item-for-proxy" => {
                *host_for_proxy = value
                    .parse::<bool>()
                    .map_err(|_| Error::new("use-local-host-item-for-proxy 必须是布尔值"))?;
            }
            "proxy-test-url" => {
                crate::httputil::parse_web_url(value, false)?;
                put(root, "proxy-test-url", Value::String(value.to_owned()));
            }
            _ => {
                let name: String = key
                    .chars()
                    .filter(|ch| ch.is_ascii_alphanumeric() || *ch == '-')
                    .take(64)
                    .collect();
                bail!("不支持 Surge General 字段 {name}");
            }
        }
        Ok(())
    }
}

fn direct_rule(item: &str) -> Option<String> {
    let item = item.trim();
    if item.is_empty() {
        return None;
    }
    if item.parse::<ipnet::IpNet>().is_ok() {
        let kind = if item.contains(':') {
            "IP-CIDR6"
        } else {
            "IP-CIDR"
        };
        return Some(format!("{kind},{item},DIRECT,no-resolve"));
    }
    if let Some(suffix) = item.strip_prefix("*.") {
        return Some(format!(
            "DOMAIN-SUFFIX,{},DIRECT",
            suffix.to_ascii_lowercase()
        ));
    }
    if !item.contains('/') {
        return Some(format!("DOMAIN,{},DIRECT", item.to_ascii_lowercase()));
    }
    None
}

fn row_host(text: &str, hosts: &mut Mapping, aliases: &mut Mapping) -> Result<()> {
    let (name, value) = setting(text)?;
    let key = Value::String(name.to_ascii_lowercase());
    let value = value.to_ascii_lowercase();
    let map = if value.parse::<IpAddr>().is_ok() {
        hosts
    } else if value.contains('.') && !value.contains('/') && !value.contains(' ') {
        aliases
    } else {
        bail!("Host 条目必须是 IP 或域名");
    };
    if map.insert(key, Value::String(value)).is_some() {
        bail!("Host 条目重复");
    }
    Ok(())
}

fn is_builtin(name: &str) -> bool {
    name.eq_ignore_ascii_case("DIRECT") || name.eq_ignore_ascii_case("REJECT")
}

fn normalize_policy<'a>(name: &'a str, aliases: &HashSet<String>) -> &'a str {
    if name.eq_ignore_ascii_case("DIRECT") || aliases.contains(name) {
        "DIRECT"
    } else if name.eq_ignore_ascii_case("REJECT") {
        "REJECT"
    } else {
        name
    }
}

fn setting(line: &str) -> Result<(&str, &str)> {
    if let Some((key, value)) = line.split_once('=')
        && !key.trim().is_empty()
        && !value.trim().is_empty()
    {
        return Ok((key.trim(), value.trim()));
    }
    bail!("配置项需要名称和值")
}

fn comma_fields(input: &str) -> Result<Vec<String>> {
    let mut fields = Vec::new();
    let mut part = String::new();
    let mut quoted = false;
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '"' if quoted && chars.peek() == Some(&'"') => {
                part.push('"');
                chars.next();
            }
            '"' => quoted = !quoted,
            ',' if !quoted => {
                fields.push(part.trim().to_owned());
                part.clear();
            }
            _ => part.push(ch),
        }
    }
    if quoted {
        bail!("字段的引号没有闭合");
    }
    fields.push(part.trim().into());
    Ok(fields)
}

fn put(map: &mut Mapping, key: &str, value: Value) {
    map.insert(Value::String(key.into()), value);
}

pub fn decode_subscription(body: Vec<u8>) -> Result<(Format, String)> {
    let text = String::from_utf8(body).map_err(|_| Error::new("订阅不是 UTF-8"))?;
    let text = text.trim_start_matches('\u{feff}').trim();
    if text.is_empty() || text.starts_with('<') {
        bail!("订阅为空或返回了 HTML");
    }
    if detect_format(text) == Format::Surge || text.contains(':') || text.starts_with('{') {
        return Ok((detect_format(text), text.into()));
    }
    let compact: String = text.chars().filter(|ch| !ch.is_whitespace()).collect();
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    for codec in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
        if let Ok(bytes) = codec.decode(&compact)
            && let Ok(decoded) = String::from_utf8(bytes)
        {
            let decoded = decoded.trim_start_matches('\u{feff}').trim();
            if decoded.contains("://")
                && decoded.lines().all(|line| {
                    line.trim().split_once("://").is_some_and(|(scheme, _)| {
                        matches!(
                            scheme,
                            "ss" | "ssr" | "vmess" | "vless" | "trojan" | "anytls"
                        )
                    })
                })
            {
                bail!("不支持 URI 列表订阅，请使用 Clash YAML 或 Surge 配置");
            }
            if detect_format(decoded) == Format::Surge || decoded.contains(':') {
                return Ok((detect_format(decoded), decoded.into()));
            }
        }
    }
    bail!("订阅内容无法识别为 Clash YAML、Surge 或其 Base64 编码")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn surge_keeps_rule_sets_without_printing_secrets() {
        let text = "[Proxy]\nJP=anytls,localhost,443,password=\"p,a\",tls=true\nD=direct\n\
                    [Proxy Group]\nAuto=select,JP,D,icon-url=https://example.test/i\n\
                    [General]\nskip-proxy = 10.0.0.0/8, *.local\nblock-quic = all\n\
                    [Host]\nnode.example=real.example\n\
                    [Rule]\nRULE-SET,https://example.test/private?token=secret,Auto\nGEOIP,CN,D\nFINAL,Auto";
        let strict = inspect(text, Format::Auto, false);
        assert!(strict.applicable, "{:?}", strict.diagnostics);
        assert!(!format!("{:?}", strict.diagnostics).contains("secret"));
        let config = parse_config(&strict.yaml.unwrap()).unwrap();
        assert!(
            config
                .rules
                .iter()
                .any(|rule| rule.text().starts_with("QUIC,"))
        );
        assert!(
            config
                .rules
                .iter()
                .any(|rule| rule.text().starts_with("RULE-SET,"))
        );
        assert!(config.host_for_proxy || config.host_aliases.contains_key("node.example"));
        assert_eq!(
            config.host_aliases.get("node.example").map(String::as_str),
            Some("real.example")
        );
        let nodes_only = inspect(text, Format::Auto, true);
        assert!(nodes_only.applicable, "{:?}", nodes_only.diagnostics);
        let nodes = parse_config(&nodes_only.yaml.unwrap()).unwrap();
        assert_eq!(nodes.groups[0].proxies, ["JP", "DIRECT"]);
        assert_eq!(nodes.rules[0].target(), "REJECT");
    }
}
