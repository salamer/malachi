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
    let mut root = Mapping::new();
    let mut hosts = Mapping::new();
    let mut aliases = Mapping::new();
    let mut dns = Mapping::new();
    let mut general = HashSet::new();
    let mut prelude = Vec::new();
    let mut providers = Mapping::new();
    let mut bypass = Vec::new();
    let mut host_for_proxy = false;
    let mut block_quic = false;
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
            "general" => row_general(
                row.text,
                &mut general,
                &mut root,
                &mut dns,
                &mut prelude,
                &mut bypass,
                &mut host_for_proxy,
                &mut block_quic,
            ),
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
        rules.extend(prelude.into_iter().map(Value::String));
        if block_quic {
            rules.push(Value::String("QUIC,REJECT".into()));
        }
        let mut used_names = HashSet::new();
        for row in rows
            .iter()
            .filter(|row| row.section.eq_ignore_ascii_case("rule"))
        {
            match row_rule(row.text, &direct_aliases, &mut used_names, &mut providers) {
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
        if rules.is_empty() {
            rules.push(Value::String("MATCH,REJECT".into()));
        }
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
    if !dns.is_empty() {
        put(&mut dns, "enable", Value::Bool(true));
        put(
            &mut dns,
            "listen",
            Value::String("127.0.0.1:1053".into()),
        );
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
    let kind = fields.next().unwrap_or_default();
    if !kind.eq_ignore_ascii_case("select") {
        bail!("Surge 目前可转换的策略组类型为 select");
    }
    let mut members = Vec::new();
    let mut icon = false;
    for field in fields {
        if let Some((key, _)) = field.split_once('=') {
            if key.trim().eq_ignore_ascii_case("icon-url") {
                icon = true;
                continue;
            }
            bail!("该 Surge 策略组包含未支持的选项");
        }
        if !field.is_empty() {
            members.push(Value::String(field));
        }
    }
    let mut group = Mapping::new();
    put(&mut group, "name", Value::String(name.into()));
    put(&mut group, "type", Value::String("select".into()));
    put(&mut group, "proxies", Value::Sequence(members));
    Ok((Value::Mapping(group), icon))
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
    if first == "RULE-SET" {
        return rule_set(text, aliases, used_names, providers);
    }
    if first == "DOMAIN-SET" || first == "GEOSITE" {
        bail!("不支持 Surge {first}");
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
    if !url.to_ascii_lowercase().starts_with("https://") {
        bail!("RULE-SET 只接受 HTTPS 地址");
    }
    let policy = normalize_policy(fields[2].trim(), aliases);
    let mut interval = 86_400u64;
    for field in fields.iter().skip(3) {
        let (key, value) = setting(field)?;
        if key.eq_ignore_ascii_case("update-interval") {
            interval = value.parse().map_err(|_| Error::new("update-interval 无效"))?;
        } else {
            bail!("RULE-SET 包含未支持的选项");
        }
    }
    let mut name = url
        .rsplit('/')
        .next()
        .unwrap_or("rules")
        .split('?')
        .next()
        .unwrap_or("rules")
        .trim_end_matches(".list")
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
    put(&mut provider, "url", Value::String(url.into()));
    put(&mut provider, "interval", Value::Number(interval.into()));
    put(&mut provider, "policy", Value::String(policy.into()));
    providers.insert(Value::String(name.clone()), Value::Mapping(provider));
    Ok(format!("RULE-SET,{name},{policy}"))
}

fn row_general(
    text: &str,
    seen: &mut HashSet<String>,
    root: &mut Mapping,
    dns: &mut Mapping,
    prelude: &mut Vec<String>,
    bypass: &mut Vec<String>,
    host_for_proxy: &mut bool,
    block_quic: &mut bool,
) -> Result<()> {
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
            let mut list = dns
                .get(Value::String("nameserver".into()))
                .and_then(Value::as_sequence)
                .cloned()
                .unwrap_or_default();
            let mut bootstrap = Vec::new();
            for item in comma_fields(value)? {
                if key == "dns-server" && item.parse::<IpAddr>().is_ok() {
                    bootstrap.push(Value::String(item.clone()));
                }
                list.push(Value::String(item));
            }
            put(dns, "nameserver", Value::Sequence(list));
            if !bootstrap.is_empty() {
                put(dns, "default-nameserver", Value::Sequence(bootstrap));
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
        "proxy-test-url" => {}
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

fn direct_rule(item: &str) -> Option<String> {
    let item = item.trim();
    if item.is_empty() {
        return None;
    }
    if item.parse::<ipnet::IpNet>().is_ok() {
        let kind = if item.contains(':') { "IP-CIDR6" } else { "IP-CIDR" };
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
    if map
        .insert(key, Value::String(value))
        .is_some()
    {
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
    if let Some((key, value)) = line.split_once('=') {
        if !key.trim().is_empty() && !value.trim().is_empty() {
            return Ok((key.trim(), value.trim()));
        }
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
        assert!(config.rules.iter().any(|rule| rule.text().starts_with("QUIC,")));
        assert!(config.rules.iter().any(|rule| rule.text().starts_with("RULE-SET,")));
        assert!(config.host_for_proxy || config.host_aliases.contains_key("node.example"));
        assert_eq!(config.host_aliases.get("node.example").map(String::as_str), Some("real.example"));
        let nodes_only = inspect(text, Format::Auto, true);
        assert!(nodes_only.applicable, "{:?}", nodes_only.diagnostics);
        let nodes = parse_config(&nodes_only.yaml.unwrap()).unwrap();
        assert_eq!(nodes.groups[0].proxies, ["JP", "DIRECT"]);
        assert_eq!(nodes.rules[0].target(), "REJECT");
    }
}
