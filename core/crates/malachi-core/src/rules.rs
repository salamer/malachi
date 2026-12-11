use std::net::IpAddr;

use ipnet::IpNet;
use regex::Regex;

use crate::addr::{Host, Network, Target};
use crate::{Error, Result, bail};

#[derive(Clone, Debug)]
pub struct Rule {
    pub kind: RuleKind,
    pub target: String,
    pub text: String,
}

#[derive(Clone, Debug)]
pub enum RuleKind {
    Domain(String),
    DomainSuffix(String),
    DomainKeyword(String),
    DomainRegex { raw: String, regex: Regex },
    DomainWildcard(String),
    IpCidr { net: IpNet, no_resolve: bool },
    SrcIpCidr(IpNet),
    DstPort(PortSet),
    SrcPort(PortSet),
    InPort(PortSet),
    Network(Network),
    Match,
    RuleSet(String),
    GeoIp { country: String, no_resolve: bool },
    Quic,
    UserAgent(String),
}

impl RuleKind {
    pub fn name(&self) -> &'static str {
        match self {
            RuleKind::Domain(_) => "DOMAIN",
            RuleKind::DomainSuffix(_) => "DOMAIN-SUFFIX",
            RuleKind::DomainKeyword(_) => "DOMAIN-KEYWORD",
            RuleKind::DomainRegex { .. } => "DOMAIN-REGEX",
            RuleKind::DomainWildcard(_) => "DOMAIN-WILDCARD",
            RuleKind::IpCidr { net, .. } => {
                if net.addr().is_ipv6() {
                    "IP-CIDR6"
                } else {
                    "IP-CIDR"
                }
            }
            RuleKind::SrcIpCidr(_) => "SRC-IP-CIDR",
            RuleKind::DstPort(_) => "DST-PORT",
            RuleKind::SrcPort(_) => "SRC-PORT",
            RuleKind::InPort(_) => "IN-PORT",
            RuleKind::Network(_) => "NETWORK",
            RuleKind::Match => "MATCH",
            RuleKind::RuleSet(_) => "RULE-SET",
            RuleKind::GeoIp { .. } => "GEOIP",
            RuleKind::Quic => "QUIC",
            RuleKind::UserAgent(_) => "USER-AGENT",
        }
    }

    pub fn payload(&self) -> String {
        match self {
            RuleKind::Domain(value)
            | RuleKind::DomainSuffix(value)
            | RuleKind::DomainKeyword(value)
            | RuleKind::DomainWildcard(value) => value.clone(),
            RuleKind::DomainRegex { raw, .. } => raw.clone(),
            RuleKind::IpCidr { net, no_resolve } => {
                if *no_resolve {
                    format!("{net},no-resolve")
                } else {
                    net.to_string()
                }
            }
            RuleKind::SrcIpCidr(net) => net.to_string(),
            RuleKind::DstPort(ports) | RuleKind::SrcPort(ports) | RuleKind::InPort(ports) => {
                ports.raw.clone()
            }
            RuleKind::Network(network) => network.as_str().to_string(),
            RuleKind::Match | RuleKind::Quic => String::new(),
            RuleKind::UserAgent(pattern) => pattern.clone(),
            RuleKind::RuleSet(name) => name.clone(),
            RuleKind::GeoIp {
                country,
                no_resolve,
            } => {
                if *no_resolve {
                    format!("{country},no-resolve")
                } else {
                    country.clone()
                }
            }
        }
    }
}

impl Rule {
    pub fn target(&self) -> &str {
        &self.target
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn parse(input: &str) -> Result<Self> {
        let mut parts = split_rule(input)?;
        if parts.is_empty() {
            bail!("空规则");
        }
        let mut no_resolve = false;
        if parts
            .last()
            .is_some_and(|item| item.eq_ignore_ascii_case("no-resolve"))
        {
            no_resolve = true;
            parts.pop();
        }
        if parts.is_empty() {
            bail!("空规则");
        }
        let kind_text = parts[0].to_ascii_uppercase();
        let (payload, target) = if kind_text == "MATCH" || kind_text == "QUIC" {
            if parts.len() != 2 {
                bail!("MATCH 规则格式应为 MATCH,目标：{input}");
            }
            (String::new(), parts[1].clone())
        } else {
            if parts.len() < 3 {
                bail!("规则字段不足：{input}");
            }
            let target = parts[parts.len() - 1].clone();
            let payload = parts[1..parts.len() - 1].join(",");
            (payload, target)
        };
        if no_resolve && !matches!(kind_text.as_str(), "IP-CIDR" | "IP-CIDR6" | "GEOIP") {
            bail!("仅 IP-CIDR、IP-CIDR6 和 GEOIP 支持 no-resolve");
        }
        let kind = match kind_text.as_str() {
            "DOMAIN" => RuleKind::Domain(payload.to_ascii_lowercase()),
            "DOMAIN-SUFFIX" => {
                RuleKind::DomainSuffix(payload.trim_start_matches('.').to_ascii_lowercase())
            }
            "DOMAIN-KEYWORD" => RuleKind::DomainKeyword(payload.to_ascii_lowercase()),
            "DOMAIN-REGEX" => {
                let regex = Regex::new(&payload)
                    .map_err(|err| Error::new(format!("DOMAIN-REGEX 无效：{err}")))?;
                RuleKind::DomainRegex {
                    raw: payload,
                    regex,
                }
            }
            "DOMAIN-WILDCARD" => RuleKind::DomainWildcard(payload.to_ascii_lowercase()),
            "IP-CIDR" | "IP-CIDR6" | "IP-CIDR," => {
                let net = payload
                    .parse::<IpNet>()
                    .map_err(|_| Error::new(format!("无法解析 CIDR {payload}")))?;
                RuleKind::IpCidr { net, no_resolve }
            }
            "SRC-IP-CIDR" => {
                let net = payload
                    .parse::<IpNet>()
                    .map_err(|_| Error::new(format!("无法解析 SRC-IP-CIDR {payload}")))?;
                RuleKind::SrcIpCidr(net)
            }
            "DST-PORT" => RuleKind::DstPort(PortSet::parse(&payload)?),
            "SRC-PORT" => RuleKind::SrcPort(PortSet::parse(&payload)?),
            "IN-PORT" => RuleKind::InPort(PortSet::parse(&payload)?),
            "NETWORK" => {
                let network = match payload.to_ascii_lowercase().as_str() {
                    "tcp" => Network::Tcp,
                    "udp" => Network::Udp,
                    other => bail!("NETWORK 规则不认识 \"{other}\""),
                };
                RuleKind::Network(network)
            }
            "MATCH" => RuleKind::Match,
            "QUIC" => {
                if parts.len() != 2 {
                    bail!("QUIC 规则格式应为 QUIC,目标：{input}");
                }
                RuleKind::Quic
            }
            "USER-AGENT" => RuleKind::UserAgent(payload),
            "GEOIP" => {
                if !payload.eq_ignore_ascii_case("CN") {
                    bail!("目前只支持 GEOIP,CN");
                }
                RuleKind::GeoIp {
                    country: "CN".into(),
                    no_resolve,
                }
            }
            "RULE-SET" => {
                if payload.is_empty() || payload.contains('/') || payload.contains(' ') {
                    bail!("RULE-SET 需要规则集名称");
                }
                RuleKind::RuleSet(payload)
            }
            "GEOSITE" | "GEOIP," | "SUB-RULE" | "SCRIPT" | "AND" | "OR"
            | "NOT" | "PROCESS-NAME" | "PROCESS-PATH" | "PROCESS-NAME-REGEX" | "UID" | "DSCP"
            | "IP-ASN" | "SRC-GEOIP" | "IN-TYPE" | "IN-NAME" | "IN-USER" => {
                bail!("不支持的规则类型 {kind_text}（{input}）。它不会被跳过或降级为直连")
            }
            other => bail!("不支持的规则类型 {other}（{input}）"),
        };
        Ok(Rule {
            kind,
            target,
            text: input.to_string(),
        })
    }

    pub fn matches_without_dns(&self, meta: &Meta, resolved: &[IpAddr]) -> MatchResult {
        self.matches_normalized(
            meta,
            &meta
                .target
                .host_display()
                .trim_end_matches('.')
                .to_ascii_lowercase(),
            resolved,
        )
    }

    pub fn matches_normalized(&self, meta: &Meta, host: &str, resolved: &[IpAddr]) -> MatchResult {
        let hit = match &self.kind {
            RuleKind::Domain(value) => host == value,
            RuleKind::DomainSuffix(value) => {
                host == value
                    || host
                        .strip_suffix(value)
                        .is_some_and(|prefix| prefix.ends_with('.'))
            }
            RuleKind::DomainKeyword(value) => host.contains(value),
            RuleKind::DomainRegex { regex, .. } => regex.is_match(host),
            RuleKind::DomainWildcard(pattern) => wildcard_match(pattern, host),
            RuleKind::IpCidr { net, no_resolve } => {
                if let Host::Ip(ip) = &meta.target.host {
                    net.contains(ip)
                } else if *no_resolve || resolved.is_empty() && meta.target.host_is_ip() {
                    false
                } else if resolved.is_empty() {
                    return MatchResult::NeedResolve;
                } else {
                    resolved.iter().any(|ip| net.contains(ip))
                }
            }
            RuleKind::SrcIpCidr(net) => net.contains(&meta.source_ip),
            RuleKind::DstPort(ports) => ports.contains(meta.target.port),
            RuleKind::SrcPort(ports) => ports.contains(meta.source_port),
            RuleKind::InPort(ports) => ports.contains(meta.inbound_port),
            RuleKind::Network(network) => *network == meta.network,
            RuleKind::Match => true,
            RuleKind::Quic => meta.network == Network::Udp && meta.target.port == 443,
            RuleKind::UserAgent(pattern) => {
                !meta.user_agent.is_empty() && wildcard_match(pattern, &meta.user_agent)
            }
            RuleKind::RuleSet(_) | RuleKind::GeoIp { .. } => false,
        };
        if hit {
            MatchResult::Hit
        } else {
            MatchResult::Miss
        }
    }

    pub fn decide(
        &self,
        meta: &Meta,
        host: &str,
        resolved: &[IpAddr],
        sets: &std::collections::HashMap<String, Vec<Rule>>,
        geo: &crate::geoip::GeoIpCn,
    ) -> MatchResult {
        match &self.kind {
            RuleKind::RuleSet(name) => {
                let Some(list) = sets.get(name) else {
                    return MatchResult::Miss;
                };
                let mut need = false;
                for rule in list {
                    match rule.decide(meta, host, resolved, sets, geo) {
                        MatchResult::Hit => return MatchResult::Hit,
                        MatchResult::NeedResolve => need = true,
                        MatchResult::Miss => {}
                    }
                }
                if need {
                    MatchResult::NeedResolve
                } else {
                    MatchResult::Miss
                }
            }
            RuleKind::GeoIp {
                country,
                no_resolve,
            } => {
                if !country.eq_ignore_ascii_case("CN") || geo.is_empty() {
                    return MatchResult::Miss;
                }
                let ips: Vec<IpAddr> = match &meta.target.host {
                    Host::Ip(ip) => vec![*ip],
                    Host::Domain(_) if *no_resolve => return MatchResult::Miss,
                    Host::Domain(_) if resolved.is_empty() => return MatchResult::NeedResolve,
                    Host::Domain(_) => resolved.to_vec(),
                };
                if ips.iter().any(|ip| geo.contains(*ip)) {
                    MatchResult::Hit
                } else {
                    MatchResult::Miss
                }
            }
            _ => self.matches_normalized(meta, host, resolved),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MatchResult {
    Hit,
    Miss,
    NeedResolve,
}

#[derive(Clone, Debug)]
pub struct Meta {
    pub network: Network,
    pub source_ip: IpAddr,
    pub source_port: u16,
    pub inbound_port: u16,
    pub target: Target,
    pub user_agent: String,
}

impl Target {
    pub fn host_is_ip(&self) -> bool {
        matches!(self.host, Host::Ip(_))
    }
}

#[derive(Clone, Debug)]
pub struct PortSet {
    pub raw: String,
    ranges: Vec<(u16, u16)>,
}

impl PortSet {
    pub fn parse(value: &str) -> Result<Self> {
        let mut ranges = Vec::new();
        for part in value.split(|ch| ch == '/' || ch == ',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            if let Some((start, end)) = part.split_once('-') {
                let start: u16 = start
                    .trim()
                    .parse()
                    .map_err(|_| Error::new(format!("端口无效：{part}")))?;
                let end: u16 = end
                    .trim()
                    .parse()
                    .map_err(|_| Error::new(format!("端口无效：{part}")))?;
                if start > end {
                    bail!("端口范围颠倒：{part}");
                }
                ranges.push((start, end));
            } else {
                let port: u16 = part
                    .parse()
                    .map_err(|_| Error::new(format!("端口无效：{part}")))?;
                ranges.push((port, port));
            }
        }
        if ranges.is_empty() {
            bail!("端口规则为空");
        }
        Ok(Self {
            raw: value.to_string(),
            ranges,
        })
    }

    pub fn contains(&self, port: u16) -> bool {
        self.ranges
            .iter()
            .any(|(start, end)| port >= *start && port <= *end)
    }
}

fn split_rule(input: &str) -> Result<Vec<String>> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(next) = chars.next() {
                current.push(next);
            }
            continue;
        }
        if ch == ',' {
            parts.push(std::mem::take(&mut current).trim().to_string());
        } else {
            current.push(ch);
        }
    }
    if !current.trim().is_empty() || input.ends_with(',') {
        parts.push(current.trim().to_string());
    }
    if parts.iter().any(|part| part.is_empty()) {
        bail!("规则含有空字段：{input}");
    }
    Ok(parts)
}

fn wildcard_match(pattern: &str, host: &str) -> bool {
    fn rec(pattern: &[u8], host: &[u8]) -> bool {
        let mut pi = 0;
        let mut hi = 0;
        let mut star = None;
        let mut mark = 0;
        while hi < host.len() {
            if pi < pattern.len()
                && (pattern[pi] == b'?' || pattern[pi].eq_ignore_ascii_case(&host[hi]))
            {
                pi += 1;
                hi += 1;
            } else if pi < pattern.len() && pattern[pi] == b'*' {
                star = Some(pi);
                pi += 1;
                mark = hi;
            } else if let Some(star_at) = star {
                pi = star_at + 1;
                mark += 1;
                hi = mark;
            } else {
                return false;
            }
        }
        while pi < pattern.len() && pattern[pi] == b'*' {
            pi += 1;
        }
        pi == pattern.len()
    }
    rec(pattern.as_bytes(), host.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn meta(host: &str, port: u16) -> Meta {
        Meta {
            network: Network::Tcp,
            source_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            source_port: 40000,
            inbound_port: 7890,
            target: Target::new(Host::parse(host), port),
            user_agent: String::new(),
        }
    }

    #[test]
    fn suffix_and_match() {
        let rule = Rule::parse("DOMAIN-SUFFIX,Example.COM,PROXY").unwrap();
        assert_eq!(
            rule.matches_without_dns(&meta("a.example.com", 443), &[]),
            MatchResult::Hit
        );
        assert_eq!(
            rule.matches_without_dns(&meta("example.com.evil", 443), &[]),
            MatchResult::Miss
        );
        let matched = Rule::parse("MATCH,DIRECT").unwrap();
        assert_eq!(
            matched.matches_without_dns(&meta("anywhere", 1), &[]),
            MatchResult::Hit
        );
    }

    #[test]
    fn rejects_geosite() {
        let err = Rule::parse("GEOSITE,cn,DIRECT").unwrap_err();
        assert!(err.message.contains("GEOSITE"));
    }
}
