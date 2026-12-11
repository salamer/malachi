use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::fs;

use crate::config::{Config, RuleProvider};
use crate::geoip::GeoIpCn;
use crate::probes::fetch_https_body;
use crate::rules::Rule;
use crate::{Error, Result, bail};

const MAX_FILE: usize = 4 * 1024 * 1024;
const MAX_COMPILED: usize = 250_000;
const CN_URLS: &[&str] = &[
    "https://rawstatic.com/Hackl0us/GeoIP2-CN/release/CN-ip-cidr.txt",
    "https://cdn.jsdelivr.net/gh/Hackl0us/GeoIP2-CN@release/CN-ip-cidr.txt",
    "https://raw.githubusercontent.com/Hackl0us/GeoIP2-CN/release/CN-ip-cidr.txt",
];

pub async fn hydrate(config: &mut Config, dir: &Path) -> Result<()> {
    let rules_dir = dir.join("rules");
    let _ = fs::create_dir_all(&rules_dir).await;
    let mut compiled = HashMap::new();
    let mut total = 0usize;
    let mut skipped = 0usize;
    for (name, provider) in &config.rule_providers {
        let (body, fresh) = read_provider(name, provider, &rules_dir).await?;
        let (rules, skip) = parse_list(&body, &provider.policy)?;
        skipped += skip;
        total += rules.len();
        if total > MAX_COMPILED {
            bail!("规则集展开后超过 {MAX_COMPILED} 条");
        }
        if !fresh {
            config
                .warnings
                .push(format!("规则集 {name} 使用了上次缓存"));
        }
        compiled.insert(name.clone(), rules);
    }
    if skipped > 0 {
        config
            .warnings
            .push(format!("{skipped} 条规则集内容无法识别，已跳过"));
    }
    let needs_geo = config
        .rules
        .iter()
        .any(|rule| matches!(rule.kind, crate::rules::RuleKind::GeoIp { .. }))
        || compiled
            .values()
            .flatten()
            .any(|rule| matches!(rule.kind, crate::rules::RuleKind::GeoIp { .. }));
    config.rule_sets = compiled;
    if needs_geo {
        config.geoip_cn = load_cn(&rules_dir).await?;
        if config.geoip_cn.is_empty() {
            bail!("没有可用的中国 IP 段，GEOIP,CN 无法匹配");
        }
    }
    Ok(())
}

async fn read_provider(name: &str, provider: &RuleProvider, dir: &Path) -> Result<(String, bool)> {
    let path = dir.join(format!("{}.list", hex_name(name, &provider.url)));
    if let Ok(meta) = fs::metadata(&path).await
        && let Ok(modified) = meta.modified()
        && modified.elapsed().unwrap_or(Duration::MAX) < provider.interval
        && let Ok(text) = fs::read_to_string(&path).await
        && !text.is_empty()
    {
        return Ok((text, true));
    }
    match fetch_https_body(
        &provider.url,
        concat!("Malachi/", env!("CARGO_PKG_VERSION")),
        MAX_FILE,
    )
    .await
    {
        Ok(bytes) => {
            let text = String::from_utf8(bytes).map_err(|_| Error::new(format!("规则集 {name} 不是 UTF-8")))?;
            let _ = fs::write(&path, &text).await;
            Ok((text, true))
        }
        Err(err) => {
            if let Ok(text) = fs::read_to_string(&path).await
                && !text.is_empty()
            {
                return Ok((text, false));
            }
            Err(err)
        }
    }
}

async fn load_cn(dir: &Path) -> Result<GeoIpCn> {
    let path = dir.join("geoip-cn.txt");
    if let Ok(text) = fs::read_to_string(&path).await
        && !GeoIpCn::parse_text(&text).is_empty()
    {
        return Ok(GeoIpCn::parse_text(&text));
    }
    let mut last = Error::new("中国 IP 段下载失败");
    for url in CN_URLS {
        match fetch_https_body(url, concat!("Malachi/", env!("CARGO_PKG_VERSION")), MAX_FILE).await
        {
            Ok(bytes) => {
                let Ok(text) = String::from_utf8(bytes) else {
                    last = Error::new("中国 IP 段不是 UTF-8");
                    continue;
                };
                let parsed = GeoIpCn::parse_text(&text);
                if parsed.is_empty() {
                    last = Error::new("中国 IP 段内容为空");
                    continue;
                }
                let _ = fs::write(&path, &text).await;
                return Ok(parsed);
            }
            Err(err) => last = err,
        }
    }
    Err(last)
}

pub fn parse_list(text: &str, policy: &str) -> Result<(Vec<Rule>, usize)> {
    let mut rules = Vec::new();
    let mut skipped = 0usize;
    for line in text.lines() {
        match parse_line(line, policy) {
            Ok(Some(rule)) => rules.push(rule),
            Ok(None) => {}
            Err(_) => skipped += 1,
        }
    }
    Ok((rules, skipped))
}

fn parse_line(line: &str, policy: &str) -> Result<Option<Rule>> {
    let line = line.trim();
    let line = line
        .strip_prefix("- ")
        .or_else(|| line.strip_prefix('-'))
        .unwrap_or(line)
        .trim()
        .trim_matches(|ch: char| ch == '"' || ch == '\'');
    if line.is_empty()
        || line.starts_with(['#', ';'])
        || line.starts_with("//")
        || line.eq_ignore_ascii_case("payload:")
    {
        return Ok(None);
    }
    let mut fields = split(line);
    if fields.is_empty() {
        return Ok(None);
    }
    let mut no_resolve = false;
    if fields
        .last()
        .is_some_and(|item| item.eq_ignore_ascii_case("no-resolve"))
    {
        no_resolve = true;
        fields.pop();
    }
    let kind = fields[0].to_ascii_uppercase();
    let known = matches!(
        kind.as_str(),
        "DOMAIN"
            | "DOMAIN-SUFFIX"
            | "DOMAIN-KEYWORD"
            | "DOMAIN-REGEX"
            | "DOMAIN-WILDCARD"
            | "IP-CIDR"
            | "IP-CIDR6"
            | "SRC-IP-CIDR"
            | "DST-PORT"
            | "SRC-PORT"
            | "GEOIP"
            | "MATCH"
            | "USER-AGENT"
    );
    if !known {
        bail!("跳过");
    }
    if fields.len() >= 3 {
        fields.pop();
    }
    fields.push(policy.to_string());
    if no_resolve {
        fields.push("no-resolve".into());
    }
    Rule::parse(&fields.join(",")).map(Some)
}

fn split(input: &str) -> Vec<String> {
    input
        .split(',')
        .map(|item| item.trim().trim_matches('"').to_string())
        .filter(|item| !item.is_empty())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::parse_list;

    #[test]
    fn reads_clash_and_surge_lines() {
        let text = "payload:\n  - DOMAIN-SUFFIX,YouTube.com\nUSER-AGENT,Argo*\nPROCESS-NAME,Google Chrome\nIP-CIDR,1.1.1.1/32,no-resolve\n";
        let (rules, skipped) = parse_list(text, "Proxies").unwrap();
        assert_eq!(skipped, 1);
        assert_eq!(rules.len(), 3);
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0].target(), "Proxies");
        assert!(rules.iter().any(|rule| rule.text().contains("USER-AGENT")));
    }
}

fn hex_name(name: &str, url: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(name.as_bytes());
    hasher.update(url.as_bytes());
    let digest = hasher.finalize();
    format!("{name}-{}", hex::encode(&digest[..6]))
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' {
                ch
            } else {
                '_'
            }
        })
        .take(80)
        .collect()
}
