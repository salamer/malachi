use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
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
    let jobs: Vec<_> = config
        .rule_providers
        .iter()
        .map(|(name, provider)| (name.clone(), provider.clone()))
        .collect();
    let limit = Arc::new(tokio::sync::Semaphore::new(6));
    let mut pending = Vec::with_capacity(jobs.len());
    for (name, provider) in jobs {
        let limit = limit.clone();
        let rules_dir = rules_dir.clone();
        pending.push(tokio::spawn(async move {
            let _permit = limit.acquire().await;
            let loaded = read_provider(&name, &provider, &rules_dir).await;
            (name, provider.policy, loaded)
        }));
    }
    let mut compiled = HashMap::new();
    let mut total = 0usize;
    let mut skipped = 0usize;
    let mut failed = Vec::new();
    for job in pending {
        let (name, policy, loaded) = job
            .await
            .map_err(|_| Error::new("规则集下载任务中断"))?;
        match loaded {
            Ok((body, fresh)) => {
                store(
                    config,
                    &mut compiled,
                    &mut total,
                    &mut skipped,
                    name,
                    &policy,
                    &body,
                    fresh,
                )?;
            }
            Err(err) => failed.push((name, policy, err)),
        }
    }
    if !failed.is_empty() {
        recover(config, &rules_dir, &mut compiled, &mut total, &mut skipped, failed).await?;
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

fn store(
    config: &mut Config,
    compiled: &mut HashMap<String, Vec<Rule>>,
    total: &mut usize,
    skipped: &mut usize,
    name: String,
    policy: &str,
    body: &str,
    fresh: bool,
) -> Result<()> {
    let (rules, skip) = parse_list(body, policy)?;
    *skipped += skip;
    *total += rules.len();
    if *total > MAX_COMPILED {
        bail!("规则集展开后超过 {MAX_COMPILED} 条");
    }
    if !fresh {
        config
            .warnings
            .push(format!("规则集 {name} 使用了上次缓存"));
    }
    compiled.insert(name, rules);
    Ok(())
}

async fn recover(
    config: &mut Config,
    dir: &Path,
    compiled: &mut HashMap<String, Vec<Rule>>,
    total: &mut usize,
    skipped: &mut usize,
    failed: Vec<(String, String, Error)>,
) -> Result<()> {
    let runtime = crate::runtime::Runtime::compile(config, &HashMap::new())?;
    let dns = Arc::new(crate::dns::DnsEngine::new(
        runtime.dns.clone(),
        Arc::default(),
    ));
    let nodes: Vec<_> = runtime.proxy_order.iter().take(3).cloned().collect();
    if nodes.is_empty() {
        return Err(failed
            .into_iter()
            .next()
            .map(|(_, _, err)| err)
            .unwrap_or_else(|| Error::new("规则集下载失败")));
    }
    let mut via = None;
    for (name, policy, err) in failed {
        let provider = config
            .rule_providers
            .get(&name)
            .cloned()
            .ok_or_else(|| Error::new(format!("规则集 {name} 缺少地址")))?;
        let mut last = err;
        let mut body = None;
        let candidates: Vec<String> = via.iter().cloned().chain(nodes.iter().cloned()).collect();
        let mut seen = std::collections::HashSet::new();
        for node in candidates {
            if !seen.insert(node.clone()) {
                continue;
            }
            match fetch_via_node(&runtime, &dns, &node, &provider.url).await {
                Ok(text) => {
                    via = Some(node);
                    body = Some(text);
                    break;
                }
                Err(error) => last = error,
            }
        }
        let Some(text) = body else {
            return Err(Error::new(format!(
                "规则集 {name}（{}）下载失败：{}",
                url_host(&provider.url),
                last.message
            )));
        };
        let _ = fs::write(dir.join(provider_cache_name(&name, &provider.url)), &text).await;
        config
            .warnings
            .push(format!("规则集 {name} 直连下载失败，已改经代理节点获取"));
        store(
            config,
            compiled,
            total,
            skipped,
            name,
            &policy,
            &text,
            true,
        )?;
    }
    Ok(())
}

async fn fetch_via_node(
    runtime: &crate::runtime::Runtime,
    dns: &Arc<crate::dns::DnsEngine>,
    node: &str,
    url: &str,
) -> Result<String> {
    use tokio::io::AsyncWriteExt;

    let parsed = url::Url::parse(url).map_err(|_| Error::new("规则地址无效"))?;
    let host = parsed.host_str().unwrap_or_default().to_string();
    let port = parsed.port().unwrap_or(443);
    let target = crate::addr::Target::new(crate::addr::parse_host(&host)?, port);
    let tcp = tokio::time::timeout(
        Duration::from_secs(20),
        crate::runtime::dial_tcp_leaf(runtime, dns, node, &target),
    )
    .await
    .map_err(|_| Error::new("经节点下载超时"))??;
    let mut tls = tokio_rustls::TlsConnector::from(crate::tlsutil::client_config(false, &[])?)
        .connect(crate::tlsutil::server_name(&host)?, tcp)
        .await?;
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        crate::httputil::request_path(&parsed),
        crate::httputil::http_authority(&parsed),
        concat!("Malachi/", env!("CARGO_PKG_VERSION"))
    );
    tls.write_all(request.as_bytes()).await?;
    let reply = crate::httputil::read_http_response(&mut tls, Some(MAX_FILE)).await?;
    if reply.status != 200 {
        bail!("经节点下载返回 HTTP {}", reply.status);
    }
    String::from_utf8(reply.body).map_err(|_| Error::new("规则集不是 UTF-8"))
}

async fn read_provider(name: &str, provider: &RuleProvider, dir: &Path) -> Result<(String, bool)> {
    let path = dir.join(provider_cache_name(name, &provider.url));
    if let Ok(meta) = fs::metadata(&path).await
        && let Ok(modified) = meta.modified()
        && modified.elapsed().unwrap_or(Duration::MAX) < provider.interval
        && let Ok(text) = fs::read_to_string(&path).await
        && !text.is_empty()
    {
        return Ok((text, true));
    }
    let mut last = Error::new(format!("规则集 {name} 下载失败"));
    for _ in 0..2 {
        match fetch_https_body(
            &provider.url,
            concat!("Malachi/", env!("CARGO_PKG_VERSION")),
            MAX_FILE,
        )
        .await
        {
            Ok(bytes) => {
                let text = String::from_utf8(bytes)
                    .map_err(|_| Error::new(format!("规则集 {name} 不是 UTF-8")))?;
                let _ = fs::write(&path, &text).await;
                return Ok((text, true));
            }
            Err(err) => last = err,
        }
    }
    if let Ok(text) = fs::read_to_string(&path).await
        && !text.is_empty()
    {
        return Ok((text, false));
    }
    Err(Error::new(format!(
        "规则集 {name}（{}）下载失败：{}",
        url_host(&provider.url),
        last.message
    )))
}

fn url_host(url: &str) -> &str {
    url.split("://")
        .nth(1)
        .unwrap_or(url)
        .split('/')
        .next()
        .unwrap_or(url)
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
            Err(err) => {
                last = Error::new(format!(
                    "中国 IP 段（{}）下载失败：{}",
                    url_host(url),
                    err.message
                ))
            }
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
        assert_eq!(rules[0].target(), "Proxies");
        assert!(rules.iter().any(|rule| rule.text().contains("USER-AGENT")));
    }
}

pub fn provider_cache_name(name: &str, url: &str) -> String {
    format!("{}.list", hex_name(name, url))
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
