use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{StreamExt, stream};
use sha2::{Digest, Sha256};
use tokio::fs;

use crate::config::{Config, RuleProvider};
use crate::geoip::GeoIpCn;
use crate::probes::fetch_https_body;
use crate::rule_index::{RuleIndex, RuleSets};
use crate::rules::{Rule, RuleKind};
use crate::{Error, Result, bail, storage};

const MAX_FILE: usize = 4 * 1024 * 1024;
const MAX_COMPILED: usize = 250_000;
const MAX_LINE: usize = 8 * 1024;
const CN_URLS: &[&str] = &[
    "https://rawstatic.com/Hackl0us/GeoIP2-CN/release/CN-ip-cidr.txt",
    "https://cdn.jsdelivr.net/gh/Hackl0us/GeoIP2-CN@release/CN-ip-cidr.txt",
    "https://raw.githubusercontent.com/Hackl0us/GeoIP2-CN/release/CN-ip-cidr.txt",
];

struct Loaded {
    index: RuleIndex,
    skipped: usize,
    stale: bool,
    unsaved: bool,
}

pub async fn hydrate(config: &mut Config, dir: &Path) -> Result<()> {
    // Bound the entire operation as well as each HTTP exchange. No detached
    // download tasks can write old data after the operation is cancelled.
    tokio::time::timeout(Duration::from_secs(90), hydrate_inner(config, dir))
        .await
        .map_err(|_| Error::new("更新规则超时，保留原配置"))?
}

async fn hydrate_inner(config: &mut Config, dir: &Path) -> Result<()> {
    let dir = dir.join("rules");
    let mut jobs: Vec<_> = config.rule_providers.clone().into_iter().collect();
    jobs.sort_by(|a, b| a.0.cmp(&b.0));
    let mut pending = stream::iter(jobs.into_iter().map(|(name, provider)| {
        let dir = dir.clone();
        async move {
            let result = read_provider(&name, &provider, &dir).await;
            (name, provider, result)
        }
    }))
    .buffer_unordered(6);
    let mut compiled = RuleSets::new();
    let mut total = 0;
    let mut failed = Vec::new();
    while let Some((name, provider, result)) = pending.next().await {
        match result {
            Ok(loaded) => store(
                &mut config.warnings,
                &mut compiled,
                &mut total,
                name,
                loaded,
            )?,
            Err(err) => failed.push((name, provider, err)),
        }
    }
    if !failed.is_empty() {
        // The HTTPS connection still verifies the provider certificate.
        let runtime = crate::runtime::Runtime::compile(config, &Default::default())?;
        let dns = Arc::new(crate::dns::DnsEngine::new(
            runtime.dns.clone(),
            Arc::default(),
        ));
        let mut nodes: Vec<_> = runtime.proxy_order.iter().take(3).cloned().collect();
        for (name, provider, original) in failed {
            let mut recovered = None;
            for (i, node) in nodes.iter().enumerate() {
                if let Ok(Ok(body)) = tokio::time::timeout(
                    Duration::from_secs(15),
                    fetch_via_node(&runtime, &dns, node, &provider.url),
                )
                .await
                    && let Ok(loaded) = validate_and_save(
                        &dir.join(provider_cache_name(&name, &provider.url)),
                        &provider,
                        body.into_bytes(),
                    )
                    .await
                {
                    recovered = Some((i, loaded));
                    break;
                }
            }
            let Some((i, loaded)) = recovered else {
                return Err(original);
            };
            nodes.swap(0, i);
            config
                .warnings
                .push(format!("规则集 {name} 已经由代理更新"));
            store(
                &mut config.warnings,
                &mut compiled,
                &mut total,
                name,
                loaded,
            )?;
        }
    }
    let needs_geo = config
        .rules
        .iter()
        .any(|r| matches!(r.kind, RuleKind::GeoIp { .. }))
        || compiled.values().any(|index| index.needs_geo());
    config.rule_sets = compiled;
    if needs_geo {
        config.geoip_cn = load_cn(&dir).await?;
    }
    Ok(())
}

fn store(
    warnings: &mut Vec<String>,
    sets: &mut RuleSets,
    total: &mut usize,
    name: String,
    loaded: Loaded,
) -> Result<()> {
    *total += loaded.index.len();
    if *total > MAX_COMPILED {
        bail!("规则集展开后超过 {MAX_COMPILED} 条");
    }
    if loaded.stale {
        warnings.push(format!("规则集 {name} 更新失败，沿用上次通过校验的缓存"));
    }
    if loaded.unsaved {
        warnings.push(format!("规则集 {name} 缓存写入失败，本次仍生效"));
    }
    if loaded.skipped != 0 {
        warnings.push(format!(
            "规则集 {name} 跳过 {} 条不支持的规则",
            loaded.skipped
        ));
    }
    sets.insert(name, Arc::new(loaded.index));
    Ok(())
}

async fn compile_body(provider: &RuleProvider, body: Vec<u8>) -> Result<(Loaded, Vec<u8>)> {
    let provider = provider.clone();
    tokio::task::spawn_blocking(move || {
        if body.len() > MAX_FILE {
            bail!("规则集过大");
        }
        let text = std::str::from_utf8(&body).map_err(|_| Error::new("规则集不是 UTF-8"))?;
        let text = text.trim_start_matches('\u{feff}').trim();
        if text.is_empty() || text.starts_with('<') || text.contains('\0') {
            bail!("规则集为空或返回了无效内容");
        }
        let (rules, skipped) = parse_list(text, &provider)?;
        if rules.is_empty() {
            bail!("规则集没有可用规则");
        }
        let index = RuleIndex::build(rules);
        Ok((
            Loaded {
                index,
                skipped,
                stale: false,
                unsaved: false,
            },
            body,
        ))
    })
    .await
    .map_err(|_| Error::new("规则集编译任务中断"))?
}

async fn validate_and_save(path: &Path, provider: &RuleProvider, body: Vec<u8>) -> Result<Loaded> {
    let (mut loaded, bytes) = compile_body(provider, body).await?;
    loaded.unsaved = storage::replace(path, &bytes).await.is_err();
    Ok(loaded)
}

async fn read_provider(name: &str, provider: &RuleProvider, dir: &Path) -> Result<Loaded> {
    let path = dir.join(provider_cache_name(name, &provider.url));
    let fresh = fs::metadata(&path)
        .await
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|time| time.elapsed().ok())
        .is_some_and(|age| age < provider.interval);
    let mut old = None;
    if let Ok(bytes) = storage::read_bounded(&path, MAX_FILE).await
        && let Ok((mut loaded, _)) = compile_body(provider, bytes).await
    {
        if fresh {
            return Ok(loaded);
        }
        loaded.stale = true;
        old = Some(loaded);
    }
    let deadline = if old.is_some() { 4 } else { 12 };
    let fetch = fetch_https_body(
        &provider.url,
        concat!("Malachi/", env!("CARGO_PKG_VERSION")),
        MAX_FILE,
    );
    let result = match tokio::time::timeout(Duration::from_secs(deadline), fetch).await {
        Ok(Ok(bytes)) => validate_and_save(&path, provider, bytes).await,
        Ok(Err(err)) => Err(err),
        Err(_) => Err(Error::new("规则集下载超时")),
    };
    match (result, old) {
        (Ok(loaded), _) | (Err(_), Some(loaded)) => Ok(loaded),
        (Err(err), None) => Err(Error::new(format!(
            "规则集 {name}（{}）更新失败：{}",
            url_host(&provider.url),
            err.message
        ))),
    }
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

fn url_host(url: &str) -> String {
    url::Url::parse(url)
        .ok()
        .and_then(|link| link.host_str().map(str::to_owned))
        .unwrap_or_else(|| "未知来源".into())
}

async fn load_cn(dir: &Path) -> Result<GeoIpCn> {
    let path = dir.join("geoip-cn.txt");
    if let Ok(bytes) = storage::read_bounded(&path, MAX_FILE).await
        && let Ok(text) = std::str::from_utf8(&bytes)
    {
        let parsed = GeoIpCn::parse_text(text);
        if !parsed.is_empty() {
            return Ok(parsed);
        }
    }
    let mut last = Error::new("中国 IP 段下载失败");
    for url in CN_URLS {
        match fetch_https_body(
            url,
            concat!("Malachi/", env!("CARGO_PKG_VERSION")),
            MAX_FILE,
        )
        .await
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
                let _ = storage::replace(&path, text.as_bytes()).await;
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

fn parse_list(text: &str, provider: &RuleProvider) -> Result<(Vec<Rule>, usize)> {
    let mut rules = Vec::new();
    let mut skipped = 0;
    for line in text.lines() {
        if line.len() > MAX_LINE {
            bail!("规则集存在过长的行");
        }
        let line = crate::profile::strip_rule_comment(line.trim()).trim();
        if line.is_empty()
            || line.starts_with(['#', ';'])
            || line.starts_with("//")
            || line.eq_ignore_ascii_case("payload:")
        {
            continue;
        }
        let line = line
            .strip_prefix("- ")
            .unwrap_or(line)
            .trim()
            .trim_matches(['"', '\'']);
        if line.is_empty() {
            continue;
        }
        let policy = &provider.policy;
        let rule = if provider.domains_only {
            let (kind, domain) = match line.strip_prefix('.') {
                Some(s) => ("DOMAIN-SUFFIX", s),
                None => ("DOMAIN", line),
            };
            let Ok(crate::addr::Host::Domain(domain)) = crate::addr::parse_host(domain) else {
                bail!("DOMAIN-SET 存在无效域名");
            };
            Rule::parse(&format!("{kind},{domain},{policy}"))?
        } else {
            let mut fields: Vec<_> = line.split(',').map(str::trim).collect();
            let flag = fields
                .last()
                .is_some_and(|f| f.eq_ignore_ascii_case("no-resolve"));
            if flag {
                fields.pop();
            }
            let Some(first) = fields.first() else {
                bail!("规则集存在缺少类型的规则");
            };
            let kind = first.to_ascii_uppercase();
            let kind = match kind.as_str() {
                "DEST-PORT" => "DST-PORT",
                "PROTOCOL" => "NETWORK",
                k @ ("DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" | "DOMAIN-REGEX"
                | "DOMAIN-WILDCARD" | "IP-CIDR" | "IP-CIDR6" | "SRC-IP-CIDR" | "DST-PORT"
                | "SRC-PORT" | "IN-PORT" | "GEOIP" | "USER-AGENT" | "NETWORK") => k,
                _ => {
                    skipped += 1;
                    continue;
                }
            };
            // Subrules may include a redundant target, but cannot change the set policy.
            if !(2..=3).contains(&fields.len()) || fields[1].is_empty() {
                bail!("规则集内的 {kind} 格式无效");
            }
            let no_resolve =
                flag || (provider.no_resolve && matches!(kind, "IP-CIDR" | "IP-CIDR6" | "GEOIP"));
            let suffix = if no_resolve { ",no-resolve" } else { "" };
            Rule::parse(&format!(
                "{kind},{},{policy}{suffix}",
                fields[1].trim_matches('"')
            ))
            .map_err(|_| Error::new(format!("规则集内的 {kind} 无效")))?
        };
        if rules.len() >= MAX_COMPILED {
            bail!("规则集超出容量");
        }
        rules.push(rule);
    }
    Ok((rules, skipped))
}

pub fn provider_cache_name(name: &str, url: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(name.as_bytes());
    hasher.update(url.as_bytes());
    let digest = hasher.finalize();
    let prefix: String = name
        .chars()
        .take(60)
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' {
                ch
            } else {
                '_'
            }
        })
        .collect();
    format!("{prefix}-{}.list", hex::encode(&digest[..6]))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn diagnostic_host_excludes_query_and_credentials() {
        assert_eq!(url_host("https://host.test?token=private"), "host.test");
        assert_eq!(
            url_host("https://user:pass@host.test/path?token=private"),
            "host.test"
        );
        assert_eq!(url_host("invalid?token=private"), "未知来源");
    }

    fn provider() -> RuleProvider {
        RuleProvider {
            url: "https://example.invalid/list".into(),
            interval: Duration::from_secs(3600),
            policy: "Proxies".into(),
            no_resolve: false,
            domains_only: false,
        }
    }

    #[test]
    fn reads_clash_and_surge_lines() {
        let text = "payload:\n  - DOMAIN-SUFFIX,YouTube.com\nUSER-AGENT,Argo*\nPROCESS-NAME,Google Chrome\nIP-CIDR,1.1.1.1/32,no-resolve\n";
        let (rules, skipped) = parse_list(text, &provider()).unwrap();
        assert_eq!(skipped, 1);
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0].target(), "Proxies");
        assert!(rules.iter().any(|rule| rule.text().contains("USER-AGENT")));
    }
}

#[cfg(test)]
mod cache_tests {
    use super::*;
    #[tokio::test]
    async fn bad_updates_leave_the_previous_file_intact() {
        let file =
            std::env::temp_dir().join(format!("malachi-{:016x}.list", rand::random::<u64>()));
        let provider = RuleProvider {
            url: "https://example.invalid".into(),
            interval: Duration::from_secs(3600),
            policy: "DIRECT".into(),
            domains_only: false,
            no_resolve: true,
        };
        let good = b"DOMAIN,example.net\nIP-CIDR,192.0.2.0/24\n";
        validate_and_save(&file, &provider, good.to_vec())
            .await
            .unwrap();
        for body in [
            "",
            "<html>sorry</html>",
            "# empty",
            "NONSENSE,x",
            "no-resolve",
            "IP-CIDR,wrong",
            "DOMAIN,example.net\nIP-CIDR,wrong",
        ] {
            assert!(
                validate_and_save(&file, &provider, body.as_bytes().to_vec())
                    .await
                    .is_err()
            );
            assert_eq!(std::fs::read(&file).unwrap(), good);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&file).unwrap().permissions().mode() & 0o077,
                0
            );
        }
        std::fs::remove_file(file).unwrap();
        let (list, _) = parse_list(std::str::from_utf8(good).unwrap(), &provider).unwrap();
        assert!(matches!(
            list[1].kind,
            RuleKind::IpCidr {
                no_resolve: true,
                ..
            }
        ));
    }
}
