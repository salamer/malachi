use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};

use futures_util::{StreamExt, stream};
use parking_lot::Mutex;
use tokio::io::AsyncWriteExt;
use tokio_util::sync::CancellationToken;

use crate::addr::{Network, Target, parse_host};
use crate::config::{GroupKind, MAX_PROFILE_BYTES};
use crate::engine::{Engine, Generation};
use crate::httputil::{http_authority, parse_web_url, read_http_response, request_path};
use crate::outbound::Conn;
use crate::runtime;
use crate::snapshot::{CoreEvent, DelaySnap};
use crate::tlsutil::{client_config, connect_host, server_name};
use crate::{Error, ErrorKind, Result, bail};

#[derive(Default)]
pub struct Probes {
    history: Mutex<ProbeHistory>,
}

#[derive(Default)]
struct ProbeHistory {
    sample_id: u64,
    samples: HashMap<String, DelaySnap>,
}

impl Probes {
    pub fn get(&self, target: &str) -> Option<DelaySnap> {
        self.history.lock().samples.get(target).cloned()
    }
}

type ProbePage = Result<(Vec<DelaySnap>, Option<usize>)>;

impl Engine {
    pub fn probe_generation(
        self: &Arc<Self>,
        target: String,
        url: String,
        timeout_ms: u32,
        offset: usize,
        limit: usize,
    ) -> Result<(u64, impl Future<Output = ProbePage> + Send + use<>)> {
        let config = self.require_active()?.config.clone();
        let generation = config.id;
        let engine = self.clone();
        Ok((generation, async move {
            let members = if target.is_empty() {
                config.runtime.proxy_order.as_slice()
            } else if let Some(group) = config.runtime.groups.get(&target) {
                group.config.proxies.as_slice()
            } else if target == "DIRECT" || config.runtime.proxies.contains_key(&target) {
                std::slice::from_ref(&target)
            } else {
                return Err(Error::with_kind(ErrorKind::NotFound, "没有该节点或策略组"));
            };
            let group = config.runtime.groups.get(&target);
            let default_url =
                group.map_or(config.runtime.probe_url.as_str(), |g| g.config.url.as_str());
            let url = parse_web_url(if url.is_empty() { default_url } else { &url }, false)?;
            let timeout_ms = if timeout_ms == 0 { 5000 } else { timeout_ms };
            if !(100..=30000).contains(&timeout_ms) {
                bail!("测试超时应为 100 至 30000 毫秒");
            }
            let page = members.get(offset..).unwrap_or_default();
            let page = &page[..page.len().min(limit)];
            let samples = engine
                .probe_all(
                    &config,
                    page,
                    &url,
                    Duration::from_millis(timeout_ms.into()),
                    group.map_or(&[][..], |g| g.config.expected_status.as_slice()),
                )
                .await;
            let next = (offset.saturating_add(limit) < members.len()).then_some(offset + limit);
            Ok((samples, next))
        }))
    }

    pub(crate) fn start_probes(self: &Arc<Self>, config: Arc<Generation>) -> CancellationToken {
        let cancel = CancellationToken::new();
        for group in config
            .runtime
            .groups
            .values()
            .filter(|g| matches!(g.config.kind, GroupKind::UrlTest | GroupKind::Fallback))
        {
            let engine = Arc::downgrade(self);
            let token = cancel.clone();
            let config = config.clone();
            let name = group.config.name.clone();
            tokio::spawn(async move {
                let work = async move {
                    let group = &config.runtime.groups[&name];
                    if group.config.lazy && !group.used.load(Relaxed) {
                        group.first_use.notified().await;
                    }
                    let Ok(url) = parse_web_url(&group.config.url, false) else {
                        return;
                    };
                    loop {
                        let Some(engine) = engine.upgrade() else {
                            break;
                        };
                        let samples = engine
                            .probe_all(
                                &config,
                                &group.config.proxies,
                                &url,
                                group.config.timeout,
                                &group.config.expected_status,
                            )
                            .await;
                        let best = match group.config.kind {
                            GroupKind::Fallback => {
                                samples.iter().find(|item| item.delay_ms.is_some())
                            }
                            GroupKind::UrlTest => samples
                                .iter()
                                .filter(|item| item.delay_ms.is_some())
                                .min_by_key(|item| item.delay_ms),
                            _ => None,
                        };
                        {
                            let mut winner = group.winner.lock();
                            let retain = group.config.kind == GroupKind::UrlTest
                                && best.is_some_and(|best| {
                                    samples
                                        .iter()
                                        .find(|sample| sample.name == *winner)
                                        .and_then(|sample| sample.delay_ms)
                                        .zip(best.delay_ms)
                                        .is_some_and(|(current, best)| {
                                            current
                                                <= best
                                                    .saturating_add(group.config.tolerance as u32)
                                        })
                                });
                            if !retain {
                                let next = best.map_or("", |item| item.name.as_str());
                                if *winner != next {
                                    *winner = next.into();
                                    let _ = engine.events.send(CoreEvent::GroupsChanged(config.id));
                                }
                            }
                        }
                        drop(engine);
                        let interval = group.config.interval.max(Duration::from_secs(1));
                        tokio::time::sleep(interval).await;
                    }
                };
                tokio::select! {
                    biased;
                    _ = token.cancelled() => {},
                    _ = work => {},
                }
            });
        }
        cancel
    }

    async fn probe_all(
        &self,
        config: &Generation,
        names: &[String],
        url: &url::Url,
        expiry: Duration,
        expected: &[u16],
    ) -> Vec<DelaySnap> {
        // Replace a finished probe immediately. Sorting restores profile order,
        // which matters for fallback even when a later node responded first.
        let mut jobs = Vec::with_capacity(names.len());
        for (i, name) in names.iter().enumerate() {
            if name != "REJECT" {
                jobs.push(
                    async move { (i, self.probe_one(config, name, url, expiry, expected).await) },
                );
            }
        }
        let mut done = stream::iter(jobs)
            .buffer_unordered(12)
            .collect::<Vec<_>>()
            .await;
        done.sort_unstable_by_key(|(i, _)| *i);
        done.into_iter().map(|(_, sample)| sample).collect()
    }

    async fn probe_one(
        &self,
        config: &Generation,
        name: &str,
        url: &url::Url,
        expiry: Duration,
        expected: &[u16],
    ) -> DelaySnap {
        let result = async {
            let _slot = self
                .probe_slots
                .acquire()
                .await
                .map_err(|_| Error::new("测试已结束"))?;
            tokio::time::timeout(expiry, probe_once(config, name, url, expected))
                .await
                .map_err(|_| Error::new("测试超时"))?
        }
        .await;
        let mut history = config.probes.history.lock();
        history.sample_id += 1;
        let sample_id = history.sample_id;
        let sample = match result {
            Ok(delay_ms) => DelaySnap {
                name: name.into(),
                sample_id,
                delay_ms: Some(delay_ms),
                error: String::new(),
            },
            Err(err) => DelaySnap {
                name: name.into(),
                sample_id,
                delay_ms: None,
                error: crate::monitor::limit_text(err.message, 512),
            },
        };
        history.samples.insert(name.into(), sample.clone());
        let _ = self.events.send(CoreEvent::Delay {
            generation: config.id,
            sample: sample.clone(),
        });
        sample
    }
}

async fn probe_once(
    config: &Generation,
    name: &str,
    url: &url::Url,
    expected: &[u16],
) -> Result<u32> {
    let host = parse_host(url.host_str().unwrap_or_default())?;
    let port = url.port_or_known_default().unwrap_or(80);
    let target = Target::new(host, port);
    let started = Instant::now();
    let routes = runtime::routes(&config.runtime, name, &target, Network::Tcp);
    let mut result = Err(Error::new("测试目标没有可用节点"));
    for route in &routes {
        let leaf = route.last().expect("route has leaf");
        if leaf == "REJECT" {
            bail!("测试目标为 REJECT");
        }
        result = runtime::dial_tcp_leaf(&config.runtime, &config.dns, leaf, &target).await;
        if result.is_ok() {
            break;
        }
    }
    let mut conn: Conn = result?;
    if url.scheme() == "https" {
        let connector = tokio_rustls::TlsConnector::from(client_config(false, &[])?);
        conn = Box::new(
            connector
                .connect(server_name(&target.host_display())?, conn)
                .await?,
        );
    }
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Malachi\r\nConnection: close\r\n\r\n",
        request_path(url),
        http_authority(url)
    );
    conn.write_all(request.as_bytes()).await?;
    let response = read_http_response(&mut conn, None).await?;
    let matches = if expected.is_empty() {
        (200..400).contains(&response.status)
    } else {
        expected.contains(&response.status)
    };
    if !matches {
        bail!("测速服务器返回 HTTP {}", response.status);
    }
    Ok(started.elapsed().as_millis().min(u128::from(u32::MAX)) as u32)
}

pub async fn fetch_https_body(url: &str, user_agent: &str, max_bytes: usize) -> Result<Vec<u8>> {
    let mut url = parse_web_url(url, true)?;
    let ua = if user_agent.is_empty() {
        concat!("Malachi/", env!("CARGO_PKG_VERSION"))
    } else {
        user_agent
    };
    tokio::time::timeout(Duration::from_secs(20), async {
        for _ in 0..4 {
            let host = url.host_str().unwrap_or_default().trim_matches(['[', ']']);
            let tcp = connect_host(host, url.port().unwrap_or(443), true).await?;
            let mut tls = tokio_rustls::TlsConnector::from(client_config(false, &[])?)
                .connect(server_name(host)?, tcp)
                .await?;
            let request = format!(
                "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {ua}\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
                request_path(&url),
                http_authority(&url)
            );
            tls.write_all(request.as_bytes()).await?;
            let reply = read_http_response(&mut tls, Some(max_bytes)).await?;
            if matches!(reply.status, 301 | 302 | 303 | 307 | 308) {
                let location = reply
                    .header("location")
                    .ok_or_else(|| Error::new("重定向缺少 Location"))?;
                let next = url
                    .join(location)
                    .map_err(|_| Error::new("重定向地址无效"))?;
                url = parse_web_url(next.as_str(), true)?;
                continue;
            }
            if reply.status != 200 {
                bail!("下载返回 HTTP {}", reply.status);
            }
            return Ok(reply.body);
        }
        bail!("重定向次数超出限制");
    })
    .await
    .map_err(|_| Error::with_kind(ErrorKind::Network, "下载超时"))?
    .map_err(|err| err.as_kind(ErrorKind::Network))
}

pub async fn fetch_subscription(
    url: &str,
    user_agent: &str,
) -> Result<(crate::profile::Format, String)> {
    if user_agent.len() > 256 || !user_agent.bytes().all(|byte| (32..=126).contains(&byte)) {
        bail!("User-Agent 的长度或字符无效");
    }
    let ua = if user_agent.is_empty() {
        concat!("Malachi/", env!("CARGO_PKG_VERSION"))
    } else {
        user_agent
    };
    let bytes = fetch_https_body(url, ua, MAX_PROFILE_BYTES).await?;
    crate::profile::decode_subscription(bytes)
}
