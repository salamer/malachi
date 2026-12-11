//! Load a Surge profile and exercise routing, delay, and inbound tunnels.
//! Prints node names and timings only. Server addresses and secrets stay out of the log.

use std::env;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use malachi_core::config::ListenOverride;
use malachi_core::profile::{Format, inspect};
use malachi_core::snapshot::ConnectionSnap;
use malachi_core::tlsutil::client_config;
use malachi_core::Engine;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;

#[tokio::main]
async fn main() {
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .ok();
    let path = env::args_os().nth(1).unwrap_or_else(|| {
        eprintln!("用法: malachi-live <surge.conf>");
        std::process::exit(2);
    });
    let code = match run(&path).await {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("失败: {}", clean(&err));
            1
        }
    };
    std::process::exit(code);
}

async fn run(path: &std::ffi::OsStr) -> Result<(), String> {
    let text = std::fs::read_to_string(path).map_err(|err| err.to_string())?;
    let report = inspect(&text, Format::Surge, false);
    println!(
        "导入: applicable={} 节点={} 策略组={} 顶层规则={} 诊断={}",
        report.applicable,
        report.proxy_count,
        report.group_count,
        report.rule_count,
        report.diagnostics.len()
    );
    for item in &report.diagnostics {
        println!(
            "  {} {}: {}",
            if item.warning { "警告" } else { "错误" },
            item.code,
            clean(&item.message)
        );
    }
    if !report.applicable {
        return Err("配置不能应用".into());
    }
    let mut yaml = report.yaml.ok_or("转换没有生成 YAML")?;
    let dns_port = free_udp().await?;
    let replaced = yaml.matches("127.0.0.1:1053").count();
    yaml = yaml.replace("127.0.0.1:1053", &format!("127.0.0.1:{dns_port}"));
    if replaced == 0 {
        return Err("转换结果里没有本地 DNS 监听".into());
    }
    let mixed = free_tcp().await?;
    let dir = std::env::temp_dir().join(format!("malachi-live-{}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|err| err.to_string())?;
    let engine = Engine::new(dir.clone()).await;
    let listen = ListenOverride {
        http: None,
        socks: None,
        mixed: Some(mixed),
        allow_lan: Some(false),
    };
    let started = Instant::now();
    let mut deferred: Vec<(String, String)> = Vec::new();
    if let Err(err) = engine.apply(&yaml, "live", Some(listen.clone())).await {
        let message = err.to_string();
        if !message.contains("www.naiixi.com") {
            return Err(clean(&message));
        }
        println!("直接下载失败: {}", clean(&message));
        let (reduced, missing) = without_host(&yaml, "www.naiixi.com")?;
        deferred = missing;
        println!(
            "本机连不上 www.naiixi.com，先加载其余规则集，再用节点重试 {} 个",
            deferred.len()
        );
        for (name, _) in &deferred {
            println!("  暂缓 {name}");
        }
        engine
            .apply(&reduced, "live", Some(listen.clone()))
            .await
            .map_err(|err| clean(&err.to_string()))?;
    }
    engine.start().await.map_err(|err| err.to_string())?;
    let state = engine.state();
    println!(
        "已启动: 混合端口 {mixed}，DNS {}，耗时 {:.1}s，警告 {}",
        state
            .active_listen
            .as_ref()
            .and_then(|item| item.dns_listen.clone())
            .unwrap_or_else(|| "无".into()),
        started.elapsed().as_secs_f32(),
        state.warning_count
    );
    for log in engine.monitor().logs(None, 12) {
        println!("  日志: {}", clean(&log.message));
    }

    println!("测速: http://www.gstatic.com/generate_204 ，超时 8s");
    let (_generation, task) = engine
        .probe_generation(String::new(), String::new(), 8000, 0, 64)
        .map_err(|err| err.to_string())?;
    let (samples, next) = task.await.map_err(|err| err.to_string())?;
    if next.is_some() {
        println!("  还有未测节点，本次只测了前 64 个");
    }
    summarize_delay(&samples);
    if let Ok((_generation, task)) =
        engine.probe_generation("DIRECT".into(), String::new(), 8000, 0, 1)
    {
        if let Ok((direct, _)) = task.await {
            for item in direct {
                match item.delay_ms {
                    Some(ms) => println!("  直连测速: {ms} ms"),
                    None => println!("  直连测速失败: {}", clean(&item.error)),
                }
            }
        }
    }
    let best = samples
        .iter()
        .filter(|item| item.name != "DIRECT" && item.delay_ms.is_some())
        .min_by_key(|item| item.delay_ms);
    let Some(best) = best else {
        engine.stop().await.ok();
        return Err("没有任何代理节点测速成功".into());
    };
    let best_name = best.name.clone();
    let best_ms = best.delay_ms.unwrap_or(0);
    engine
        .select("Proxies", &best_name)
        .await
        .map_err(|err| format!("切换 Proxies 失败: {err}"))?;
    println!("已将 Proxies 切到最快节点 {best_name} ({best_ms} ms)");

    let mut failed = 0;
    if !deferred.is_empty() {
        let mut saved = 0usize;
        for (name, url) in &deferred {
            match fetch_through(mixed, url).await {
                Ok(body) if rule_text(&body) => {
                    let file = dir
                        .join("rules")
                        .join(malachi_core::provider_cache_name(name, url));
                    if let Some(parent) = file.parent() {
                        std::fs::create_dir_all(parent).map_err(|err| err.to_string())?;
                    }
                    std::fs::write(&file, &body).map_err(|err| err.to_string())?;
                    saved += 1;
                    println!("经代理取回规则集 {name}，{} 字节", body.len());
                }
                Ok(_) => println!("经代理取回的 {name} 不是规则列表"),
                Err(err) => println!("经代理仍无法下载 {name}: {}", clean(&err)),
            }
        }
        if saved == deferred.len() {
            engine
                .apply(&yaml, "live", Some(listen))
                .await
                .map_err(|err| clean(&err.to_string()))?;
            engine
                .select("Proxies", &best_name)
                .await
                .map_err(|err| clean(&err.to_string()))?;
            println!("已用取回的规则集重新应用完整配置");
        } else {
            println!(
                "完整配置仍缺 {} 个规则集，后续检查用其余规则",
                deferred.len() - saved
            );
            failed += 1;
        }
    }

    failed += check(
        "HTTP 隧道访问 gstatic",
        http_get(mixed, "www.gstatic.com", 80, "/generate_204").await,
        &engine,
        "www.gstatic.com",
        Expect::Proxied,
    )
    .await;
    failed += check(
        "SOCKS 隧道 HTTPS gstatic",
        https_status(mixed, "www.gstatic.com", "/generate_204").await,
        &engine,
        "www.gstatic.com",
        Expect::Proxied,
    )
    .await;
    failed += check(
        "直连 captive.apple.com",
        http_get(mixed, "captive.apple.com", 80, "/").await,
        &engine,
        "captive.apple.com",
        Expect::Direct,
    )
    .await;
    failed += check(
        "国内域名 www.baidu.com",
        socks_open(mixed, "www.baidu.com", 443).await,
        &engine,
        "www.baidu.com",
        Expect::Direct,
    )
    .await;
    failed += check(
        "YouTube 域名",
        socks_open(mixed, "www.youtube.com", 443).await,
        &engine,
        "www.youtube.com",
        Expect::Proxied,
    )
    .await;
    failed += check(
        "本地 DNS 解析 www.qq.com",
        dns_query(dns_port, "www.qq.com").await,
        &engine,
        "www.qq.com",
        Expect::Ignore,
    )
    .await;
    failed += check(
        "本地 DNS 解析 www.google.com",
        dns_query(dns_port, "www.google.com").await,
        &engine,
        "www.google.com",
        Expect::Ignore,
    )
    .await;
    failed += check(
        "UDP 直连国内 DNS",
        socks_dns(mixed, "223.5.5.5", 53).await,
        &engine,
        "223.5.5.5",
        Expect::Direct,
    )
    .await;
    failed += check(
        "UDP 经代理访问 8.8.8.8:53",
        socks_dns(mixed, "8.8.8.8", 53).await,
        &engine,
        "8.8.8.8",
        Expect::Proxied,
    )
    .await;
    failed += check(
        "局域网 UDP 443 不拦截",
        socks_udp_send(mixed, "192.168.1.1", 443).await,
        &engine,
        "192.168.1.1",
        Expect::Direct,
    )
    .await;
    failed += check(
        "公网 UDP 443 按 QUIC 拒绝",
        socks_udp_send(mixed, "1.1.1.1", 443).await,
        &engine,
        "1.1.1.1",
        Expect::Reject,
    )
    .await;

    engine.stop().await.map_err(|err| err.to_string())?;
    println!("系统代理未改动。失败项: {failed}");
    if failed > 0 {
        return Err(format!("{failed} 项网络检查未通过"));
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum Expect {
    Direct,
    Proxied,
    Reject,
    Ignore,
}

async fn check(
    title: &str,
    result: Result<String, String>,
    engine: &Engine,
    host: &str,
    expect: Expect,
) -> i32 {
    tokio::time::sleep(Duration::from_millis(200)).await;
    let snap = latest(engine, host);
    let route = snap
        .as_ref()
        .map(|item| {
            format!(
                "规则={} 策略={} 出站={}",
                item.rule, item.policy, item.leaf
            )
        })
        .unwrap_or_else(|| "没有连接记录".into());
    let route_ok = match expect {
        Expect::Ignore => true,
        Expect::Direct => snap.as_ref().is_some_and(is_direct),
        Expect::Proxied => snap.as_ref().is_some_and(|item| !is_direct(item) && item.leaf != "REJECT"),
        Expect::Reject => snap
            .as_ref()
            .is_some_and(|item| item.leaf == "REJECT" || item.policy == "REJECT"),
    };
    match (&result, route_ok) {
        (Ok(detail), true) => {
            println!("通过 {title}: {detail} | {route}");
            0
        }
        (Ok(detail), false) => {
            println!("失败 {title}: 结果 {detail}，选路不符 | {route}");
            1
        }
        (Err(err), _) => {
            println!("失败 {title}: {} | {route}", clean(err));
            1
        }
    }
}

fn is_direct(item: &ConnectionSnap) -> bool {
    item.leaf == "DIRECT"
        || item.policy == "DIRECT"
        || item.policy.contains("Direct")
}

fn latest(engine: &Engine, host: &str) -> Option<ConnectionSnap> {
    let host = host.to_ascii_lowercase();
    engine
        .monitor()
        .connections(None, 80, false)
        .into_iter()
        .find(|item| {
            item.host.eq_ignore_ascii_case(&host)
                || item.destination.to_ascii_lowercase().contains(&host)
        })
}

fn summarize_delay(samples: &[malachi_core::snapshot::DelaySnap]) {
    let regions = ["香港", "美国", "日本", "台湾", "新加坡", "直连", "其他"];
    for region in regions {
        let rows: Vec<_> = samples
            .iter()
            .filter(|item| bucket(&item.name) == region)
            .collect();
        if rows.is_empty() {
            continue;
        }
        let mut ok: Vec<u32> = rows.iter().filter_map(|item| item.delay_ms).collect();
        ok.sort_unstable();
        let median = ok.get(ok.len() / 2).copied();
        let min = ok.first().copied();
        println!(
            "  {region}: {}/{} 成功，最快 {}，中位 {}",
            ok.len(),
            rows.len(),
            min.map(|ms| format!("{ms} ms")).unwrap_or_else(|| "-".into()),
            median
                .map(|ms| format!("{ms} ms"))
                .unwrap_or_else(|| "-".into())
        );
    }
    let mut ranked: Vec<_> = samples
        .iter()
        .filter_map(|item| item.delay_ms.map(|ms| (ms, item.name.as_str())))
        .collect();
    ranked.sort_by_key(|item| item.0);
    println!("  最快 5 个:");
    for (ms, name) in ranked.iter().take(5) {
        println!("    {name}  {ms} ms");
    }
    let failed: Vec<_> = samples.iter().filter(|item| item.delay_ms.is_none()).collect();
    if !failed.is_empty() {
        println!("  测速失败 {} 个:", failed.len());
        for item in failed.iter().take(12) {
            println!("    {}  {}", item.name, clean(&item.error));
        }
        if failed.len() > 12 {
            println!("    … 其余 {} 个省略", failed.len() - 12);
        }
    }
}

fn bucket(name: &str) -> &'static str {
    if name.contains("香港") {
        "香港"
    } else if name.contains("美国") {
        "美国"
    } else if name.contains("日本") {
        "日本"
    } else if name.contains("台湾") {
        "台湾"
    } else if name.contains("新加坡") {
        "新加坡"
    } else if name == "DIRECT" {
        "直连"
    } else {
        "其他"
    }
}

async fn http_get(port: u16, host: &str, dest: u16, path: &str) -> Result<String, String> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|err| err.to_string())?;
    let req = format!("CONNECT {host}:{dest} HTTP/1.1\r\nHost: {host}:{dest}\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|err| err.to_string())?;
    let status = read_status(&mut stream).await?;
    if status != 200 {
        return Err(format!("CONNECT HTTP {status}"));
    }
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|err| err.to_string())?;
    let status = read_status(&mut stream).await?;
    Ok(format!("HTTP {status}"))
}

async fn https_status(port: u16, host: &str, path: &str) -> Result<String, String> {
    let tcp = socks_connect(port, host, 443).await?;
    let config = client_config(false, &[]).map_err(|err| err.to_string())?;
    let name = ServerName::try_from(host.to_string()).map_err(|_| "SNI 无效")?;
    let mut tls = timeout(
        Duration::from_secs(20),
        tokio_rustls::TlsConnector::from(config).connect(name, tcp),
    )
    .await
    .map_err(|_| "TLS 超时".to_string())?
    .map_err(|err| format!("TLS: {err}"))?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    tls.write_all(req.as_bytes())
        .await
        .map_err(|err| err.to_string())?;
    let status = read_status(&mut tls).await?;
    Ok(format!("HTTPS {status}"))
}

async fn socks_open(port: u16, host: &str, dest: u16) -> Result<String, String> {
    socks_connect(port, host, dest).await?;
    Ok(format!("TCP {host}:{dest} 已接通"))
}

async fn socks_connect(port: u16, host: &str, dest: u16) -> Result<TcpStream, String> {
    let mut stream = timeout(Duration::from_secs(20), TcpStream::connect(("127.0.0.1", port)))
        .await
        .map_err(|_| "连接本地代理超时")?
        .map_err(|err| err.to_string())?;
    stream
        .write_all(&[5, 1, 0])
        .await
        .map_err(|err| err.to_string())?;
    let mut greet = [0u8; 2];
    stream
        .read_exact(&mut greet)
        .await
        .map_err(|err| err.to_string())?;
    let mut req = vec![5, 1, 0, 3, host.len() as u8];
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&dest.to_be_bytes());
    stream.write_all(&req).await.map_err(|err| err.to_string())?;
    let mut head = [0u8; 4];
    timeout(Duration::from_secs(20), stream.read_exact(&mut head))
        .await
        .map_err(|_| "SOCKS 响应超时")?
        .map_err(|err| err.to_string())?;
    if head[1] != 0 {
        return Err(format!("SOCKS 失败码 {}", head[1]));
    }
    let rest = match head[3] {
        1 => 6,
        4 => 18,
        3 => {
            let mut len = [0u8; 1];
            stream
                .read_exact(&mut len)
                .await
                .map_err(|err| err.to_string())?;
            len[0] as usize + 2
        }
        _ => return Err("SOCKS 地址类型无效".into()),
    };
    let mut skip = vec![0u8; rest];
    stream
        .read_exact(&mut skip)
        .await
        .map_err(|err| err.to_string())?;
    Ok(stream)
}

async fn socks_dns(port: u16, host: &str, dest: u16) -> Result<String, String> {
    let payload = socks_udp(port, host, dest, &dns_wire("example.com"), Duration::from_secs(12)).await?;
    if payload.len() < 12 {
        return Err("DNS 回包过短".into());
    }
    let answers = u16::from_be_bytes([payload[6], payload[7]]);
    Ok(format!("DNS 应答 {answers} 条"))
}

async fn socks_udp_send(port: u16, host: &str, dest: u16) -> Result<String, String> {
    match timeout(
        Duration::from_secs(2),
        socks_udp(port, host, dest, b"ping", Duration::from_secs(2)),
    )
    .await
    {
        Ok(Ok(bytes)) => Ok(format!("收到 {} 字节", bytes.len())),
        Ok(Err(_)) | Err(_) => Ok("无回包".into()),
    }
}

async fn socks_udp(
    port: u16,
    host: &str,
    dest: u16,
    payload: &[u8],
    wait: Duration,
) -> Result<Vec<u8>, String> {
    let stream = socks_associate(port).await?;
    let relay = stream.1;
    let socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .map_err(|err| err.to_string())?;
    let mut packet = vec![0, 0, 0, 1];
    let ip: std::net::Ipv4Addr = host.parse().map_err(|_| "UDP 目标需要 IPv4")?;
    packet.extend_from_slice(&ip.octets());
    packet.extend_from_slice(&dest.to_be_bytes());
    packet.extend_from_slice(payload);
    socket
        .send_to(&packet, relay)
        .await
        .map_err(|err| err.to_string())?;
    let mut buf = vec![0u8; 2048];
    let (n, _) = timeout(wait, socket.recv_from(&mut buf))
        .await
        .map_err(|_| "UDP 超时".to_string())?
        .map_err(|err| err.to_string())?;
    let data = &buf[..n];
    let header = match data.get(3).copied() {
        Some(1) => 10,
        Some(4) => 22,
        Some(3) => 4 + 1 + data.get(4).copied().unwrap_or(0) as usize + 2,
        _ => return Err("UDP 回包地址无效".into()),
    };
    if data.len() < header {
        return Err("UDP 回包过短".into());
    }
    drop(stream);
    Ok(data[header..].to_vec())
}

async fn socks_associate(port: u16) -> Result<(TcpStream, SocketAddr), String> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|err| err.to_string())?;
    stream
        .write_all(&[5, 1, 0])
        .await
        .map_err(|err| err.to_string())?;
    let mut greet = [0u8; 2];
    stream
        .read_exact(&mut greet)
        .await
        .map_err(|err| err.to_string())?;
    stream
        .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .map_err(|err| err.to_string())?;
    let mut head = [0u8; 4];
    stream
        .read_exact(&mut head)
        .await
        .map_err(|err| err.to_string())?;
    if head[1] != 0 || head[3] != 1 {
        return Err(format!("UDP ASSOCIATE 失败 {}", head[1]));
    }
    let mut rest = [0u8; 6];
    stream
        .read_exact(&mut rest)
        .await
        .map_err(|err| err.to_string())?;
    let addr = SocketAddr::from((
        std::net::Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3]),
        u16::from_be_bytes([rest[4], rest[5]]),
    ));
    let addr = if addr.ip().is_unspecified() {
        SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, addr.port()))
    } else {
        addr
    };
    Ok((stream, addr))
}

async fn dns_query(port: u16, name: &str) -> Result<String, String> {
    let socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .map_err(|err| err.to_string())?;
    socket
        .send_to(&dns_wire(name), format!("127.0.0.1:{port}"))
        .await
        .map_err(|err| err.to_string())?;
    let mut buf = [0u8; 512];
    let (n, _) = timeout(Duration::from_secs(8), socket.recv_from(&mut buf))
        .await
        .map_err(|_| "本地 DNS 超时".to_string())?
        .map_err(|err| err.to_string())?;
    if n < 12 {
        return Err("DNS 回包过短".into());
    }
    let rcode = buf[3] & 0x0f;
    let answers = u16::from_be_bytes([buf[6], buf[7]]);
    if rcode != 0 {
        return Err(format!("DNS rcode {rcode}"));
    }
    Ok(format!("应答 {answers} 条"))
}

fn dns_wire(name: &str) -> Vec<u8> {
    let mut query = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0, 0, 1, 0, 1]);
    query
}

async fn read_status(stream: &mut (impl AsyncReadExt + Unpin)) -> Result<u16, String> {
    let status = timeout(Duration::from_secs(20), async {
        let line = read_line(stream).await?;
        let text = String::from_utf8_lossy(&line);
        let status = text
            .split_whitespace()
            .nth(1)
            .and_then(|item| item.parse().ok())
            .ok_or_else(|| format!("无法解析状态行 {text}"))?;
        loop {
            let line = read_line(stream).await?;
            if line.iter().all(|byte| byte.is_ascii_whitespace()) {
                break;
            }
        }
        Ok(status)
    })
    .await
    .map_err(|_| "读取状态行超时".to_string())?;
    status
}

async fn read_line(stream: &mut (impl AsyncReadExt + Unpin)) -> Result<Vec<u8>, String> {
    let mut line = Vec::new();
    loop {
        let byte = stream.read_u8().await.map_err(|err| err.to_string())?;
        if byte == b'\n' {
            return Ok(line);
        }
        line.push(byte);
        if line.len() > 8192 {
            return Err("响应头过长".into());
        }
    }
}

async fn free_tcp() -> Result<u16, String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|err| err.to_string())?;
    Ok(listener.local_addr().map_err(|err| err.to_string())?.port())
}

async fn free_udp() -> Result<u16, String> {
    let socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .map_err(|err| err.to_string())?;
    Ok(socket.local_addr().map_err(|err| err.to_string())?.port())
}

fn without_host(yaml: &str, host: &str) -> Result<(String, Vec<(String, String)>), String> {
    let mut root: serde_yaml::Value =
        serde_yaml::from_str(yaml).map_err(|err| err.to_string())?;
    let map = root.as_mapping_mut().ok_or("配置不是映射")?;
    let mut dropped = Vec::new();
    if let Some(providers) = map
        .get_mut(serde_yaml::Value::String("rule-providers".into()))
        .and_then(serde_yaml::Value::as_mapping_mut)
    {
        let keys: Vec<_> = providers.keys().cloned().collect();
        for key in keys {
            let url = providers
                .get(&key)
                .and_then(serde_yaml::Value::as_mapping)
                .and_then(|item| item.get(serde_yaml::Value::String("url".into())))
                .and_then(serde_yaml::Value::as_str)
                .unwrap_or("");
            if url.contains(host) {
                dropped.push((
                    key.as_str().unwrap_or("rules").to_string(),
                    url.to_string(),
                ));
                providers.remove(&key);
            }
        }
    }
    if let Some(rules) = map
        .get_mut(serde_yaml::Value::String("rules".into()))
        .and_then(serde_yaml::Value::as_sequence_mut)
    {
        rules.retain(|rule| {
            let text = rule.as_str().unwrap_or("");
            !dropped
                .iter()
                .any(|(name, _)| text.starts_with(&format!("RULE-SET,{name},")))
        });
    }
    let text = serde_yaml::to_string(&root).map_err(|err| err.to_string())?;
    Ok((text, dropped))
}

async fn fetch_through(port: u16, url: &str) -> Result<Vec<u8>, String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or("规则地址不是 HTTPS")?;
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    let host = host.split(':').next().unwrap_or(host);
    let tcp = socks_connect(port, host, 443).await?;
    let config = client_config(false, &[]).map_err(|err| err.to_string())?;
    let name = ServerName::try_from(host.to_string()).map_err(|_| "SNI 无效")?;
    let mut tls = timeout(
        Duration::from_secs(20),
        tokio_rustls::TlsConnector::from(config).connect(name, tcp),
    )
    .await
    .map_err(|_| "经代理连接规则地址超时".to_string())?
    .map_err(|err| format!("TLS: {err}"))?;
    let request = format!(
        "GET /{path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Malachi\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    tls.write_all(request.as_bytes())
        .await
        .map_err(|err| err.to_string())?;
    let response = malachi_core::httputil::read_http_response(&mut tls, Some(4 * 1024 * 1024))
        .await
        .map_err(|err| err.to_string())?;
    if response.status != 200 {
        return Err(format!("HTTP {}", response.status));
    }
    Ok(response.body)
}

fn rule_text(body: &[u8]) -> bool {
    let text = String::from_utf8_lossy(body);
    !text.contains("<html")
        && (text.contains("DOMAIN") || text.contains("IP-CIDR") || text.contains("USER-AGENT"))
}

fn clean(text: &str) -> String {
    text.split_whitespace()
        .map(|word| {
            let bare = word.trim_matches(|ch: char| {
                !ch.is_ascii_alphanumeric() && ch != '.' && ch != '-' && ch != ':'
            });
            if bare.contains("password")
                || bare.contains(".sbs")
                || bare.contains("ixigua")
                || bare.starts_with("np2")
            {
                "[已省略]"
            } else {
                word
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}
