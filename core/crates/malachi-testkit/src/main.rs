//! Independent client for the Malachi kernel.
//! It speaks SOCKS itself and runs its own protocol servers.

use std::net::SocketAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use malachi_core::Engine;
use malachi_ffi::pb::{self, ClientMessage};
use prost::Message;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Mutex;

#[tokio::main]
async fn main() {
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .ok();
    if let Some(path) = std::env::args_os().nth(1) {
        if let Err(err) = inspect_profile(Path::new(&path)) {
            eprintln!("{err}");
            std::process::exit(1);
        }
        return;
    }
    let mut failed = 0;
    failed += check("SOCKS TCP 直连", socks_tcp_direct()).await;
    failed += check("SOCKS UDP 直连", socks_udp_direct()).await;
    failed += check("HTTP CONNECT 直连", http_connect_direct()).await;
    failed += check("HTTP 绝对 URL 转发", http_absolute()).await;
    failed += check("AnyTLS TCP 会话复用", anytls_reuse()).await;
    failed += check("AnyTLS 八路并发双向大数据回显", anytls_bulk()).await;
    failed += check("AnyTLS UDP over TCP v2", anytls_udp()).await;
    failed += check("Shadowsocks TCP", shadowsocks_tcp()).await;
    failed += check("Trojan TCP", trojan_tcp()).await;
    failed += check("VLESS TCP", vless_tcp()).await;
    failed += check("不支持的配置会报错并保留旧配置", reject_and_keep()).await;
    failed += check("热重载保持已有 TCP", hot_reload_keeps_tcp()).await;
    failed += check("新端口绑定失败保留旧监听", bind_failure_keeps_old()).await;
    failed += check("同端口切换监听协议与立即重启", switch_listener_kind()).await;
    failed += check("FFI 监控与启停", ffi_monitor()).await;
    failed += check("DNS TCP/UDP 监听与绑定回滚", dns_and_rollback()).await;
    failed += check("HTTP 上游保留 CONNECT 后首包", http_upstream_banner()).await;
    if failed == 0 {
        println!("全部 {count} 项通过", count = 17);
    } else {
        eprintln!("{failed} 项失败");
        std::process::exit(1);
    }
}

async fn check(name: &str, test: impl std::future::Future<Output = Result<(), String>>) -> usize {
    match tokio::time::timeout(Duration::from_secs(25), test).await {
        Ok(Ok(())) => {
            println!("通过  {name}");
            0
        }
        Ok(Err(err)) => {
            eprintln!("失败  {name}: {err}");
            1
        }
        Err(_) => {
            eprintln!("失败  {name}: 超时");
            1
        }
    }
}

async fn socks_tcp_direct() -> Result<(), String> {
    let echo = echo_tcp().await?;
    let engine = test_engine().await;
    let port = free_port().await?;
    apply_and_start(&engine, &direct_yaml(port), "direct").await?;
    let mut sock = socks_connect(port, "127.0.0.1", echo).await?;
    sock.write_all(b"ping").await.map_err(|e| e.to_string())?;
    let mut buf = [0u8; 4];
    sock.read_exact(&mut buf).await.map_err(|e| e.to_string())?;
    if &buf != b"ping" {
        return Err(format!("回显不符 {:?}", buf));
    }
    engine.stop().await.map_err(|e| e.to_string())?;
    Ok(())
}

async fn socks_udp_direct() -> Result<(), String> {
    let echo = echo_udp().await?;
    let engine = test_engine().await;
    let port = free_port().await?;
    apply_and_start(&engine, &direct_yaml(port), "udp").await?;
    let payload = socks_udp(port, "127.0.0.1", echo, b"pong").await?;
    if payload != b"pong" {
        return Err(format!("UDP 回显不符 {payload:?}"));
    }
    engine.stop().await.map_err(|e| e.to_string())?;
    Ok(())
}

async fn http_connect_direct() -> Result<(), String> {
    let echo = echo_tcp().await?;
    let engine = test_engine().await;
    let port = free_port().await?;
    apply_and_start(&engine, &direct_yaml(port), "http").await?;
    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|e| e.to_string())?;
    let req = format!("CONNECT 127.0.0.1:{echo} HTTP/1.1\r\nHost: 127.0.0.1:{echo}\r\n\r\nabc");
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.map_err(|e| e.to_string())?);
        if head.len() > 4096 {
            return Err("HTTP CONNECT 响应头过大".into());
        }
    }
    if !head.starts_with(b"HTTP/1.1 200") {
        return Err(format!(
            "HTTP CONNECT 响应无效：{}",
            String::from_utf8_lossy(&head)
        ));
    }
    let mut got = [0u8; 3];
    stream
        .read_exact(&mut got)
        .await
        .map_err(|e| e.to_string())?;
    if &got != b"abc" {
        return Err("HTTP 隧道回显不符".into());
    }
    engine.stop().await.map_err(|e| e.to_string())?;
    Ok(())
}

async fn anytls_reuse() -> Result<(), String> {
    let echo = echo_tcp().await?;
    let (server_port, handshakes) = anytls_server("secret").await?;
    let engine = test_engine().await;
    let port = free_port().await?;
    apply_and_start(&engine, &anytls_yaml(port, server_port, "secret"), "anytls").await?;
    exchange_socks(port, echo, b"one").await?;
    tokio::time::sleep(Duration::from_millis(300)).await;
    exchange_socks(port, echo, b"two").await?;
    let count = handshakes.load(Ordering::Relaxed);
    if count != 1 {
        return Err(format!("期望复用同一 TLS 会话，实际握手 {count} 次"));
    }
    engine.stop().await.map_err(|e| e.to_string())?;
    Ok(())
}

async fn anytls_bulk() -> Result<(), String> {
    let echo = echo_tcp().await?;
    let (server_port, _) = anytls_server("secret").await?;
    let engine = test_engine().await;
    let port = free_port().await?;
    apply_and_start(&engine, &anytls_yaml(port, server_port, "secret"), "bulk").await?;
    let mut workers = tokio::task::JoinSet::new();
    for id in 0..8u8 {
        workers.spawn(async move {
            let mut sock = socks_connect(port, "127.0.0.1", echo).await?;
            let (mut reader, mut writer) = sock.split();
            // Use unique payloads and an unaligned final frame. Read and write
            // concurrently so a full receiving window cannot deadlock the test.
            let bytes: Vec<_> = (0..(512 * 1024 + 37))
                .map(|i: usize| ((i * 31 + i / 257) as u8).wrapping_add(id))
                .collect();
            let mut recv = vec![0; bytes.len()];
            tokio::try_join!(writer.write_all(&bytes), reader.read_exact(&mut recv))
                .map_err(|e| e.to_string())?;
            if bytes != recv {
                return Err(format!("连接 {id} 的回显内容不一致"));
            }
            Ok::<(), String>(())
        });
    }
    while let Some(result) = workers.join_next().await {
        result.map_err(|e| e.to_string())??;
    }
    engine.stop().await.map_err(|e| e.to_string())?;
    Ok(())
}

async fn anytls_udp() -> Result<(), String> {
    let echo = echo_udp().await?;
    let (server_port, _) = anytls_server("secret").await?;
    let engine = test_engine().await;
    let port = free_port().await?;
    apply_and_start(
        &engine,
        &anytls_yaml(port, server_port, "secret"),
        "anytls-udp",
    )
    .await?;
    let payload = socks_udp(port, "127.0.0.1", echo, b"udp2").await?;
    if payload != b"udp2" {
        return Err(format!("AnyTLS UDP 回显不符 {payload:?}"));
    }
    engine.stop().await.map_err(|e| e.to_string())?;
    Ok(())
}

async fn shadowsocks_tcp() -> Result<(), String> {
    let echo = echo_tcp().await?;
    let server = ss_server("password").await?;
    let engine = test_engine().await;
    let port = free_port().await?;
    let yaml = format!(
        "mixed-port: {port}\nallow-lan: false\nmode: rule\nproxies:\n  - name: ss\n    type: ss\n    server: 127.0.0.1\n    port: {server}\n    cipher: aes-256-gcm\n    password: password\nrules:\n  - MATCH,ss\n"
    );
    apply_and_start(&engine, &yaml, "ss").await?;
    exchange_socks(port, echo, b"ssok").await?;
    engine.stop().await.map_err(|e| e.to_string())?;
    Ok(())
}

async fn trojan_tcp() -> Result<(), String> {
    let echo = echo_tcp().await?;
    let server = trojan_server("password").await?;
    let engine = test_engine().await;
    let port = free_port().await?;
    let yaml = format!(
        "mixed-port: {port}\nallow-lan: false\nmode: rule\nproxies:\n  - name: trojan\n    type: trojan\n    server: 127.0.0.1\n    port: {server}\n    password: password\n    sni: localhost\n    skip-cert-verify: true\nrules:\n  - MATCH,trojan\n"
    );
    apply_and_start(&engine, &yaml, "trojan").await?;
    exchange_socks(port, echo, b"tj").await?;
    engine.stop().await.map_err(|e| e.to_string())?;
    Ok(())
}

async fn vless_tcp() -> Result<(), String> {
    let echo = echo_tcp().await?;
    let server = vless_server().await?;
    let engine = test_engine().await;
    let port = free_port().await?;
    let yaml = format!(
        "mixed-port: {port}\nallow-lan: false\nmode: rule\nproxies:\n  - name: vless\n    type: vless\n    server: 127.0.0.1\n    port: {server}\n    uuid: 11111111-1111-1111-1111-111111111111\n    tls: true\n    servername: localhost\n    skip-cert-verify: true\nrules:\n  - MATCH,vless\n"
    );
    apply_and_start(&engine, &yaml, "vless").await?;
    exchange_socks(port, echo, b"vx").await?;
    engine.stop().await.map_err(|e| e.to_string())?;
    Ok(())
}

async fn reject_and_keep() -> Result<(), String> {
    let echo = echo_tcp().await?;
    let engine = test_engine().await;
    let port = free_port().await?;
    apply_and_start(&engine, &direct_yaml(port), "keep").await?;
    let bad = "mixed-port: 1\nproxies:\n  - name: bad\n    type: vmess\n    server: 127.0.0.1\n    port: 1\n    uuid: 11111111-1111-1111-1111-111111111111\n    cipher: auto\nrules:\n  - MATCH,bad\n";
    let err = engine
        .apply(bad, "bad", None)
        .await
        .err()
        .map(|item| item.to_string())
        .unwrap_or_default();
    if !err.contains("vmess") {
        return Err(format!("期望拒绝 vmess，实际：{err}"));
    }
    exchange_socks(port, echo, b"stay").await?;
    let geo = "mixed-port: 9\nrules:\n  - GEOIP,ZZ,DIRECT\n";
    let err = engine
        .apply(geo, "geo", None)
        .await
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
    if !err.contains("GEOIP") {
        return Err(format!("期望拒绝 GEOIP，实际：{err}"));
    }
    exchange_socks(port, echo, b"still").await?;
    engine.stop().await.map_err(|e| e.to_string())?;
    Ok(())
}

async fn hot_reload_keeps_tcp() -> Result<(), String> {
    let echo = echo_tcp().await?;
    let engine = test_engine().await;
    let port = free_port().await?;
    apply_and_start(&engine, &direct_yaml(port), "reload").await?;
    let mut sock = socks_connect(port, "127.0.0.1", echo).await?;
    sock.write_all(b"aaaa").await.map_err(|e| e.to_string())?;
    let mut buf = [0u8; 4];
    sock.read_exact(&mut buf).await.map_err(|e| e.to_string())?;
    let reject =
        format!("mixed-port: {port}\nallow-lan: false\nmode: rule\nrules:\n  - MATCH,REJECT\n");
    engine
        .apply(&reject, "reload", None)
        .await
        .map_err(|e| e.to_string())?;
    sock.write_all(b"bbbb").await.map_err(|e| e.to_string())?;
    sock.read_exact(&mut buf)
        .await
        .map_err(|e| format!("热重载后旧连接断开：{e}"))?;
    if &buf != b"bbbb" {
        return Err("热重载后旧连接数据不符".into());
    }
    if socks_connect(port, "127.0.0.1", echo).await.is_ok() {
        return Err("新连接本应被 REJECT".into());
    }
    engine.stop().await.map_err(|e| e.to_string())?;
    Ok(())
}

async fn bind_failure_keeps_old() -> Result<(), String> {
    let echo = echo_tcp().await?;
    let engine = test_engine().await;
    let port = free_port().await?;
    let occupied = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let busy = occupied.local_addr().map_err(|e| e.to_string())?.port();
    apply_and_start(&engine, &direct_yaml(port), "bind").await?;
    let yaml = direct_yaml(busy);
    let err = engine
        .apply(&yaml, "bind", None)
        .await
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
    if !err.contains("绑定") {
        return Err(format!("期望绑定失败，实际：{err}"));
    }
    exchange_socks(port, echo, b"old").await?;
    drop(occupied);
    engine.stop().await.map_err(|e| e.to_string())?;
    Ok(())
}

async fn ffi_monitor() -> Result<(), String> {
    let mut ffi = tokio::task::spawn_blocking(Ffi::open)
        .await
        .map_err(|e| e.to_string())??;
    let echo = echo_tcp().await?;
    let port = free_port().await?;
    use pb::client_message::Body as Cmd;
    use pb::reply::Body;
    ffi.submit(1, None, Cmd::Hello(pb::Empty {}), 0)?;
    let Body::Hello(hello) = ffi.wait_reply(1).await? else {
        return Err("缺少 Hello".into());
    };
    if hello.protocol_major != 2 {
        return Err("ABI 版本无效".into());
    }

    ffi.submit(
        2,
        Some(0),
        Cmd::Apply(pb::ApplyRequest {
            yaml: direct_yaml(port),
            profile_name: "ffi".into(),
            listen: None,
        }),
        0,
    )?;
    ffi.submit(3, None, Cmd::Start(pb::Empty {}), 0)?;
    let Body::State(applied) = ffi.wait_reply(2).await? else {
        return Err("缺少应用状态".into());
    };
    let Body::State(started) = ffi.wait_reply(3).await? else {
        return Err("缺少启动状态".into());
    };
    if applied.running || applied.generation != 1 || !started.running || started.generation != 1 {
        return Err("Apply 与 Start 执行顺序错误".into());
    }

    ffi.submit(
        4,
        Some(0),
        Cmd::GetPage(pb::PageRequest {
            section: pb::Section::Rules as i32,
            ..Default::default()
        }),
        0,
    )?;
    ffi.expect_error(4, pb::failure::Code::Conflict).await?;
    ffi.submit(
        5,
        Some(1),
        Cmd::Apply(pb::ApplyRequest {
            yaml: direct_yaml(port),
            listen: Some(pb::ListenOverride {
                mixed_port: Some(70000),
                ..Default::default()
            }),
            ..Default::default()
        }),
        0,
    )?;
    ffi.expect_error(5, pb::failure::Code::InvalidArgument)
        .await?;

    exchange_socks(port, echo, b"ffi!").await?;
    let mut saw_traffic = false;
    let mut saw_connection = false;
    for _ in 0..50 {
        if let Some(batch) = ffi.poll()? {
            saw_traffic |= batch
                .traffic
                .is_some_and(|t| t.upload_total >= 4 && t.download_total >= 4);
            saw_connection |= batch.events.iter().any(|e| {
                matches!(&e.body,
                Some(pb::event::Body::Connection(c)) if c.generation == 1 && c.leaf == "DIRECT")
            });
        }
        if saw_traffic && saw_connection {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    if !saw_traffic || !saw_connection {
        return Err(format!(
            "监控事件不足 traffic={saw_traffic} conn={saw_connection}"
        ));
    }

    for id in 6..22 {
        ffi.submit(id, None, Cmd::GetState(pb::Empty {}), 0)?;
    }
    ffi.submit(22, None, Cmd::Stop(pb::Empty {}), -3)?;
    for id in 6..22 {
        if !matches!(ffi.wait_reply(id).await?, Body::State(_)) {
            return Err("应答丢失".into());
        }
    }
    ffi.submit(22, None, Cmd::Stop(pb::Empty {}), 0)?;
    if !matches!(ffi.wait_reply(22).await?, Body::State(state) if !state.running && state.active_listen.is_none())
    {
        return Err("Stop 返回了错误状态".into());
    }
    if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
        return Err("停止后端口仍在监听".into());
    }
    ffi.submit(22, None, Cmd::GetState(pb::Empty {}), -8)?;
    let old_handle = ffi.handle;
    ffi.close()?;
    let mut reopened = tokio::task::spawn_blocking(Ffi::open)
        .await
        .map_err(|e| e.to_string())??;
    if old_handle == reopened.handle {
        return Err("重建时复用了 ABI 句柄".into());
    }
    reopened.close()
}

struct Ffi {
    handle: u64,
    fd: Option<OwnedFd>,
    queued: std::collections::HashMap<u64, pb::reply::Body>,
}

impl Ffi {
    fn open() -> Result<Self, String> {
        let dir = std::env::temp_dir().join(format!(
            "malachi-ffi-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        let path = dir.to_string_lossy();
        let mut fd = -1;
        let mut handle = 0;
        let code =
            unsafe { malachi_ffi::malachi_open(path.as_ptr(), path.len(), &mut handle, &mut fd) };
        if code != 0 {
            return Err(format!("malachi_open -> {code}"));
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) } & libc::O_NONBLOCK == 0 {
            return Err("通知 FD 必须是非阻塞的".into());
        }
        Ok(Self {
            handle,
            fd: Some(fd),
            queued: Default::default(),
        })
    }

    fn submit(
        &self,
        id: u64,
        generation: Option<u64>,
        body: pb::client_message::Body,
        expected: i32,
    ) -> Result<(), String> {
        let bytes = ClientMessage {
            request_id: id,
            protocol_major: 2,
            if_generation: generation,
            body: Some(body),
        }
        .encode_to_vec();
        let code = unsafe { malachi_ffi::malachi_submit(self.handle, bytes.as_ptr(), bytes.len()) };
        if code == expected {
            Ok(())
        } else {
            Err(format!("submit({id}) {code}, expected {expected}"))
        }
    }

    fn poll(&mut self) -> Result<Option<pb::PollBatch>, String> {
        let mut raw = std::ptr::null();
        let mut len = 0;
        let code = unsafe { malachi_ffi::malachi_poll(self.handle, &mut raw, &mut len) };
        match code {
            0 => Ok(None),
            1 => {
                let decoded =
                    unsafe { pb::PollBatch::decode(std::slice::from_raw_parts(raw, len)) };
                unsafe {
                    malachi_ffi::malachi_free(raw, len);
                }
                decoded.map(Some).map_err(|err| err.to_string())
            }
            _ => Err(format!("poll -> {code}")),
        }
    }

    async fn wait_reply(&mut self, id: u64) -> Result<pb::reply::Body, String> {
        loop {
            if let Some(reply) = self.queued.remove(&id) {
                return Ok(reply);
            }
            if let Some(batch) = self.poll()? {
                for reply in batch.replies {
                    self.queued
                        .insert(reply.request_id, reply.body.ok_or("空应答")?);
                }
            } else {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }

    async fn expect_error(&mut self, id: u64, expected: pb::failure::Code) -> Result<(), String> {
        match self.wait_reply(id).await? {
            pb::reply::Body::Failure(error) if error.code == expected as i32 => Ok(()),
            body => Err(format!("预期失败码 {expected:?}，实际 {body:?}")),
        }
    }

    fn close(&mut self) -> Result<(), String> {
        drop(self.fd.take());
        let handle = std::mem::take(&mut self.handle);
        let code = tokio::task::block_in_place(|| malachi_ffi::malachi_close(handle));
        if code == 0 {
            Ok(())
        } else {
            Err(format!("malachi_close -> {code}"))
        }
    }
}

impl Drop for Ffi {
    fn drop(&mut self) {
        if self.handle != 0 {
            let _ = self.close();
        }
    }
}

fn inspect_profile(path: &Path) -> Result<(), String> {
    use malachi_core::profile::{Format, inspect};
    let config = std::fs::read_to_string(path).map_err(|err| err.to_string())?;
    let strict = inspect(&config, Format::Auto, false);
    print_inspection("strict", &strict);
    if strict.format == Format::Surge && !strict.applicable {
        let converted = inspect(&config, Format::Surge, true);
        print_inspection("nodes-only", &converted);
        return Err("完整配置验证失败。仅节点预检结果已单列。".into());
    } else if !strict.applicable {
        return Err("配置验证失败".into());
    }
    Ok(())
}

fn print_inspection(kind: &str, result: &malachi_core::profile::Inspection) {
    let mut counts = std::collections::BTreeMap::new();
    for diagnostic in &result.diagnostics {
        *counts.entry(diagnostic.code).or_insert(0) += 1;
    }
    println!(
        "{kind}: applicable={}, nodes={}, groups={}, rules={}, diagnostics={counts:?}",
        result.applicable, result.proxy_count, result.group_count, result.rule_count
    );
}

async fn http_absolute() -> Result<(), String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let origin = listener.local_addr().map_err(|e| e.to_string())?.port();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.map_err(|e| e.to_string())?;
        let mut data = Vec::new();
        while !data.ends_with(b"\r\n\r\n") {
            data.push(socket.read_u8().await.map_err(|e| e.to_string())?);
            if data.len() > 4096 {
                return Err("请求头太长".into());
            }
        }
        let head = std::str::from_utf8(&data)
            .map_err(|e| e.to_string())?
            .to_ascii_lowercase();
        if !head.starts_with("post /example?a=1 http/1.1\r\n")
            || head.contains("proxy-authorization")
            || head.contains("x-hop")
            || !head.contains(&format!("host: 127.0.0.1:{origin}"))
        {
            return Err(format!("转发请求头不符：{head}"));
        }
        let mut body = [0; 4];
        socket
            .read_exact(&mut body)
            .await
            .map_err(|e| e.to_string())?;
        if &body != b"ping" {
            return Err("请求体不符".into());
        }
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\npong")
            .await
            .map_err(|e| e.to_string())
    });
    let engine = test_engine().await;
    let port = free_port().await?;
    apply_and_start(&engine, &direct_yaml(port), "http-absolute").await?;
    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|e| e.to_string())?;
    let input = format!(
        "POST http://127.0.0.1:{origin}/example?a=1 HTTP/1.1\r\nHost: local.invalid\r\nConnection: x-hop, close\r\nx-hop: abc\r\nProxy-Authorization: Basic abc\r\nContent-Length: 4\r\n\r\nping"
    );
    stream
        .write_all(input.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    let mut reply = Vec::new();
    stream
        .read_to_end(&mut reply)
        .await
        .map_err(|e| e.to_string())?;
    server.await.map_err(|e| e.to_string())??;
    if !reply.starts_with(b"HTTP/1.1 200") || !reply.ends_with(b"pong") {
        return Err("转发响应不符".into());
    }
    engine.stop().await.map_err(|e| e.to_string())?;
    Ok(())
}

async fn switch_listener_kind() -> Result<(), String> {
    let echo = echo_tcp().await?;
    let engine = test_engine().await;
    let port = free_port().await?;
    apply_and_start(&engine, &direct_yaml(port), "mixed").await?;
    engine
        .apply(
            &format!("socks-port: {port}\nrules: [\"MATCH,DIRECT\"]\n"),
            "socks",
            None,
        )
        .await
        .map_err(|e| e.to_string())?;
    exchange_socks(port, echo, b"kind").await?;
    engine.stop().await.map_err(|e| e.to_string())?;
    engine.start().await.map_err(|e| e.to_string())?;
    exchange_socks(port, echo, b"restart").await?;
    engine.stop().await.map_err(|e| e.to_string())?;
    Ok(())
}

async fn dns_and_rollback() -> Result<(), String> {
    let engine = test_engine().await;
    let port = free_port().await?;
    let dns_port = free_port().await?;
    let yaml = |dns_port| {
        format!(
            "mixed-port: {port}\ndns:\n  enable: true\n  listen: 127.0.0.1:{dns_port}\n  enhanced-mode: fake-ip\nrules: [\"MATCH,DIRECT\"]\n"
        )
    };
    apply_and_start(&engine, &yaml(dns_port), "dns").await?;
    let query =
        b"\x02\x22\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x04test\x00\x00\x01\x00\x01";
    let udp = UdpSocket::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    udp.connect(("127.0.0.1", dns_port))
        .await
        .map_err(|e| e.to_string())?;
    udp.send(query).await.map_err(|e| e.to_string())?;
    let mut data = [0u8; 512];
    let len = udp.recv(&mut data).await.map_err(|e| e.to_string())?;
    if data[..len].last_chunk::<4>() != Some(&[198, 18, 0, 1]) {
        return Err("DNS UDP 未返回预期 Fake IP".into());
    }
    let mut tcp = TcpStream::connect(("127.0.0.1", dns_port))
        .await
        .map_err(|e| e.to_string())?;
    tcp.write_u16(query.len() as u16)
        .await
        .map_err(|e| e.to_string())?;
    tcp.write_all(query).await.map_err(|e| e.to_string())?;
    let tcp_len = tcp.read_u16().await.map_err(|e| e.to_string())? as usize;
    if tcp_len != len {
        return Err("DNS TCP 与 UDP 长度不一致".into());
    }
    let mut tcp_reply = vec![0u8; tcp_len];
    tcp.read_exact(&mut tcp_reply)
        .await
        .map_err(|e| e.to_string())?;
    if tcp_reply != data[..len] {
        return Err("DNS TCP 与 UDP 响应不一致".into());
    }
    let blocked = UdpSocket::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let busy_port = blocked.local_addr().map_err(|e| e.to_string())?.port();
    let before = engine.generation();
    let error = engine
        .apply(&yaml(busy_port), "busy-dns", None)
        .await
        .err()
        .ok_or("DNS UDP 冲突应失败")?;
    if !matches!(error.kind, malachi_core::ErrorKind::BindFailed) || engine.generation() != before {
        return Err("绑定失败时配置代号被提交".into());
    }
    if TcpStream::connect(("127.0.0.1", busy_port)).await.is_ok() {
        return Err("失败后仍残留 DNS TCP 监听".into());
    }
    udp.send(query).await.map_err(|e| e.to_string())?;
    if udp.recv(&mut data).await.map_err(|e| e.to_string())? != len {
        return Err("原 DNS 监听未保留".into());
    }
    engine.stop().await.map_err(|e| e.to_string())?;
    Ok(())
}

async fn http_upstream_banner() -> Result<(), String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let upstream = listener.local_addr().map_err(|e| e.to_string())?.port();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.map_err(|e| e.to_string())?;
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(socket.read_u8().await.map_err(|e| e.to_string())?);
            if head.len() > 4096 {
                return Err("上游 CONNECT 请求头过大".to_owned());
            }
        }
        if !head.starts_with(b"CONNECT 127.0.0.1:42 HTTP/1.1") {
            return Err("上游 CONNECT 目标不符".into());
        }
        socket
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nbanner")
            .await
            .map_err(|e| e.to_string())
    });
    let port = free_port().await?;
    let engine = test_engine().await;
    let config = format!(
        "mixed-port: {port}\nproxies: [{{name: up, type: http, server: 127.0.0.1, port: {upstream}}}]\nrules: [\"MATCH,up\"]\n"
    );
    apply_and_start(&engine, &config, "upstream-http").await?;
    let mut client = socks_connect(port, "127.0.0.1", 42).await?;
    let mut banner = [0u8; 6];
    client
        .read_exact(&mut banner)
        .await
        .map_err(|e| e.to_string())?;
    server.await.map_err(|e| e.to_string())??;
    if &banner != b"banner" {
        return Err("上游 CONNECT 包含的首包没有转发".into());
    }
    engine.stop().await.map_err(|e| e.to_string())?;
    Ok(())
}

async fn test_engine() -> Arc<Engine> {
    let dir = std::env::temp_dir().join(format!(
        "malachi-test-{}-{}",
        std::process::id(),
        rand_u32()
    ));
    let _ = std::fs::create_dir_all(&dir);
    Engine::new(dir).await
}

fn rand_u32() -> u32 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .subsec_nanos()
}

async fn free_port() -> Result<u16, String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    drop(listener);
    Ok(port)
}

fn direct_yaml(port: u16) -> String {
    format!("mixed-port: {port}\nallow-lan: false\nmode: rule\nrules:\n  - MATCH,DIRECT\n")
}

fn anytls_yaml(port: u16, server: u16, password: &str) -> String {
    format!(
        "mixed-port: {port}\nallow-lan: false\nmode: rule\nproxies:\n  - name: anytls\n    type: anytls\n    server: 127.0.0.1\n    port: {server}\n    password: {password}\n    sni: localhost\n    skip-cert-verify: true\n    udp: true\nrules:\n  - MATCH,anytls\n"
    )
}

async fn apply_and_start(engine: &Arc<Engine>, yaml: &str, name: &str) -> Result<(), String> {
    engine
        .apply(yaml, name, None)
        .await
        .map_err(|e| e.to_string())?;
    engine.start().await.map_err(|e| e.to_string())?;
    Ok(())
}

async fn exchange_socks(port: u16, echo: u16, payload: &[u8]) -> Result<(), String> {
    let mut sock = socks_connect(port, "127.0.0.1", echo).await?;
    sock.write_all(payload).await.map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; payload.len()];
    sock.read_exact(&mut buf).await.map_err(|e| e.to_string())?;
    if buf != payload {
        return Err(format!("回显不符 {buf:?}"));
    }
    Ok(())
}

async fn socks_connect(port: u16, host: &str, dest: u16) -> Result<TcpStream, String> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|e| e.to_string())?;
    stream
        .write_all(&[5, 1, 0])
        .await
        .map_err(|e| e.to_string())?;
    let mut greet = [0u8; 2];
    stream
        .read_exact(&mut greet)
        .await
        .map_err(|e| e.to_string())?;
    let mut req = vec![5, 1, 0, 3, host.len() as u8];
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&dest.to_be_bytes());
    stream.write_all(&req).await.map_err(|e| e.to_string())?;
    let mut head = [0u8; 4];
    stream
        .read_exact(&mut head)
        .await
        .map_err(|e| e.to_string())?;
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
                .map_err(|e| e.to_string())?;
            len[0] as usize + 2
        }
        _ => return Err("SOCKS 地址类型无效".into()),
    };
    let mut skip = vec![0u8; rest];
    stream
        .read_exact(&mut skip)
        .await
        .map_err(|e| e.to_string())?;
    Ok(stream)
}

async fn socks_udp(port: u16, host: &str, dest: u16, payload: &[u8]) -> Result<Vec<u8>, String> {
    let stream = socks_connect_udp(port).await?;
    let relay = stream.1;
    let socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let mut packet = vec![0, 0, 0, 3, host.len() as u8];
    packet.extend_from_slice(host.as_bytes());
    packet.extend_from_slice(&dest.to_be_bytes());
    packet.extend_from_slice(payload);
    socket
        .send_to(&packet, relay)
        .await
        .map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut buf))
        .await
        .map_err(|_| "UDP 超时".to_string())?
        .map_err(|e| e.to_string())?;
    let data = &buf[..n];
    if data.len() < 4 {
        return Err("UDP 回包过短".into());
    }
    let header = match data[3] {
        1 => 4 + 4 + 2,
        4 => 4 + 16 + 2,
        3 => 4 + 1 + data[4] as usize + 2,
        _ => return Err("UDP 回包地址无效".into()),
    };
    Ok(data[header..].to_vec())
}

async fn socks_connect_udp(port: u16) -> Result<(TcpStream, SocketAddr), String> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|e| e.to_string())?;
    stream
        .write_all(&[5, 1, 0])
        .await
        .map_err(|e| e.to_string())?;
    let mut greet = [0u8; 2];
    stream
        .read_exact(&mut greet)
        .await
        .map_err(|e| e.to_string())?;
    stream
        .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .map_err(|e| e.to_string())?;
    let mut head = [0u8; 4];
    stream
        .read_exact(&mut head)
        .await
        .map_err(|e| e.to_string())?;
    if head[1] != 0 {
        return Err(format!("UDP ASSOCIATE 失败 {}", head[1]));
    }
    let mut rest = [0u8; 6];
    stream
        .read_exact(&mut rest)
        .await
        .map_err(|e| e.to_string())?;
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

async fn echo_tcp() -> Result<u16, String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = socket.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if socket.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    Ok(port)
}

async fn echo_udp() -> Result<u16, String> {
    let socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let port = socket.local_addr().map_err(|e| e.to_string())?.port();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        loop {
            let Ok((n, peer)) = socket.recv_from(&mut buf).await else {
                break;
            };
            let _ = socket.send_to(&buf[..n], peer).await;
        }
    });
    Ok(port)
}

fn tls_server() -> Result<Arc<rustls::ServerConfig>, String> {
    let cert =
        rcgen::generate_simple_self_signed(vec!["localhost".into()]).map_err(|e| e.to_string())?;
    let cert_der = cert.cert.der().clone();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
        cert.signing_key.serialize_der(),
    ));
    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key)
        .map_err(|e| e.to_string())?;
    Ok(Arc::new(config))
}

async fn anytls_server(password: &str) -> Result<(u16, Arc<AtomicUsize>), String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let config = tls_server()?;
    let handshakes = Arc::new(AtomicUsize::new(0));
    let counter = handshakes.clone();
    let expected = Sha256::digest(password.as_bytes());
    tokio::spawn(async move {
        let acceptor = tokio_rustls::TlsAcceptor::from(config);
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let counter = counter.clone();
            let expected = expected;
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                counter.fetch_add(1, Ordering::Relaxed);
                let _ = anytls_session(&mut tls, &expected).await;
            });
        }
    });
    Ok((port, handshakes))
}

struct StreamPipe {
    buf: Vec<u8>,
    tx: Option<tokio::sync::mpsc::UnboundedSender<Vec<u8>>>,
}

async fn anytls_session(
    tls: &mut tokio_rustls::server::TlsStream<TcpStream>,
    expected: &[u8],
) -> Result<(), String> {
    let mut hash = [0u8; 32];
    tls.read_exact(&mut hash).await.map_err(|e| e.to_string())?;
    if hash != expected {
        return Err("密码不符".into());
    }
    let mut len_buf = [0u8; 2];
    tls.read_exact(&mut len_buf)
        .await
        .map_err(|e| e.to_string())?;
    let pad = u16::from_be_bytes(len_buf) as usize;
    if pad > 0 {
        let mut padding = vec![0u8; pad];
        tls.read_exact(&mut padding)
            .await
            .map_err(|e| e.to_string())?;
    }
    let streams = Arc::new(Mutex::new(
        std::collections::HashMap::<u32, StreamPipe>::new(),
    ));
    let (mut reader, mut writer) = tokio::io::split(tls);
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    let write = async {
        while let Some(frame) = rx.recv().await {
            if writer.write_all(&frame).await.is_err() {
                break;
            }
        }
    };
    let read = async {
        loop {
            let mut header = [0u8; 7];
            if reader.read_exact(&mut header).await.is_err() {
                break;
            }
            let cmd = header[0];
            let sid = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
            let len = u16::from_be_bytes([header[5], header[6]]) as usize;
            let mut data = vec![0u8; len];
            if len > 0 && reader.read_exact(&mut data).await.is_err() {
                break;
            }
            if cmd == 4 {
                let _ = tx.send(frame(10, 0, b"v=2"));
            } else if cmd == 8 {
                let _ = tx.send(frame(9, sid, b""));
            } else if cmd == 3 {
                let mut map = streams.lock().await;
                map.remove(&sid);
            } else if cmd == 2 {
                let mut map = streams.lock().await;
                let pipe = map.entry(sid).or_insert_with(|| StreamPipe {
                    buf: Vec::new(),
                    tx: None,
                });
                if let Some(sender) = &pipe.tx {
                    let _ = sender.send(data);
                    continue;
                }
                pipe.buf.extend_from_slice(&data);
                if let Some((target, used)) = take_socks(&pipe.buf) {
                    let rest = pipe.buf[used..].to_vec();
                    pipe.buf.clear();
                    let (data_tx, data_rx) = tokio::sync::mpsc::unbounded_channel();
                    if !rest.is_empty() {
                        let _ = data_tx.send(rest);
                    }
                    pipe.tx = Some(data_tx);
                    let out = tx.clone();
                    tokio::spawn(async move {
                        let _ = relay_stream(out, sid, target, data_rx).await;
                    });
                }
            }
        }
    };
    tokio::select! { _ = read => {}, _ = write => {} }
    Ok(())
}

async fn relay_stream(
    tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    sid: u32,
    target: String,
    mut incoming: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
) -> Result<(), String> {
    if target.starts_with("sp.v2.udp-over-tcp.arpa") {
        let _ = tx.send(frame(7, sid, b""));
        return relay_uot(tx, sid, &mut incoming).await;
    }
    let addr: SocketAddr = target
        .parse()
        .map_err(|e: std::net::AddrParseError| e.to_string())?;
    let mut tcp = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
    let _ = tx.send(frame(7, sid, b""));
    let (mut read, mut write) = tcp.split();
    let mut buf = [0u8; 4096];
    loop {
        tokio::select! {
            incoming = incoming.recv() => {
                match incoming {
                    Some(chunk) => {
                        if write.write_all(&chunk).await.is_err() { break; }
                    }
                    None => break,
                }
            }
            result = read.read(&mut buf) => {
                let Ok(n) = result else { break };
                if n == 0 { break; }
                if tx.send(frame(2, sid, &buf[..n])).is_err() { break; }
            }
        }
    }
    let _ = tx.send(frame(3, sid, b""));
    Ok(())
}

async fn relay_uot(
    tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    sid: u32,
    incoming: &mut tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
) -> Result<(), String> {
    let mut pending = Vec::new();
    while pending.is_empty() {
        let Some(chunk) = incoming.recv().await else {
            return Ok(());
        };
        pending.extend_from_slice(&chunk);
    }
    if pending[0] != 1 {
        return Err("只接受 UoT v2 connect".into());
    }
    pending = pending[1..].to_vec();
    let used = loop {
        if let Some((_, used)) = take_socks(&pending) {
            break used;
        }
        let Some(chunk) = incoming.recv().await else {
            return Ok(());
        };
        pending.extend_from_slice(&chunk);
    };
    pending = pending[used..].to_vec();
    while pending.len() >= 2 {
        let len = u16::from_be_bytes([pending[0], pending[1]]) as usize;
        if pending.len() < 2 + len {
            break;
        }
        let payload = pending[2..2 + len].to_vec();
        pending = pending[2 + len..].to_vec();
        let mut packet = (payload.len() as u16).to_be_bytes().to_vec();
        packet.extend_from_slice(&payload);
        let _ = tx.send(frame(2, sid, &packet));
    }
    while let Some(chunk) = incoming.recv().await {
        pending.extend_from_slice(&chunk);
        while pending.len() >= 2 {
            let len = u16::from_be_bytes([pending[0], pending[1]]) as usize;
            if pending.len() < 2 + len {
                break;
            }
            let payload = pending[2..2 + len].to_vec();
            pending = pending[2 + len..].to_vec();
            let mut packet = (payload.len() as u16).to_be_bytes().to_vec();
            packet.extend_from_slice(&payload);
            let _ = tx.send(frame(2, sid, &packet));
        }
    }
    Ok(())
}

fn frame(cmd: u8, sid: u32, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(cmd);
    out.extend_from_slice(&sid.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

fn take_socks(buf: &[u8]) -> Option<(String, usize)> {
    if buf.is_empty() {
        return None;
    }
    match buf[0] {
        1 if buf.len() >= 7 => {
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Some((
                format!("{}.{}.{}.{}:{port}", buf[1], buf[2], buf[3], buf[4]),
                7,
            ))
        }
        3 if buf.len() >= 2 => {
            let len = buf[1] as usize;
            if buf.len() < 2 + len + 2 {
                return None;
            }
            let host = String::from_utf8_lossy(&buf[2..2 + len]);
            let port = u16::from_be_bytes([buf[2 + len], buf[3 + len]]);
            Some((format!("{host}:{port}"), 4 + len))
        }
        4 if buf.len() >= 19 => {
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Some((format!("[::]:{port}"), 19))
        }
        _ => None,
    }
}

async fn ss_server(password: &str) -> Result<u16, String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let key = evp(password.as_bytes(), 32);
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let key = key.clone();
            tokio::spawn(async move {
                let _ = ss_handle(&mut socket, &key).await;
            });
        }
    });
    Ok(port)
}

async fn ss_handle(socket: &mut TcpStream, key: &[u8]) -> Result<(), String> {
    let mut salt = [0u8; 32];
    socket
        .read_exact(&mut salt)
        .await
        .map_err(|e| e.to_string())?;
    let sub = hkdf(&salt, key);
    let mut nonce = [0u8; 12];
    let plain = ss_open(socket, &sub, &mut nonce).await?;
    let Some((target, used)) = take_socks(&plain) else {
        return Err("ss 地址无效".into());
    };
    let initial = plain[used..].to_vec();
    let addr: SocketAddr = target
        .parse()
        .map_err(|e: std::net::AddrParseError| e.to_string())?;
    let mut remote = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
    if !initial.is_empty() {
        remote
            .write_all(&initial)
            .await
            .map_err(|e| e.to_string())?;
    }
    let mut response_salt = [0u8; 32];
    rand_fill(&mut response_salt);
    let write_key = hkdf(&response_salt, key);
    let mut write_nonce = [0u8; 12];
    let (mut reader, mut writer) = socket.split();
    let (mut remote_read, mut remote_write) = remote.split();
    let upload = async {
        loop {
            let chunk = match ss_open(&mut reader, &sub, &mut nonce).await {
                Ok(chunk) if chunk.is_empty() => continue,
                Ok(chunk) => chunk,
                Err(_) => break,
            };
            if remote_write.write_all(&chunk).await.is_err() {
                break;
            }
        }
    };
    let download = async {
        let mut buf = [0u8; 1024];
        let mut first = true;
        while let Ok(n) = remote_read.read(&mut buf).await {
            if n == 0 {
                break;
            }
            if first {
                if writer.write_all(&response_salt).await.is_err() {
                    break;
                }
                first = false;
            }
            if ss_seal(&mut writer, &write_key, &mut write_nonce, &buf[..n])
                .await
                .is_err()
            {
                break;
            }
        }
    };
    tokio::join!(upload, download);
    Ok(())
}

async fn ss_open<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    key: &[u8],
    nonce: &mut [u8; 12],
) -> Result<Vec<u8>, String> {
    let mut len_ct = [0u8; 18];
    reader
        .read_exact(&mut len_ct)
        .await
        .map_err(|e| e.to_string())?;
    let len_plain = aead_open(key, nonce, &len_ct)?;
    inc(nonce);
    let len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
    let mut body = vec![0u8; len + 16];
    reader
        .read_exact(&mut body)
        .await
        .map_err(|e| e.to_string())?;
    let plain = aead_open(key, nonce, &body)?;
    inc(nonce);
    Ok(plain)
}

async fn ss_seal<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    key: &[u8],
    nonce: &mut [u8; 12],
    payload: &[u8],
) -> Result<(), String> {
    let len = (payload.len() as u16).to_be_bytes();
    let mut out = aead_seal(key, nonce, &len)?;
    inc(nonce);
    out.extend(aead_seal(key, nonce, payload)?);
    inc(nonce);
    writer.write_all(&out).await.map_err(|e| e.to_string())
}

fn aead_seal(key: &[u8], nonce: &[u8; 12], plain: &[u8]) -> Result<Vec<u8>, String> {
    use aes_gcm::{
        Aes256Gcm, KeyInit, Nonce,
        aead::{Aead, Payload},
    };
    Aes256Gcm::new_from_slice(key)
        .map_err(|e| e.to_string())?
        .encrypt(
            &Nonce::from(*nonce),
            Payload {
                msg: plain,
                aad: b"",
            },
        )
        .map_err(|_| "加密失败".into())
}

fn aead_open(key: &[u8], nonce: &[u8; 12], cipher: &[u8]) -> Result<Vec<u8>, String> {
    use aes_gcm::{
        Aes256Gcm, KeyInit, Nonce,
        aead::{Aead, Payload},
    };
    Aes256Gcm::new_from_slice(key)
        .map_err(|e| e.to_string())?
        .decrypt(
            &Nonce::from(*nonce),
            Payload {
                msg: cipher,
                aad: b"",
            },
        )
        .map_err(|_| "解密失败".into())
}

fn evp(password: &[u8], key_len: usize) -> Vec<u8> {
    use md5::{Digest, Md5};
    let mut out = Vec::new();
    let mut prev = Vec::new();
    while out.len() < key_len {
        let mut hasher = Md5::new();
        hasher.update(&prev);
        hasher.update(password);
        prev = hasher.finalize_reset().to_vec();
        out.extend_from_slice(&prev);
    }
    out.truncate(key_len);
    out
}

fn hkdf(salt: &[u8], key: &[u8]) -> Vec<u8> {
    use hkdf::Hkdf;
    use sha1::Sha1;
    let hk = Hkdf::<Sha1>::new(Some(salt), key);
    let mut okm = vec![0u8; key.len()];
    hk.expand(b"ss-subkey", &mut okm).unwrap();
    okm
}

fn inc(nonce: &mut [u8; 12]) {
    for byte in nonce.iter_mut() {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            break;
        }
    }
}

fn rand_fill(buf: &mut [u8]) {
    rand::fill(buf);
}

async fn trojan_server(password: &str) -> Result<u16, String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let config = tls_server()?;
    let hash = hex_sha224(password);
    tokio::spawn(async move {
        let acceptor = tokio_rustls::TlsAcceptor::from(config);
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let hash = hash.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let _ = trojan_handle(&mut tls, &hash).await;
            });
        }
    });
    Ok(port)
}

async fn trojan_handle(
    tls: &mut tokio_rustls::server::TlsStream<TcpStream>,
    hash: &str,
) -> Result<(), String> {
    let mut header = vec![0u8; hash.len() + 2];
    tls.read_exact(&mut header)
        .await
        .map_err(|e| e.to_string())?;
    if &header[..hash.len()] != hash.as_bytes() {
        return Err("trojan 密码不符".into());
    }
    let mut cmd = [0u8; 1];
    tls.read_exact(&mut cmd).await.map_err(|e| e.to_string())?;
    let mut gathered = Vec::new();
    let (target, used) = loop {
        let mut byte = [0u8; 1];
        tls.read_exact(&mut byte).await.map_err(|e| e.to_string())?;
        gathered.push(byte[0]);
        if let Some(parsed) = take_socks(&gathered) {
            break parsed;
        }
        if gathered.len() > 300 {
            return Err("trojan 地址过长".into());
        }
    };
    let mut crlf = [0u8; 2];
    tls.read_exact(&mut crlf).await.map_err(|e| e.to_string())?;
    let addr: SocketAddr = target
        .parse()
        .map_err(|e: std::net::AddrParseError| e.to_string())?;
    let _ = (used, cmd);
    let mut remote = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
    let (mut r, mut w) = tokio::io::split(tls);
    let (mut remote_read, mut remote_write) = remote.split();
    let up = async {
        let _ = tokio::io::copy(&mut r, &mut remote_write).await;
    };
    let down = async {
        let _ = tokio::io::copy(&mut remote_read, &mut w).await;
    };
    tokio::join!(up, down);
    Ok(())
}

fn hex_sha224(password: &str) -> String {
    use sha2::Sha224;
    hex::encode(Sha224::digest(password.as_bytes()))
}

async fn vless_server() -> Result<u16, String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let config = tls_server()?;
    tokio::spawn(async move {
        let acceptor = tokio_rustls::TlsAcceptor::from(config);
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let _ = vless_handle(&mut tls).await;
            });
        }
    });
    Ok(port)
}

async fn vless_handle(tls: &mut tokio_rustls::server::TlsStream<TcpStream>) -> Result<(), String> {
    let mut head = [0u8; 18];
    tls.read_exact(&mut head).await.map_err(|e| e.to_string())?;
    if head[0] != 0 || head[17] != 0 {
        return Err("vless 头无效".into());
    }
    let mut cmd = [0u8; 1];
    tls.read_exact(&mut cmd).await.map_err(|e| e.to_string())?;
    let mut port_buf = [0u8; 2];
    tls.read_exact(&mut port_buf)
        .await
        .map_err(|e| e.to_string())?;
    let port = u16::from_be_bytes(port_buf);
    let mut atyp = [0u8; 1];
    tls.read_exact(&mut atyp).await.map_err(|e| e.to_string())?;
    let host = match atyp[0] {
        1 => {
            let mut ip = [0u8; 4];
            tls.read_exact(&mut ip).await.map_err(|e| e.to_string())?;
            format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
        }
        2 => {
            let mut len = [0u8; 1];
            tls.read_exact(&mut len).await.map_err(|e| e.to_string())?;
            let mut name = vec![0u8; len[0] as usize];
            tls.read_exact(&mut name).await.map_err(|e| e.to_string())?;
            String::from_utf8(name).map_err(|e| e.to_string())?
        }
        _ => return Err("vless 地址类型无效".into()),
    };
    let mut remote = TcpStream::connect((host.as_str(), port))
        .await
        .map_err(|e| e.to_string())?;
    let mut first = [0; 1];
    tls.read_exact(&mut first)
        .await
        .map_err(|e| e.to_string())?;
    remote.write_all(&first).await.map_err(|e| e.to_string())?;
    tls.write_all(&[0, 0]).await.map_err(|e| e.to_string())?;
    let (mut r, mut w) = tokio::io::split(tls);
    let (mut remote_read, mut remote_write) = remote.split();
    tokio::join!(
        async {
            let _ = tokio::io::copy(&mut r, &mut remote_write).await;
        },
        async {
            let _ = tokio::io::copy(&mut remote_read, &mut w).await;
        },
    );
    Ok(())
}
