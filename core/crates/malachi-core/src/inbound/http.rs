use std::sync::Arc;

use base64::Engine as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::addr::{Host, Target};
use crate::engine::Engine;
use crate::relay;
use crate::{bail, Error, Result};

pub async fn handle(mut socket: TcpStream, engine: Arc<Engine>, inbound_port: u16) {
    if let Err(err) = serve(&mut socket, &engine, inbound_port).await {
        engine.log_warn(format!("HTTP 入站：{err}"));
        let _ = socket
            .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
            .await;
    }
}

async fn serve(socket: &mut TcpStream, engine: &Engine, inbound_port: u16) -> Result<()> {
    let peer = socket.peer_addr()?;
    let runtime = engine.runtime_arc()?;
    if !crate::runtime::allow_peer(&runtime, peer.ip()) {
        bail!("拒绝非回环来源 {peer}");
    }
    let (head, rest) = read_head(socket).await?;
    let text = String::from_utf8_lossy(&head);
    let mut lines = text.split("\r\n");
    let request = lines.next().unwrap_or("");
    let mut headers = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    if !runtime.auth.is_empty() {
        let ok = headers.iter().any(|(name, value)| {
            name == "proxy-authorization" && basic_matches(value, &runtime.auth)
        });
        if !ok {
            let _ = socket
                .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"Malachi\"\r\nConnection: close\r\n\r\n")
                .await;
            bail!("HTTP 代理认证失败");
        }
    }
    let mut parts = request.split_whitespace();
    let method = parts.next().unwrap_or("");
    let uri = parts.next().unwrap_or("");
    let (target, connect) = if method.eq_ignore_ascii_case("CONNECT") {
        (parse_host_port(uri)?, true)
    } else {
        (absolute_target(uri)?, false)
    };
    let meta = engine.meta(peer, inbound_port, crate::addr::Network::Tcp, target.clone());
    let mut session = engine.open_tcp(meta).await?;
    let Some(mut remote) = session.remote.take() else {
        let _ = socket
            .write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
            .await;
        bail!("连接被拒绝");
    };
    if connect {
        socket
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        if !rest.is_empty() {
            remote.write_all(&rest).await?;
        }
    } else {
        let origin = rewrite_request(request, &target)?;
        remote.write_all(origin.as_bytes()).await?;
        remote.write_all(b"\r\n").await?;
        for (name, value) in &headers {
            if name == "proxy-authorization" || name == "proxy-connection" {
                continue;
            }
            remote.write_all(format!("{name}: {value}\r\n").as_bytes()).await?;
        }
        remote.write_all(b"\r\n").await?;
        if !rest.is_empty() {
            remote.write_all(&rest).await?;
        }
    }
    let cancel = session.cancel.clone();
    relay::tunnel(socket, remote, session.traffic, cancel).await?;
    Ok(())
}

fn basic_matches(value: &str, users: &[(String, String)]) -> bool {
    let Some(token) = value.trim().strip_prefix("Basic ") else {
        return false;
    };
    let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(token.trim()) else {
        return false;
    };
    let Ok(text) = String::from_utf8(decoded) else {
        return false;
    };
    users.iter().any(|(user, pass)| text == format!("{user}:{pass}"))
}

fn parse_host_port(value: &str) -> Result<Target> {
    let (host, port) = crate::config::parse_host_port(value, 443)?;
    Ok(Target::new(Host::parse(&host), port))
}

fn absolute_target(uri: &str) -> Result<Target> {
    let parsed = url::Url::parse(uri).map_err(|_| Error::new(format!("无法解析 HTTP 请求 {uri}")))?;
    if parsed.scheme() != "http" {
        bail!("普通 HTTP 代理只转发 http 请求，HTTPS 请使用 CONNECT");
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| Error::new("HTTP 请求缺少主机"))?;
    Ok(Target::new(Host::parse(host), parsed.port().unwrap_or(80)))
}

fn rewrite_request(line: &str, target: &Target) -> Result<String> {
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let uri = parts.next().unwrap_or("/");
    let version = parts.next().unwrap_or("HTTP/1.1");
    let path = url::Url::parse(uri)
        .ok()
        .map(|item| {
            let mut path = item.path().to_string();
            if path.is_empty() {
                path = "/".into();
            }
            if let Some(query) = item.query() {
                path.push('?');
                path.push_str(query);
            }
            path
        })
        .unwrap_or_else(|| "/".into());
    let _ = target;
    Ok(format!("{method} {path} {version}"))
}

async fn read_head(socket: &mut TcpStream) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        let n = socket.read(&mut tmp).await?;
        if n == 0 {
            bail!("HTTP 请求不完整");
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(index) = buf.windows(4).position(|window| window == b"\r\n\r\n") {
            let rest = buf[index + 4..].to_vec();
            buf.truncate(index);
            return Ok((buf, rest));
        }
        if buf.len() > 64 * 1024 {
            bail!("HTTP 请求头过大");
        }
    }
}
