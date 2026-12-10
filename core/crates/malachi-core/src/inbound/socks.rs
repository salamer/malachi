use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

use crate::addr::{decode_socks_udp, encode_socks_udp, Host, Target};
use crate::engine::{Engine, UdpHub};
use crate::relay;
use crate::{bail, Result};

pub async fn handle(mut socket: TcpStream, engine: Arc<Engine>, inbound_port: u16) {
    if let Err(err) = serve(&mut socket, &engine, inbound_port).await {
        engine.log_warn(format!("SOCKS5 入站：{err}"));
    }
}

async fn serve(socket: &mut TcpStream, engine: &Engine, inbound_port: u16) -> Result<()> {
    let peer = socket.peer_addr()?;
    let runtime = engine.runtime_arc()?;
    if !crate::runtime::allow_peer(&runtime, peer.ip()) {
        bail!("拒绝非回环来源 {peer}");
    }
    let mut hello = [0u8; 2];
    socket.read_exact(&mut hello).await?;
    if hello[0] != 0x05 {
        bail!("不是 SOCKS5");
    }
    let mut methods = vec![0u8; hello[1] as usize];
    socket.read_exact(&mut methods).await?;
    if runtime.auth.is_empty() {
        if !methods.contains(&0x00) {
            socket.write_all(&[0x05, 0xFF]).await?;
            bail!("客户端没有提供无认证方式");
        }
        socket.write_all(&[0x05, 0x00]).await?;
    } else {
        if !methods.contains(&0x02) {
            socket.write_all(&[0x05, 0xFF]).await?;
            bail!("客户端没有提供用户名密码认证");
        }
        socket.write_all(&[0x05, 0x02]).await?;
        let mut ver = [0u8; 1];
        socket.read_exact(&mut ver).await?;
        let mut ulen = [0u8; 1];
        socket.read_exact(&mut ulen).await?;
        let mut user = vec![0u8; ulen[0] as usize];
        socket.read_exact(&mut user).await?;
        let mut plen = [0u8; 1];
        socket.read_exact(&mut plen).await?;
        let mut pass = vec![0u8; plen[0] as usize];
        socket.read_exact(&mut pass).await?;
        let user = String::from_utf8_lossy(&user);
        let pass = String::from_utf8_lossy(&pass);
        if !crate::runtime::auth_ok(&runtime, &user, &pass) {
            socket.write_all(&[0x01, 0x01]).await?;
            bail!("SOCKS 认证失败");
        }
        socket.write_all(&[0x01, 0x00]).await?;
    }
    let mut head = [0u8; 4];
    socket.read_exact(&mut head).await?;
    if head[0] != 0x05 {
        bail!("SOCKS 请求版本不正确");
    }
    let target = read_target(socket, head[3]).await?;
    match head[1] {
        0x01 => connect_tcp(socket, engine, peer, inbound_port, target).await,
        0x03 => associate_udp(socket, engine, peer, inbound_port).await,
        _ => {
            reply(socket, 0x07, SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))).await?;
            bail!("不支持的 SOCKS 命令")
        }
    }
}

async fn connect_tcp(
    socket: &mut TcpStream,
    engine: &Engine,
    peer: SocketAddr,
    inbound_port: u16,
    target: Target,
) -> Result<()> {
    let meta = engine.meta(peer, inbound_port, crate::addr::Network::Tcp, target);
    let mut session = engine.open_tcp(meta).await?;
    let Some(remote) = session.remote.take() else {
        reply(socket, 0x02, SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))).await?;
        bail!("连接被拒绝");
    };
    reply(socket, 0x00, SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))).await?;
    relay::tunnel(socket, remote, session.traffic, session.cancel.clone()).await?;
    Ok(())
}

async fn associate_udp(
    socket: &mut TcpStream,
    engine: &Engine,
    peer: SocketAddr,
    inbound_port: u16,
) -> Result<()> {
    let bind_ip = match peer.ip() {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_loopback() => IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        other => other,
    };
    let udp = UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await?;
    let relay = udp.local_addr()?;
    reply(socket, 0x00, relay).await?;
    let mut hub = UdpHub::new();
    let mut client: Option<SocketAddr> = None;
    let mut buf = vec![0u8; 65535];
    let mut tcp_buf = [0u8; 1];
    loop {
        tokio::select! {
            read = socket.read(&mut tcp_buf) => {
                if read.unwrap_or(0) == 0 {
                    break;
                }
            }
            packet = udp.recv_from(&mut buf) => {
                let (n, from) = packet?;
                if from.ip() != peer.ip() {
                    continue;
                }
                if client.is_none() {
                    client = Some(from);
                }
                if client != Some(from) {
                    continue;
                }
                let Ok((target, payload)) = decode_socks_udp(&buf[..n]) else {
                    continue;
                };
                let meta = engine.meta(peer, inbound_port, crate::addr::Network::Udp, target.clone());
                if engine.udp_send(&mut hub, meta, payload).await.is_err() {
                    continue;
                }
            }
            incoming = hub.recv() => {
                let Some((target, payload)) = incoming else { break };
                let Some(client) = client else { continue };
                let packet = encode_socks_udp(&target, &payload);
                let _ = udp.send_to(&packet, client).await;
            }
        }
    }
    hub.close();
    Ok(())
}

async fn read_target(socket: &mut TcpStream, atyp: u8) -> Result<Target> {
    match atyp {
        0x01 => {
            let mut buf = [0u8; 6];
            socket.read_exact(&mut buf).await?;
            Ok(Target::new(
                Host::Ip(IpAddr::V4(Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]))),
                u16::from_be_bytes([buf[4], buf[5]]),
            ))
        }
        0x03 => {
            let mut len = [0u8; 1];
            socket.read_exact(&mut len).await?;
            let mut domain = vec![0u8; len[0] as usize];
            socket.read_exact(&mut domain).await?;
            let mut port = [0u8; 2];
            socket.read_exact(&mut port).await?;
            let host = String::from_utf8(domain).map_err(|_| crate::Error::new("SOCKS 域名不是 UTF-8"))?;
            Ok(Target::new(Host::Domain(host), u16::from_be_bytes(port)))
        }
        0x04 => {
            let mut buf = [0u8; 18];
            socket.read_exact(&mut buf).await?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[..16]);
            Ok(Target::new(
                Host::Ip(IpAddr::V6(std::net::Ipv6Addr::from(octets))),
                u16::from_be_bytes([buf[16], buf[17]]),
            ))
        }
        _ => bail!("不支持的 SOCKS 地址类型"),
    }
}

async fn reply(socket: &mut TcpStream, code: u8, addr: SocketAddr) -> Result<()> {
    let mut out = vec![0x05, code, 0x00];
    match addr {
        SocketAddr::V4(v4) => {
            out.push(0x01);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            out.push(0x04);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    socket.write_all(&out).await?;
    Ok(())
}
