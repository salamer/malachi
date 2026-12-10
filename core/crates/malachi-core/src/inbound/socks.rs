use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

use crate::addr::{Host, Network, Target, decode_socks_udp, encode_socks_udp, parse_host};
use crate::config::LogLevel;
use crate::engine::{Engine, UdpHub};
use crate::inbound::{Client, HANDSHAKE_TIMEOUT};
use crate::{Error, Result, bail, relay};

const EMPTY_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);

pub async fn handle(mut socket: TcpStream, client: &Client) -> Result<()> {
    let peer = socket.peer_addr()?;
    let (command, target) = tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake(&mut socket, client))
        .await
        .map_err(|_| Error::new("SOCKS 握手超时"))??;
    match command {
        1 => connect_tcp(&mut socket, client, peer, target).await,
        3 => associate(&mut socket, client, peer, target).await,
        _ => reply(&mut socket, 7, EMPTY_ADDR).await,
    }
}

async fn handshake(socket: &mut TcpStream, client: &Client) -> Result<(u8, Target)> {
    let mut hello = [0; 2];
    socket.read_exact(&mut hello).await?;
    if hello[0] != 5 {
        bail!("SOCKS 版本不正确");
    }
    let mut methods = [0; 255];
    let methods = &mut methods[..usize::from(hello[1])];
    socket.read_exact(methods).await?;
    let auth = &client.active.config.runtime;
    let method = if auth.auth.is_empty() { 0 } else { 2 };
    if !methods.contains(&method) {
        socket.write_all(&[5, 255]).await?;
        bail!("客户端未提供可用的认证方式");
    }
    socket.write_all(&[5, method]).await?;
    if method == 2 {
        let ver = socket.read_u8().await?;
        let user = read_bytes(socket).await?;
        let pass = read_bytes(socket).await?;
        let ok = ver == 1
            && std::str::from_utf8(&user)
                .ok()
                .zip(std::str::from_utf8(&pass).ok())
                .is_some_and(|(user, pass)| crate::runtime::auth_ok(auth, user, pass));
        socket.write_all(&[1, u8::from(!ok)]).await?;
        if !ok {
            bail!("SOCKS 认证失败");
        }
    }
    let mut head = [0; 4];
    socket.read_exact(&mut head).await?;
    if head[0] != 5 || head[2] != 0 {
        bail!("SOCKS 请求头无效");
    }
    let target = match read_target(socket, head[3]).await {
        Ok(target) => target,
        Err(err) => {
            reply(socket, 8, EMPTY_ADDR).await?;
            return Err(err);
        }
    };
    Ok((head[1], target))
}

async fn read_bytes(socket: &mut TcpStream) -> Result<Vec<u8>> {
    let len = socket.read_u8().await?;
    let mut bytes = vec![0; usize::from(len)];
    socket.read_exact(&mut bytes).await?;
    Ok(bytes)
}

async fn read_target(socket: &mut TcpStream, kind: u8) -> Result<Target> {
    let host = match kind {
        1 => Host::Ip(Ipv4Addr::from(socket.read_u32().await?).into()),
        3 => {
            let bytes = read_bytes(socket).await?;
            let domain = std::str::from_utf8(&bytes).map_err(|_| Error::new("SOCKS 主机名无效"))?;
            parse_host(domain)?
        }
        4 => {
            let mut octets = [0; 16];
            socket.read_exact(&mut octets).await?;
            Host::Ip(Ipv6Addr::from(octets).into())
        }
        _ => bail!("SOCKS 地址类型不受支持"),
    };
    let port = socket.read_u16().await?;
    Ok(Target::new(host, port))
}

async fn connect_tcp(
    socket: &mut TcpStream,
    client: &Client,
    peer: SocketAddr,
    target: Target,
) -> Result<()> {
    let meta = match Engine::meta(&client.active, peer, client.port, Network::Tcp, target) {
        Ok(meta) => meta,
        Err(err) => {
            reply(socket, 8, EMPTY_ADDR).await?;
            return Err(err);
        }
    };
    let mut session = match client
        .engine
        .open_tcp(&client.active, &client.run, &meta)
        .await
    {
        Ok(session) => session,
        Err(err) => {
            client
                .engine
                .monitor()
                .log(LogLevel::Warning, format!("SOCKS 拨号失败：{err}"));
            reply(socket, 4, EMPTY_ADDR).await?;
            return Ok(());
        }
    };
    let Some(remote) = session.remote.take() else {
        reply(socket, 2, EMPTY_ADDR).await?;
        return Ok(());
    };
    reply(socket, 0, EMPTY_ADDR).await?;
    relay::tunnel(socket, remote, &session.traffic, &session.guard.cancel).await
}

async fn associate(
    socket: &mut TcpStream,
    client: &Client,
    peer: SocketAddr,
    hint: Target,
) -> Result<()> {
    if let Host::Ip(ip) = hint.host
        && !ip.is_unspecified()
        && ip.to_canonical() != peer.ip().to_canonical()
    {
        reply(socket, 2, EMPTY_ADDR).await?;
        return Ok(());
    }
    let udp = UdpSocket::bind(SocketAddr::new(socket.local_addr()?.ip(), 0)).await?;
    reply(socket, 0, udp.local_addr()?).await?;
    let mut hub = UdpHub::new();
    let mut owner = None;
    let mut data = vec![0; 65535];
    let mut end = [0];
    loop {
        tokio::select! {
            _ = socket.read(&mut end) => return Ok(()),
            packet = udp.recv_from(&mut data) => {
                let (len, from) = packet?;
                if from.ip().to_canonical() != peer.ip().to_canonical() || hint.port != 0 && from.port() != hint.port
                    || owner.is_some_and(|addr| addr != from) { continue; }
                let Ok((mut target, payload)) = decode_socks_udp(&data[..len]) else { continue; };
                if let Host::Domain(name) = &target.host {
                    let Ok(host) = parse_host(name) else { continue; };
                    target.host = host;
                }
                let Ok(meta) = Engine::meta(&client.active, peer, client.port, Network::Udp, target) else { continue; };
                owner.get_or_insert(from);
                client.engine.send_udp(&client.run, &mut hub, &client.active, meta, payload);
            }
            Some((target, payload)) = hub.received.recv() => {
                if let Some(from) = owner {
                    let wire = encode_socks_udp(&target, &payload);
                    let _ = udp.send_to(&wire, from).await;
                }
            }
        }
    }
}

async fn reply(socket: &mut TcpStream, code: u8, addr: SocketAddr) -> Result<()> {
    let mut out = vec![5, code, 0];
    crate::addr::write_socks_addr(&mut out, &Target::new(Host::Ip(addr.ip()), addr.port()));
    socket.write_all(&out).await?;
    Ok(())
}
