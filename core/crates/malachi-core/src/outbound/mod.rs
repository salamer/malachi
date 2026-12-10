mod anytls;
mod shadowsocks;
mod trojan;
mod vless;

pub use anytls::{AnyTlsPool, AnyTlsSettings};
pub use shadowsocks::{connect_tcp as connect_ss_tcp, prepare_key as prepare_ss_key, SsMethod, SsUdp};
pub use trojan::{connect_tcp as connect_trojan_tcp, TrojanUdp};
pub use vless::{connect_tcp as connect_vless_tcp, VlessUdp};

use std::net::SocketAddr;
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;

use crate::addr::{decode_socks_udp, encode_socks_udp, Host, Target};
use crate::config::TlsOptions;
use crate::dns::DnsEngine;
use crate::httputil::{basic_auth, read_http_response};
use crate::tlsutil::{self, client_config, server_name};
use crate::{bail, Error, Result};

pub trait AsyncConn: AsyncRead + AsyncWrite + Unpin + Send + Sync {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + Sync> AsyncConn for T {}
pub type Conn = Box<dyn AsyncConn>;

pub enum UdpTransport {
    Direct(DirectUdp),
    Socks(SocksUdp),
    Shadowsocks(SsUdp),
    Trojan(TrojanUdp),
    Vless(VlessUdp),
    AnyTls(anytls::AnyTlsUdp),
}

impl UdpTransport {
    pub async fn send_to(&self, target: &Target, payload: &[u8]) -> Result<()> {
        match self {
            UdpTransport::Direct(udp) => udp.send_to(target, payload).await,
            UdpTransport::Socks(udp) => udp.send_to(target, payload).await,
            UdpTransport::Shadowsocks(udp) => udp.send_to(target, payload).await,
            UdpTransport::Trojan(udp) => udp.send_to(target, payload).await,
            UdpTransport::Vless(udp) => udp.send_to(target, payload).await,
            UdpTransport::AnyTls(udp) => udp.send_to(target, payload).await,
        }
    }

    pub async fn recv_from(&self) -> Result<(Target, Vec<u8>)> {
        match self {
            UdpTransport::Direct(udp) => udp.recv_from().await,
            UdpTransport::Socks(udp) => udp.recv_from().await,
            UdpTransport::Shadowsocks(udp) => udp.recv_from().await,
            UdpTransport::Trojan(udp) => udp.recv_from().await,
            UdpTransport::Vless(udp) => udp.recv_from().await,
            UdpTransport::AnyTls(udp) => udp.recv_from().await,
        }
    }
}

pub struct DirectUdp {
    socket: UdpSocket,
    dns: Arc<DnsEngine>,
    ipv6: bool,
}

impl DirectUdp {
    pub async fn bind(dns: Arc<DnsEngine>, ipv6: bool) -> Result<Self> {
        let socket = UdpSocket::bind(if ipv6 { "[::]:0" } else { "0.0.0.0:0" }).await?;
        Ok(Self { socket, dns, ipv6 })
    }

    async fn send_to(&self, target: &Target, payload: &[u8]) -> Result<()> {
        let addr = resolve_target(&self.dns, target, self.ipv6).await?;
        self.socket.send_to(payload, addr).await?;
        Ok(())
    }

    async fn recv_from(&self) -> Result<(Target, Vec<u8>)> {
        let mut buf = vec![0u8; 65535];
        let (n, peer) = self.socket.recv_from(&mut buf).await?;
        Ok((
            Target::new(Host::Ip(peer.ip()), peer.port()),
            buf[..n].to_vec(),
        ))
    }
}

pub async fn connect_direct_tcp(dns: &DnsEngine, target: &Target, ipv6: bool) -> Result<Conn> {
    let addr = resolve_target(dns, target, ipv6).await?;
    let stream = TcpStream::connect(addr).await?;
    stream.set_nodelay(true).ok();
    Ok(Box::new(stream))
}

pub async fn resolve_target(dns: &DnsEngine, target: &Target, ipv6: bool) -> Result<SocketAddr> {
    match &target.host {
        Host::Ip(ip) => Ok(SocketAddr::new(*ip, target.port)),
        Host::Domain(domain) => {
            let ips = dns.lookup(domain, ipv6).await?;
            let ip = ips
                .into_iter()
                .find(|ip| ipv6 || ip.is_ipv4())
                .ok_or_else(|| Error::new(format!("无法解析 {domain}")))?;
            Ok(SocketAddr::new(ip, target.port))
        }
    }
}

pub async fn dial_endpoint(
    server: &str,
    port: u16,
    tls: &TlsOptions,
    ipv6: bool,
) -> Result<Conn> {
    let addr = tlsutil::resolve_socket(server, port, ipv6).await?;
    let tcp = TcpStream::connect(addr).await?;
    tcp.set_nodelay(true).ok();
    if !tls.enabled {
        return Ok(Box::new(tcp));
    }
    let sni = if tls.sni.is_empty() { server } else { tls.sni.as_str() };
    let connector = TlsConnector::from(client_config(tls.skip_cert_verify, &tls.alpn)?);
    let stream = connector
        .connect(server_name(sni)?, tcp)
        .await
        .map_err(|err| Error::new(format!("TLS 握手失败：{err}")))?;
    Ok(Box::new(stream))
}

pub async fn connect_http(
    server: &str,
    port: u16,
    username: &str,
    password: &str,
    tls: &TlsOptions,
    target: &Target,
    ipv6: bool,
) -> Result<Conn> {
    let mut stream = dial_endpoint(server, port, tls, ipv6).await?;
    let host = target.display();
    let mut request = format!("CONNECT {host} HTTP/1.1\r\nHost: {host}\r\nProxy-Connection: keep-alive\r\n");
    if !username.is_empty() {
        request.push_str("Proxy-Authorization: ");
        request.push_str(&basic_auth(username, password));
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).await?;
    let response = read_http_response(&mut stream, false).await?;
    if response.status != 200 {
        bail!("HTTP 上游返回 {}", response.status);
    }
    Ok(stream)
}

pub async fn connect_socks_tcp(
    server: &str,
    port: u16,
    username: &str,
    password: &str,
    tls: &TlsOptions,
    target: &Target,
    ipv6: bool,
) -> Result<Conn> {
    let mut stream = dial_endpoint(server, port, tls, ipv6).await?;
    socks_greet(&mut stream, username, password).await?;
    socks_request(&mut stream, 0x01, target).await?;
    Ok(stream)
}

pub struct SocksUdp {
    socket: UdpSocket,
    relay: SocketAddr,
    _control: Conn,
}

impl SocksUdp {
    pub async fn associate(
        server: &str,
        port: u16,
        username: &str,
        password: &str,
        tls: &TlsOptions,
        ipv6: bool,
    ) -> Result<Self> {
        let mut control = dial_endpoint(server, port, tls, ipv6).await?;
        socks_greet(&mut control, username, password).await?;
        let relay = socks_request(
            &mut control,
            0x03,
            &Target::new(Host::Ip(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)), 0),
        )
        .await?;
        let bind = if relay.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
        let socket = UdpSocket::bind(bind).await?;
        let relay = if relay.ip().is_unspecified() {
            SocketAddr::new(
                tlsutil::resolve_socket(server, port, ipv6).await?.ip(),
                relay.port(),
            )
        } else {
            relay
        };
        Ok(Self {
            socket,
            relay,
            _control: control,
        })
    }

    async fn send_to(&self, target: &Target, payload: &[u8]) -> Result<()> {
        let packet = encode_socks_udp(target, payload);
        self.socket.send_to(&packet, self.relay).await?;
        Ok(())
    }

    async fn recv_from(&self) -> Result<(Target, Vec<u8>)> {
        let mut buf = vec![0u8; 65535];
        let (n, _) = self.socket.recv_from(&mut buf).await?;
        let (target, payload) = decode_socks_udp(&buf[..n])?;
        Ok((target, payload.to_vec()))
    }
}

async fn socks_greet(stream: &mut Conn, username: &str, password: &str) -> Result<()> {
    if username.is_empty() {
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
    } else {
        stream.write_all(&[0x05, 0x01, 0x02]).await?;
    }
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).await?;
    if reply[0] != 0x05 {
        bail!("SOCKS 上游版本不正确");
    }
    if reply[1] == 0x02 {
        let user = username.as_bytes();
        let pass = password.as_bytes();
        if user.len() > 255 || pass.len() > 255 {
            bail!("SOCKS 用户名或密码过长");
        }
        let mut auth = vec![0x01, user.len() as u8];
        auth.extend_from_slice(user);
        auth.push(pass.len() as u8);
        auth.extend_from_slice(pass);
        stream.write_all(&auth).await?;
        let mut auth_reply = [0u8; 2];
        stream.read_exact(&mut auth_reply).await?;
        if auth_reply[1] != 0x00 {
            bail!("SOCKS 上游认证失败");
        }
    } else if reply[1] != 0x00 {
        bail!("SOCKS 上游不接受认证方式");
    }
    Ok(())
}

async fn socks_request(stream: &mut Conn, command: u8, target: &Target) -> Result<SocketAddr> {
    let mut request = vec![0x05, command, 0x00];
    crate::addr::write_socks_addr(&mut request, target);
    stream.write_all(&request).await?;
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    if head[1] != 0x00 {
        bail!("SOCKS 上游拒绝连接，代码 {}", head[1]);
    }
    let bound = match head[3] {
        0x01 => {
            let mut rest = [0u8; 6];
            stream.read_exact(&mut rest).await?;
            SocketAddr::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3])),
                u16::from_be_bytes([rest[4], rest[5]]),
            )
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut domain = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut domain).await?;
            let port = u16::from_be_bytes([domain[domain.len() - 2], domain[domain.len() - 1]]);
            let host = String::from_utf8_lossy(&domain[..domain.len() - 2]);
            tlsutil::resolve_socket(&host, port, true).await?
        }
        0x04 => {
            let mut rest = [0u8; 18];
            stream.read_exact(&mut rest).await?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&rest[..16]);
            SocketAddr::new(
                std::net::IpAddr::V6(std::net::Ipv6Addr::from(octets)),
                u16::from_be_bytes([rest[16], rest[17]]),
            )
        }
        other => bail!("SOCKS 上游返回了不支持的地址类型 {other}"),
    };
    Ok(bound)
}
