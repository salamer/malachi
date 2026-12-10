mod anytls;
mod shadowsocks;
mod trojan;
mod udp_stream;
use udp_stream::DatagramOverStream;
mod vless;

pub use anytls::{AnyTlsPool, AnyTlsSettings};
pub use shadowsocks::{
    SsMethod, SsUdp, connect_tcp as connect_ss_tcp, prepare_key as prepare_ss_key,
};
pub use trojan::{TrojanUdp, connect_tcp as connect_trojan_tcp};
pub use vless::{VlessUdp, connect_tcp as connect_vless_tcp};

use std::net::SocketAddr;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio_rustls::TlsConnector;

use crate::addr::{Host, Target, decode_socks_udp, encode_socks_udp};
use crate::config::TlsOptions;
use crate::dns::DnsEngine;
use crate::httputil::{basic_auth, read_http_response};
use crate::tlsutil::{self, client_config, server_name};
use crate::{Error, Result, bail};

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
    remote: SocketAddr,
}

impl DirectUdp {
    pub async fn connect(dns: &DnsEngine, target: &Target, ipv6: bool) -> Result<Self> {
        let remote = resolve_target(dns, target, ipv6).await?;
        let socket = UdpSocket::bind(if remote.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        })
        .await?;
        socket.connect(remote).await?;
        Ok(Self { socket, remote })
    }

    async fn send_to(&self, _: &Target, payload: &[u8]) -> Result<()> {
        self.socket.send(payload).await?;
        Ok(())
    }

    async fn recv_from(&self) -> Result<(Target, Vec<u8>)> {
        let mut buf = vec![0; 65535];
        let n = self.socket.recv(&mut buf).await?;
        buf.truncate(n);
        Ok((
            Target::new(Host::Ip(self.remote.ip()), self.remote.port()),
            buf,
        ))
    }
}

pub async fn connect_direct_tcp(dns: &DnsEngine, target: &Target, ipv6: bool) -> Result<Conn> {
    let addrs = match &target.host {
        Host::Ip(ip) => vec![SocketAddr::new(*ip, target.port)],
        Host::Domain(host) => dns
            .lookup(host, ipv6)
            .await?
            .into_iter()
            .map(|ip| SocketAddr::new(ip, target.port))
            .collect(),
    };
    Ok(Box::new(tlsutil::connect_addresses(addrs).await?))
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

pub async fn dial_endpoint(server: &str, port: u16, tls: &TlsOptions, ipv6: bool) -> Result<Conn> {
    dial_endpoint_with_peer(server, port, tls, ipv6)
        .await
        .map(|(conn, _)| conn)
}

async fn dial_endpoint_with_peer(
    server: &str,
    port: u16,
    tls: &TlsOptions,
    ipv6: bool,
) -> Result<(Conn, SocketAddr)> {
    let tcp = tlsutil::connect_host(server, port, ipv6).await?;
    let peer = tcp.peer_addr()?;
    if !tls.enabled {
        return Ok((Box::new(tcp), peer));
    }
    let sni = if tls.sni.is_empty() { server } else { &tls.sni };
    let connector = TlsConnector::from(client_config(tls.skip_cert_verify, &tls.alpn)?);
    let stream = connector.connect(server_name(sni)?, tcp).await?;
    Ok((Box::new(stream), peer))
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
    let mut request =
        format!("CONNECT {host} HTTP/1.1\r\nHost: {host}\r\nProxy-Connection: keep-alive\r\n");
    if !username.is_empty() {
        request.push_str("Proxy-Authorization: ");
        request.push_str(&basic_auth(username, password));
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).await?;
    let response = read_http_response(&mut stream, None).await?;
    if !(200..300).contains(&response.status) {
        bail!("HTTP 上游返回 {}", response.status);
    }
    if response.body.is_empty() {
        return Ok(stream);
    }
    Ok(Box::new(crate::httputil::Prefixed {
        stream,
        prefix: response.body.into(),
    }))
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
    control: tokio::sync::Mutex<Conn>,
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
        let (mut control, peer) = dial_endpoint_with_peer(server, port, tls, ipv6).await?;
        socks_greet(&mut control, username, password).await?;
        let relay = socks_request(
            &mut control,
            0x03,
            &Target::new(
                Host::Ip(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
                0,
            ),
        )
        .await?;
        if relay.port == 0 {
            bail!("SOCKS 上游返回了无效的 UDP 端口");
        }
        let relay = match relay.host {
            Host::Ip(ip) if ip.is_unspecified() => SocketAddr::new(peer.ip(), relay.port),
            Host::Ip(ip) => SocketAddr::new(ip, relay.port),
            Host::Domain(host) => tlsutil::resolve_socket(&host, relay.port, ipv6).await?,
        };
        let socket = UdpSocket::bind(if relay.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        })
        .await?;
        socket.connect(relay).await?;
        Ok(Self {
            socket,
            control: tokio::sync::Mutex::new(control),
        })
    }

    async fn send_to(&self, target: &Target, payload: &[u8]) -> Result<()> {
        let packet = encode_socks_udp(target, payload);
        self.socket.send(&packet).await?;
        Ok(())
    }

    async fn recv_from(&self) -> Result<(Target, Vec<u8>)> {
        let mut buf = vec![0u8; 65535];
        let mut control = self.control.lock().await;
        let mut eof = [0];
        loop {
            let n = tokio::select! {
                result = self.socket.recv(&mut buf) => result?,
                _ = control.read(&mut eof) => bail!("SOCKS UDP 控制连接已结束"),
            };
            if let Ok((target, payload)) = decode_socks_udp(&buf[..n]) {
                return Ok((target, payload.to_vec()));
            }
        }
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
    if reply[0] != 0x05 || reply[1] != if username.is_empty() { 0 } else { 2 } {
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
        if auth_reply != [1, 0] {
            bail!("SOCKS 上游认证失败");
        }
    } else if reply[1] != 0x00 {
        bail!("SOCKS 上游不接受认证方式");
    }
    Ok(())
}

async fn socks_request(stream: &mut Conn, command: u8, target: &Target) -> Result<Target> {
    let mut request = vec![0x05, command, 0x00];
    crate::addr::write_socks_addr(&mut request, target);
    stream.write_all(&request).await?;
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    if head[0] != 5 || head[2] != 0 {
        bail!("SOCKS 上游响应头无效");
    }
    if head[1] != 0x00 {
        bail!("SOCKS 上游拒绝连接，代码 {}", head[1]);
    }
    let mut address = vec![head[3]];
    let bytes = match head[3] {
        1 => 6,
        4 => 18,
        3 => {
            let len = stream.read_u8().await?;
            address.push(len);
            usize::from(len) + 2
        }
        _ => bail!("SOCKS 上游返回了无效的地址类型"),
    };
    let start = address.len();
    address.resize(start + bytes, 0);
    stream.read_exact(&mut address[start..]).await?;
    crate::addr::parse_socks_addr(&address).map(|(target, _)| target)
}
