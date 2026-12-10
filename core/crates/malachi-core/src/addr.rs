use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::{Result, bail};

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Host {
    Domain(String),
    Ip(IpAddr),
}

impl Host {
    pub fn parse(value: &str) -> Self {
        if let Ok(ip) = value.parse::<IpAddr>() {
            Host::Ip(ip)
        } else {
            Host::Domain(value.to_string())
        }
    }

    pub fn display(&self) -> String {
        match self {
            Host::Domain(name) => name.clone(),
            Host::Ip(ip) => ip.to_string(),
        }
    }

    pub fn eq_domain(&self, other: &str) -> bool {
        match self {
            Host::Domain(name) => name.eq_ignore_ascii_case(other),
            Host::Ip(_) => false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Target {
    pub host: Host,
    pub port: u16,
}

impl Target {
    pub fn new(host: Host, port: u16) -> Self {
        Self { host, port }
    }

    pub fn display(&self) -> String {
        match &self.host {
            Host::Domain(name) => format!("{name}:{}", self.port),
            Host::Ip(IpAddr::V4(ip)) => format!("{ip}:{}", self.port),
            Host::Ip(IpAddr::V6(ip)) => format!("[{ip}]:{}", self.port),
        }
    }

    pub fn host_display(&self) -> String {
        self.host.display()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Network {
    Tcp,
    Udp,
}

impl Network {
    pub fn as_str(self) -> &'static str {
        match self {
            Network::Tcp => "tcp",
            Network::Udp => "udp",
        }
    }
}

pub fn parse_host(input: &str) -> Result<Host> {
    let bare = input
        .strip_prefix('[')
        .and_then(|text| text.strip_suffix(']'))
        .unwrap_or(input);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return Ok(Host::Ip(ip));
    }
    if input.len() > 1024
        || input
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace() || r"/%\#?@:[".contains(ch))
    {
        bail!("主机名无效");
    }
    let normalized = idna::domain_to_ascii(input).map_err(|_| crate::Error::new("主机名无效"))?;
    let dns = normalized.trim_end_matches('.').to_ascii_lowercase();
    if dns.len() > 253
        || dns.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        })
    {
        bail!("主机名无效");
    }
    Ok(Host::Domain(dns))
}

pub fn write_socks_addr(buf: &mut Vec<u8>, target: &Target) {
    match &target.host {
        Host::Ip(IpAddr::V4(ip)) => {
            buf.push(0x01);
            buf.extend_from_slice(&ip.octets());
        }
        Host::Domain(domain) => {
            let bytes = domain.as_bytes();
            buf.push(0x03);
            buf.push(bytes.len() as u8);
            buf.extend_from_slice(bytes);
        }
        Host::Ip(IpAddr::V6(ip)) => {
            buf.push(0x04);
            buf.extend_from_slice(&ip.octets());
        }
    }
    buf.extend_from_slice(&target.port.to_be_bytes());
}

pub fn socks_addr(target: &Target) -> Vec<u8> {
    let mut buf = Vec::new();
    write_socks_addr(&mut buf, target);
    buf
}

pub fn parse_socks_addr(data: &[u8]) -> Result<(Target, usize)> {
    if data.is_empty() {
        bail!("SOCKS 地址为空");
    }
    match data[0] {
        0x01 => {
            if data.len() < 7 {
                bail!("IPv4 地址被截断");
            }
            let ip = Ipv4Addr::new(data[1], data[2], data[3], data[4]);
            let port = u16::from_be_bytes([data[5], data[6]]);
            Ok((Target::new(Host::Ip(IpAddr::V4(ip)), port), 7))
        }
        0x03 => {
            if data.len() < 2 {
                bail!("域名地址被截断");
            }
            let len = data[1] as usize;
            if data.len() < 2 + len + 2 {
                bail!("域名地址被截断");
            }
            let domain = String::from_utf8(data[2..2 + len].to_vec())
                .map_err(|_| crate::Error::new("域名不是 UTF-8"))?;
            let port = u16::from_be_bytes([data[2 + len], data[3 + len]]);
            Ok((Target::new(Host::Domain(domain), port), 4 + len))
        }
        0x04 => {
            if data.len() < 19 {
                bail!("IPv6 地址被截断");
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&data[1..17]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([data[17], data[18]]);
            Ok((Target::new(Host::Ip(IpAddr::V6(ip)), port), 19))
        }
        other => bail!("不支持的地址类型 0x{other:02x}"),
    }
}

/// VLESS / Xray address: type, then address, without the port.
pub fn write_vless_host(buf: &mut Vec<u8>, host: &Host) -> Result<()> {
    match host {
        Host::Ip(IpAddr::V4(ip)) => {
            buf.push(0x01);
            buf.extend_from_slice(&ip.octets());
        }
        Host::Domain(domain) => {
            let bytes = domain.as_bytes();
            if bytes.len() > 255 {
                bail!("域名过长");
            }
            buf.push(0x02);
            buf.push(bytes.len() as u8);
            buf.extend_from_slice(bytes);
        }
        Host::Ip(IpAddr::V6(ip)) => {
            buf.push(0x03);
            buf.extend_from_slice(&ip.octets());
        }
    }
    Ok(())
}

pub fn encode_socks_udp(target: &Target, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0, 0, 0];
    write_socks_addr(&mut out, target);
    out.extend_from_slice(payload);
    out
}

pub fn decode_socks_udp(packet: &[u8]) -> Result<(Target, &[u8])> {
    if packet.len() < 4 {
        bail!("SOCKS UDP 包过短");
    }
    if packet[2] != 0 {
        bail!("不支持分片的 SOCKS UDP");
    }
    let (target, n) = parse_socks_addr(&packet[3..])?;
    Ok((target, &packet[3 + n..]))
}

pub fn socket_addr_display(addr: SocketAddr) -> String {
    match addr {
        SocketAddr::V4(v4) => v4.to_string(),
        SocketAddr::V6(v6) => v6.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socks_domain_roundtrip() {
        let target = Target::new(Host::Domain("example.com".into()), 443);
        let bytes = socks_addr(&target);
        let (parsed, n) = parse_socks_addr(&bytes).unwrap();
        assert_eq!(n, bytes.len());
        assert_eq!(parsed, target);
    }

    #[test]
    fn socks_udp_packet() {
        let target = Target::new(Host::Ip(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))), 53);
        let packet = encode_socks_udp(&target, b"hi");
        let (parsed, payload) = decode_socks_udp(&packet).unwrap();
        assert_eq!(parsed, target);
        assert_eq!(payload, b"hi");
    }
}
