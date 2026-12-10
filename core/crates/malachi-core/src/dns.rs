use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use rand::Rng;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::time::timeout;

use crate::config::{parse_fake_range, parse_host_port, validate_dns_server, DnsConfig, EnhancedMode};
use crate::httputil::read_http_response;
use crate::tlsutil::{self, client_config, server_name};
use crate::{bail, Error, Result};

#[derive(Clone, Debug)]
pub struct DnsPlan {
    pub enable: bool,
    pub listen_host: String,
    pub listen_port: u16,
    pub mode: EnhancedMode,
    pub filters: Vec<String>,
    pub nameserver: Vec<String>,
    pub fallback: Vec<String>,
    pub bootstrap: Vec<String>,
    pub policy: Vec<(String, Vec<String>)>,
    pub respect_rules: bool,
    pub ipv6: bool,
    pub hosts: HashMap<String, Vec<IpAddr>>,
    pub network: Ipv4Addr,
    pub prefix: u8,
}

impl DnsPlan {
    pub fn from_config(config: &DnsConfig, hosts: &HashMap<String, Vec<IpAddr>>) -> Result<Self> {
        let (network, prefix) = parse_fake_range(&config.fake_ip_range)?;
        let (listen_host, listen_port) = if config.listen.is_empty() {
            ("127.0.0.1".to_string(), 1053)
        } else {
            parse_host_port(&config.listen, 53)?
        };
        Ok(Self {
            enable: config.enable,
            listen_host,
            listen_port,
            mode: config.enhanced_mode,
            filters: config.fake_ip_filter.clone(),
            nameserver: config.nameserver.clone(),
            fallback: config.fallback.clone(),
            bootstrap: config.default_nameserver.clone(),
            policy: config.nameserver_policy.clone(),
            respect_rules: config.respect_rules,
            ipv6: config.ipv6,
            hosts: hosts.clone(),
            network,
            prefix,
        })
    }

    pub fn listen_label(&self) -> String {
        format!("{}:{}", self.listen_host, self.listen_port)
    }
}

struct CacheEntry {
    ips: Vec<IpAddr>,
    expires: Instant,
}

struct FakeIp {
    network: u32,
    size: u32,
    next: u32,
    by_domain: HashMap<String, Ipv4Addr>,
    by_ip: HashMap<Ipv4Addr, String>,
}

impl FakeIp {
    fn new(network: Ipv4Addr, prefix: u8) -> Self {
        let size = 1u32 << (32 - prefix);
        Self {
            network: u32::from(network),
            size,
            next: 1,
            by_domain: HashMap::new(),
            by_ip: HashMap::new(),
        }
    }

    fn same_range(&self, network: Ipv4Addr, prefix: u8) -> bool {
        self.network == u32::from(network) && self.size == (1u32 << (32 - prefix))
    }

    fn contains(&self, ip: Ipv4Addr) -> bool {
        let value = u32::from(ip);
        value >= self.network && value - self.network < self.size
    }

    fn allocate(&mut self, domain: &str) -> Result<Ipv4Addr> {
        let key = domain.to_ascii_lowercase();
        if let Some(ip) = self.by_domain.get(&key) {
            return Ok(*ip);
        }
        if self.size <= 2 {
            bail!("fake-ip 地址池太小");
        }
        for _ in 0..self.size {
            if self.next == 0 || self.next >= self.size.saturating_sub(1) {
                self.next = 1;
            }
            let ip = Ipv4Addr::from(self.network.wrapping_add(self.next));
            self.next = self.next.wrapping_add(1);
            if self.by_ip.contains_key(&ip) {
                continue;
            }
            self.by_domain.insert(key, ip);
            self.by_ip.insert(ip, domain.to_ascii_lowercase());
            return Ok(ip);
        }
        bail!("fake-ip 地址池已耗尽");
    }

    fn domain_of(&self, ip: Ipv4Addr) -> Option<String> {
        self.by_ip.get(&ip).cloned()
    }
}

struct State {
    plan: DnsPlan,
    fake: FakeIp,
    cache: HashMap<String, CacheEntry>,
}

pub struct DnsEngine {
    state: Mutex<State>,
}

impl DnsEngine {
    pub fn new(plan: DnsPlan) -> Self {
        let fake = FakeIp::new(plan.network, plan.prefix);
        Self {
            state: Mutex::new(State {
                plan,
                fake,
                cache: HashMap::new(),
            }),
        }
    }

    pub fn update(&self, plan: DnsPlan) {
        let mut state = self.state.lock();
        if !state.fake.same_range(plan.network, plan.prefix) {
            state.fake = FakeIp::new(plan.network, plan.prefix);
        }
        state.plan = plan;
        state.cache.clear();
    }

    pub fn plan(&self) -> DnsPlan {
        self.state.lock().plan.clone()
    }

    pub fn fake_domain(&self, ip: IpAddr) -> Option<String> {
        let IpAddr::V4(v4) = ip else {
            return None;
        };
        let state = self.state.lock();
        if !state.fake.contains(v4) {
            return None;
        }
        state.fake.domain_of(v4)
    }

    pub async fn lookup(&self, host: &str, ipv6: bool) -> Result<Vec<IpAddr>> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        let key = host.trim_end_matches('.').to_ascii_lowercase();
        {
            let state = self.state.lock();
            if let Some(ips) = state.plan.hosts.get(&key) {
                return Ok(filter_family(ips.clone(), ipv6 || state.plan.ipv6));
            }
            if let Some(entry) = state.cache.get(&key) {
                if entry.expires > Instant::now() {
                    return Ok(filter_family(entry.ips.clone(), ipv6 || state.plan.ipv6));
                }
            }
        }
        let (servers, bootstrap, want_v6) = {
            let state = self.state.lock();
            let servers = servers_for(&state.plan, &key);
            (
                servers,
                state.plan.bootstrap.clone(),
                ipv6 || state.plan.ipv6,
            )
        };
        let mut ips = query_servers(&servers, &bootstrap, &key, false).await?;
        if ips.is_empty() {
            let fallback = self.state.lock().plan.fallback.clone();
            if !fallback.is_empty() {
                ips = query_servers(&fallback, &bootstrap, &key, false).await?;
            }
        }
        if want_v6 {
            if let Ok(v6) = query_servers(&servers, &bootstrap, &key, true).await {
                ips.extend(v6);
            }
        }
        if ips.is_empty() {
            bail!("无法解析 {host}");
        }
        self.state.lock().cache.insert(
            key,
            CacheEntry {
                ips: ips.clone(),
                expires: Instant::now() + Duration::from_secs(60),
            },
        );
        Ok(filter_family(ips, want_v6))
    }

    pub async fn answer_query(&self, query: &[u8]) -> Result<Vec<u8>> {
        let parsed = parse_message(query)?;
        let Some(question) = parsed.questions.first() else {
            return Ok(error_response(parsed.id, 1));
        };
        let name = question.name.to_ascii_lowercase();
        let plan = self.plan();
        if plan.mode == EnhancedMode::FakeIp && !filtered(&name, &plan.filters) {
            if question.qtype == 1 {
                let ip = self.state.lock().fake.allocate(&name)?;
                return Ok(response_a(parsed.id, &name, ip));
            }
            if question.qtype == 28 {
                return Ok(empty_response(parsed.id, &name, 28));
            }
        }
        if question.qtype != 1 && question.qtype != 28 {
            return Ok(empty_response(parsed.id, &name, question.qtype));
        }
        let want_v6 = question.qtype == 28 && plan.ipv6;
        if question.qtype == 28 && !plan.ipv6 {
            return Ok(empty_response(parsed.id, &name, 28));
        }
        match self.lookup(&name, want_v6).await {
            Ok(ips) => {
                let picked: Vec<IpAddr> = ips
                    .into_iter()
                    .filter(|ip| match question.qtype {
                        1 => ip.is_ipv4(),
                        28 => ip.is_ipv6(),
                        _ => false,
                    })
                    .collect();
                if picked.is_empty() {
                    Ok(empty_response(parsed.id, &name, question.qtype))
                } else {
                    Ok(response_ips(parsed.id, &name, question.qtype, &picked))
                }
            }
            Err(_) => Ok(error_response(parsed.id, 2)),
        }
    }
}

pub async fn serve_udp(socket: Arc<UdpSocket>, dns: Arc<DnsEngine>, cancel: tokio_util::sync::CancellationToken) {
    let mut buf = vec![0u8; 4096];
    loop {
        let received = tokio::select! {
            _ = cancel.cancelled() => break,
            result = socket.recv_from(&mut buf) => result,
        };
        let Ok((n, peer)) = received else {
            break;
        };
        let query = buf[..n].to_vec();
        let dns = dns.clone();
        let socket = socket.clone();
        tokio::spawn(async move {
            if let Ok(response) = dns.answer_query(&query).await {
                let _ = socket.send_to(&response, peer).await;
            }
        });
    }
}

pub async fn serve_tcp(
    listener: tokio::net::TcpListener,
    dns: Arc<DnsEngine>,
    cancel: tokio_util::sync::CancellationToken,
) {
    loop {
        let accepted = tokio::select! {
            _ = cancel.cancelled() => break,
            result = listener.accept() => result,
        };
        let Ok((mut stream, _)) = accepted else {
            break;
        };
        let dns = dns.clone();
        let cancel = cancel.clone();
        tokio::spawn(async move {
            loop {
                let mut len_buf = [0u8; 2];
                let read = tokio::select! {
                    _ = cancel.cancelled() => break,
                    result = stream.read_exact(&mut len_buf) => result,
                };
                if read.is_err() {
                    break;
                }
                let len = u16::from_be_bytes(len_buf) as usize;
                if len > 8192 {
                    break;
                }
                let mut query = vec![0u8; len];
                if stream.read_exact(&mut query).await.is_err() {
                    break;
                }
                let Ok(response) = dns.answer_query(&query).await else {
                    break;
                };
                let mut packet = (response.len() as u16).to_be_bytes().to_vec();
                packet.extend_from_slice(&response);
                if stream.write_all(&packet).await.is_err() {
                    break;
                }
            }
        });
    }
}

fn servers_for(plan: &DnsPlan, domain: &str) -> Vec<String> {
    for (pattern, servers) in &plan.policy {
        if domain_pattern(pattern, domain) {
            return servers.clone();
        }
    }
    plan.nameserver.clone()
}

pub fn filtered(domain: &str, filters: &[String]) -> bool {
    filters.iter().any(|pattern| domain_pattern(pattern, domain))
}

fn domain_pattern(pattern: &str, domain: &str) -> bool {
    let pattern = pattern.trim().to_ascii_lowercase();
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
    if pattern == "*" {
        return true;
    }
    let pattern = pattern
        .strip_prefix("+.")
        .or_else(|| pattern.strip_prefix("*."))
        .unwrap_or(pattern.as_str());
    if pattern.contains('*') || pattern.contains('?') {
        return wildcard(pattern.as_bytes(), domain.as_bytes())
            || wildcard(format!("*.{pattern}").as_bytes(), domain.as_bytes());
    }
    domain == pattern || domain.ends_with(&format!(".{pattern}"))
}

fn wildcard(pattern: &[u8], host: &[u8]) -> bool {
    let mut pi = 0;
    let mut hi = 0;
    let mut star = None;
    let mut mark = 0;
    while hi < host.len() {
        if pi < pattern.len()
            && (pattern[pi] == b'?' || pattern[pi].eq_ignore_ascii_case(&host[hi]))
        {
            pi += 1;
            hi += 1;
        } else if pi < pattern.len() && pattern[pi] == b'*' {
            star = Some(pi);
            pi += 1;
            mark = hi;
        } else if let Some(star_at) = star {
            pi = star_at + 1;
            mark += 1;
            hi = mark;
        } else {
            return false;
        }
    }
    while pi < pattern.len() && pattern[pi] == b'*' {
        pi += 1;
    }
    pi == pattern.len()
}

fn filter_family(ips: Vec<IpAddr>, ipv6: bool) -> Vec<IpAddr> {
    if ipv6 {
        return ips;
    }
    let v4: Vec<_> = ips.iter().copied().filter(|ip| ip.is_ipv4()).collect();
    if v4.is_empty() {
        ips
    } else {
        v4
    }
}

async fn query_servers(
    servers: &[String],
    bootstrap: &[String],
    name: &str,
    aaaa: bool,
) -> Result<Vec<IpAddr>> {
    let mut last = Error::new(format!("没有可用的 DNS 服务器解析 {name}"));
    for server in servers {
        match query_one(server, bootstrap, name, aaaa).await {
            Ok(ips) if !ips.is_empty() => return Ok(ips),
            Ok(_) => last = Error::new(format!("{server} 没有返回记录")),
            Err(err) => last = err,
        }
    }
    Err(last)
}

async fn query_one(server: &str, bootstrap: &[String], name: &str, aaaa: bool) -> Result<Vec<IpAddr>> {
    validate_dns_server(server)?;
    let qtype: u16 = if aaaa { 28 } else { 1 };
    let id = rand::thread_rng().gen::<u16>();
    let query = build_query(id, name, qtype);
    let lower = server.to_ascii_lowercase();
    let message = if lower == "system" {
        system_lookup(name, aaaa).await?
    } else if lower.starts_with("https://") {
        doh_query(server, bootstrap, &query).await?
    } else if let Some(rest) = strip_scheme(server, "tls://") {
        let (host, port) = parse_host_port(rest, 853)?;
        let addr = resolve_bootstrap(&host, port, bootstrap).await?;
        dot_query(addr, &host, &query).await?
    } else if let Some(rest) = strip_scheme(server, "tcp://") {
        let (host, port) = parse_host_port(rest, 53)?;
        let addr = resolve_bootstrap(&host, port, bootstrap).await?;
        tcp_query(addr, &query).await?
    } else {
        let rest = strip_scheme(server, "udp://").unwrap_or(server);
        let (host, port) = parse_host_port(rest, 53)?;
        let addr = resolve_bootstrap(&host, port, bootstrap).await?;
        udp_query(addr, &query).await?
    };
    let parsed = parse_message(&message)?;
    if parsed.id != id && lower != "system" {
        bail!("DNS 响应 ID 不匹配");
    }
    Ok(parsed.ips)
}

fn strip_scheme<'a>(value: &'a str, scheme: &str) -> Option<&'a str> {
    let (head, tail) = value.split_at(scheme.len().min(value.len()));
    if head.eq_ignore_ascii_case(scheme) {
        Some(tail)
    } else {
        None
    }
}

async fn system_lookup(name: &str, aaaa: bool) -> Result<Vec<u8>> {
    let ips = tokio::net::lookup_host((name, 0))
        .await
        .map_err(|err| Error::new(err.to_string()))?;
    let picked: Vec<IpAddr> = ips
        .map(|addr| addr.ip())
        .filter(|ip| if aaaa { ip.is_ipv6() } else { ip.is_ipv4() })
        .collect();
    Ok(response_ips(0, name, if aaaa { 28 } else { 1 }, &picked))
}

async fn resolve_bootstrap(host: &str, port: u16, bootstrap: &[String]) -> Result<SocketAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    if let Ok(addr) = tlsutil::resolve_socket(host, port, false).await {
        return Ok(addr);
    }
    for server in bootstrap {
        let rest = strip_scheme(server, "udp://").unwrap_or(server);
        if rest.eq_ignore_ascii_case("system") || rest.contains("://") {
            continue;
        }
        let Ok((boot_host, boot_port)) = parse_host_port(rest, 53) else {
            continue;
        };
        let Ok(boot_ip) = boot_host.parse::<IpAddr>() else {
            continue;
        };
        let query = build_query(1, host, 1);
        if let Ok(message) = udp_query(SocketAddr::new(boot_ip, boot_port), &query).await {
            if let Ok(parsed) = parse_message(&message) {
                if let Some(ip) = parsed.ips.into_iter().find(|ip| ip.is_ipv4()) {
                    return Ok(SocketAddr::new(ip, port));
                }
            }
        }
    }
    bail!("无法引导解析 DNS 服务器 {host}")
}

async fn udp_query(addr: SocketAddr, query: &[u8]) -> Result<Vec<u8>> {
    let socket = UdpSocket::bind(if addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .await?;
    socket.send_to(query, addr).await?;
    let mut buf = vec![0u8; 4096];
    let (n, _) = timeout(Duration::from_secs(3), socket.recv_from(&mut buf))
        .await
        .map_err(|_| Error::new(format!("DNS UDP 超时 {addr}")))??;
    Ok(buf[..n].to_vec())
}

async fn tcp_query(addr: SocketAddr, query: &[u8]) -> Result<Vec<u8>> {
    let mut stream = timeout(Duration::from_secs(3), tokio::net::TcpStream::connect(addr))
        .await
        .map_err(|_| Error::new(format!("DNS TCP 超时 {addr}")))??;
    let mut packet = (query.len() as u16).to_be_bytes().to_vec();
    packet.extend_from_slice(query);
    stream.write_all(&packet).await?;
    let mut len_buf = [0u8; 2];
    timeout(Duration::from_secs(3), stream.read_exact(&mut len_buf))
        .await
        .map_err(|_| Error::new("DNS TCP 读超时"))??;
    let len = u16::from_be_bytes(len_buf) as usize;
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await?;
    Ok(body)
}

async fn dot_query(addr: SocketAddr, sni: &str, query: &[u8]) -> Result<Vec<u8>> {
    let tcp = timeout(Duration::from_secs(5), tokio::net::TcpStream::connect(addr))
        .await
        .map_err(|_| Error::new(format!("DoT 连接超时 {addr}")))??;
    let connector = tokio_rustls::TlsConnector::from(client_config(false, &[])?);
    let mut tls = connector.connect(server_name(sni)?, tcp).await?;
    let mut packet = (query.len() as u16).to_be_bytes().to_vec();
    packet.extend_from_slice(query);
    tls.write_all(&packet).await?;
    let mut len_buf = [0u8; 2];
    tls.read_exact(&mut len_buf).await?;
    let len = u16::from_be_bytes(len_buf) as usize;
    let mut body = vec![0u8; len];
    tls.read_exact(&mut body).await?;
    Ok(body)
}

async fn doh_query(url: &str, bootstrap: &[String], query: &[u8]) -> Result<Vec<u8>> {
    let parsed = url::Url::parse(url).map_err(|err| Error::new(err.to_string()))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| Error::new("DoH 缺少主机"))?
        .to_string();
    let port = parsed.port().unwrap_or(443);
    let mut path = parsed.path().to_string();
    if path.is_empty() {
        path = "/dns-query".into();
    }
    if let Some(q) = parsed.query() {
        path.push('?');
        path.push_str(q);
    }
    let addr = resolve_bootstrap(&host, port, bootstrap).await?;
    let tcp = timeout(Duration::from_secs(5), tokio::net::TcpStream::connect(addr))
        .await
        .map_err(|_| Error::new("DoH 连接超时"))??;
    let connector = tokio_rustls::TlsConnector::from(client_config(false, &["h2".into(), "http/1.1".into()])?);
    let mut tls = connector.connect(server_name(&host)?, tcp).await?;
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        query.len()
    );
    tls.write_all(head.as_bytes()).await?;
    tls.write_all(query).await?;
    let response = read_http_response(&mut tls, true).await?;
    if !(200..300).contains(&response.status) {
        bail!("DoH 状态 {}", response.status);
    }
    Ok(response.body)
}

struct ParsedDns {
    id: u16,
    questions: Vec<Question>,
    ips: Vec<IpAddr>,
}

struct Question {
    name: String,
    qtype: u16,
}

fn build_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&0x0100u16.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes());
    buf.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    write_name(&mut buf, name);
    buf.extend_from_slice(&qtype.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes());
    buf
}

fn response_a(id: u16, name: &str, ip: Ipv4Addr) -> Vec<u8> {
    response_ips(id, name, 1, &[IpAddr::V4(ip)])
}

fn response_ips(id: u16, name: &str, qtype: u16, ips: &[IpAddr]) -> Vec<u8> {
    let records: Vec<&IpAddr> = ips
        .iter()
        .filter(|ip| if qtype == 28 { ip.is_ipv6() } else { ip.is_ipv4() })
        .collect();
    let mut buf = Vec::new();
    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&0x8180u16.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes());
    buf.extend_from_slice(&(records.len() as u16).to_be_bytes());
    buf.extend_from_slice(&[0, 0, 0, 0]);
    write_name(&mut buf, name);
    buf.extend_from_slice(&qtype.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes());
    for ip in records {
        write_name(&mut buf, name);
        buf.extend_from_slice(&qtype.to_be_bytes());
        buf.extend_from_slice(&1u16.to_be_bytes());
        buf.extend_from_slice(&1u32.to_be_bytes());
        match ip {
            IpAddr::V4(v4) => {
                buf.extend_from_slice(&4u16.to_be_bytes());
                buf.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                buf.extend_from_slice(&16u16.to_be_bytes());
                buf.extend_from_slice(&v6.octets());
            }
        }
    }
    buf
}

fn empty_response(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&0x8180u16.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes());
    buf.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    write_name(&mut buf, name);
    buf.extend_from_slice(&qtype.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes());
    buf
}

fn error_response(id: u16, rcode: u8) -> Vec<u8> {
    let flags = 0x8180u16 | rcode as u16;
    let mut buf = Vec::new();
    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&flags.to_be_bytes());
    buf.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
    buf
}

fn write_name(buf: &mut Vec<u8>, name: &str) {
    for label in name.trim_matches('.').split('.') {
        if label.is_empty() {
            continue;
        }
        let bytes = label.as_bytes();
        buf.push(bytes.len() as u8);
        buf.extend_from_slice(bytes);
    }
    buf.push(0);
}

fn parse_message(message: &[u8]) -> Result<ParsedDns> {
    if message.len() < 12 {
        bail!("DNS 报文过短");
    }
    let id = u16::from_be_bytes([message[0], message[1]]);
    let qd = u16::from_be_bytes([message[4], message[5]]) as usize;
    let an = u16::from_be_bytes([message[6], message[7]]) as usize;
    let mut pos = 12;
    let mut questions = Vec::new();
    for _ in 0..qd {
        let (name, next) = read_name(message, pos)?;
        pos = next;
        if pos + 4 > message.len() {
            bail!("DNS 问题被截断");
        }
        let qtype = u16::from_be_bytes([message[pos], message[pos + 1]]);
        pos += 4;
        questions.push(Question { name, qtype });
    }
    let mut ips = Vec::new();
    for _ in 0..an {
        let (_name, next) = read_name(message, pos)?;
        pos = next;
        if pos + 10 > message.len() {
            break;
        }
        let typ = u16::from_be_bytes([message[pos], message[pos + 1]]);
        let rdlen = u16::from_be_bytes([message[pos + 8], message[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > message.len() {
            break;
        }
        let data = &message[pos..pos + rdlen];
        if typ == 1 && data.len() == 4 {
            ips.push(IpAddr::V4(Ipv4Addr::new(data[0], data[1], data[2], data[3])));
        } else if typ == 28 && data.len() == 16 {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(data);
            ips.push(IpAddr::V6(Ipv6Addr::from(octets)));
        }
        pos += rdlen;
    }
    Ok(ParsedDns { id, questions, ips })
}

fn read_name(message: &[u8], mut pos: usize) -> Result<(String, usize)> {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut end = pos;
    let mut hops = 0;
    loop {
        if pos >= message.len() {
            bail!("DNS 域名被截断");
        }
        let len = message[pos];
        if len == 0 {
            if !jumped {
                end = pos + 1;
            }
            break;
        }
        if len & 0xC0 == 0xC0 {
            if pos + 1 >= message.len() {
                bail!("DNS 压缩指针被截断");
            }
            let ptr = (((len as usize) & 0x3F) << 8) | message[pos + 1] as usize;
            if !jumped {
                end = pos + 2;
            }
            pos = ptr;
            jumped = true;
            hops += 1;
            if hops > 16 {
                bail!("DNS 压缩指针循环");
            }
            continue;
        }
        if len & 0xC0 != 0 {
            bail!("DNS 域名标签无效");
        }
        pos += 1;
        if pos + len as usize > message.len() {
            bail!("DNS 域名被截断");
        }
        labels.push(String::from_utf8_lossy(&message[pos..pos + len as usize]).into_owned());
        pos += len as usize;
        if !jumped {
            end = pos;
        }
    }
    Ok((labels.join("."), end))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::EnhancedMode;

    #[test]
    fn fake_ip_is_stable_for_a_name() {
        let mut cfg = DnsConfig::default();
        cfg.enhanced_mode = EnhancedMode::FakeIp;
        let plan = DnsPlan::from_config(&cfg, &HashMap::new()).unwrap();
        let engine = DnsEngine::new(plan);
        let query = build_query(7, "Example.COM", 1);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let first = rt.block_on(engine.answer_query(&query)).unwrap();
        let second = rt.block_on(engine.answer_query(&query)).unwrap();
        let a = parse_message(&first).unwrap().ips;
        let b = parse_message(&second).unwrap().ips;
        assert_eq!(a, b);
        assert!(a[0].to_string().starts_with("198.18."));
    }
}
