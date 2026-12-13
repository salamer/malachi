use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use lru::LruCache;
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

use crate::config::{DnsConfig, EnhancedMode, dns_listen, parse_fake_range, parse_host_port};
use crate::httputil::{http_authority, read_http_response, request_path};
use crate::tlsutil::{client_config, server_name};
use crate::{Error, Result, bail};

const QUERY_TIMEOUT: Duration = Duration::from_secs(7);
const SERVER_TIMEOUT: Duration = Duration::from_millis(2200);
const FAKE_TTL: u32 = 30;
const MAX_FAKE_MAPPINGS: usize = 65534;
const MAX_FAKE_RANGES: usize = 8;

#[derive(Clone)]
enum Server {
    System,
    Udp(String, u16),
    Tcp(String, u16),
    Tls(String, u16),
    Https(url::Url),
}

impl Server {
    fn parse(input: &str) -> Result<Self> {
        match input.split_once("://") {
            Some((scheme, rest)) => match scheme.to_ascii_lowercase().as_str() {
                "udp" => parse_host_port(rest, 53).map(|(host, port)| Self::Udp(host, port)),
                "tcp" => parse_host_port(rest, 53).map(|(host, port)| Self::Tcp(host, port)),
                "tls" => parse_host_port(rest, 853).map(|(host, port)| Self::Tls(host, port)),
                "https" => crate::httputil::parse_web_url(input, true).map(Self::Https),
                _ => Err(Error::new("不支持该 DNS 上游方案")),
            },
            None if input.eq_ignore_ascii_case("system") => Ok(Self::System),
            None => parse_host_port(input, 53).map(|(host, port)| Self::Udp(host, port)),
        }
    }
}

#[derive(Clone)]
pub struct DnsPlan {
    pub enable: bool,
    pub listen: SocketAddr,
    mode: EnhancedMode,
    filters: Vec<String>,
    nameservers: Vec<Server>,
    fallback: Vec<Server>,
    bootstrap: Vec<Server>,
    policy: Vec<(String, Vec<Server>)>,
    ipv6: bool,
    hosts: HashMap<String, Vec<IpAddr>>,
    range: ipnet::Ipv4Net,
}

impl DnsPlan {
    pub fn from_config(config: &DnsConfig, hosts: &HashMap<String, Vec<IpAddr>>) -> Result<Self> {
        let (network, prefix) = parse_fake_range(&config.fake_ip_range)?;
        let servers = |list: &[String]| {
            list.iter()
                .map(|item| Server::parse(item))
                .collect::<Result<Vec<_>>>()
        };
        let bootstrap = servers(&config.default_nameserver)?;
        for server in &bootstrap {
            if !matches!(server, Server::System)
                && !matches!(server, Server::Udp(host, _) | Server::Tcp(host, _) if host.parse::<IpAddr>().is_ok())
            {
                bail!("dns.default-nameserver 只支持 IP 地址的 UDP/TCP 上游或 system");
            }
        }
        let policy = config
            .nameserver_policy
            .iter()
            .map(|(pattern, entries)| Ok((pattern.to_ascii_lowercase(), servers(entries)?)))
            .collect::<Result<_>>()?;
        Ok(Self {
            enable: config.enable,
            listen: dns_listen(config)?,
            mode: config.enhanced_mode,
            filters: config
                .fake_ip_filter
                .iter()
                .map(|filter| filter.to_ascii_lowercase())
                .collect(),
            nameservers: servers(&config.nameserver)?,
            fallback: servers(&config.fallback)?,
            bootstrap,
            policy,
            ipv6: config.ipv6,
            hosts: hosts.clone(),
            range: ipnet::Ipv4Net::new(network, prefix).expect("validated IPv4 prefix"),
        })
    }
}

#[derive(Default)]
pub struct FakeRegistry {
    state: Mutex<FakeState>,
}

#[derive(Default)]
struct FakeState {
    ranges: HashMap<ipnet::Ipv4Net, FakeRange>,
    names: HashMap<Ipv4Addr, String>,
}

#[derive(Default)]
struct FakeRange {
    next: u32,
    addresses: HashMap<String, Ipv4Addr>,
}

impl FakeRegistry {
    fn allocate(&self, range: ipnet::Ipv4Net, domain: &str) -> Result<Ipv4Addr> {
        let mut state = self.state.lock();
        if !state.ranges.contains_key(&range) && state.ranges.len() == MAX_FAKE_RANGES {
            bail!("Fake IP 网段数量达到上限");
        }
        let FakeState { ranges, names } = &mut *state;
        let pool = ranges.entry(range).or_default();
        if let Some(ip) = pool.addresses.get(domain) {
            return Ok(*ip);
        }
        if names.len() >= MAX_FAKE_MAPPINGS {
            bail!("Fake IP 地址池已满");
        }
        let span = u32::from(range.broadcast()) - u32::from(range.network());
        while pool.next < span - 1 {
            pool.next += 1;
            let ip = Ipv4Addr::from(u32::from(range.network()) + pool.next);
            if let std::collections::hash_map::Entry::Vacant(entry) = names.entry(ip) {
                entry.insert(domain.into());
                pool.addresses.insert(domain.into(), ip);
                return Ok(ip);
            }
        }
        bail!("Fake IP 地址池已满")
    }
}

struct Cached {
    expires: Instant,
    ips: Vec<IpAddr>,
}

type LookupKey = (String, RecordType);
type Lookup = tokio::sync::OnceCell<Result<Vec<IpAddr>>>;

pub struct DnsEngine {
    plan: DnsPlan,
    fake: Arc<FakeRegistry>,
    cache: Mutex<LruCache<LookupKey, Cached>>,
    pending: Mutex<HashMap<LookupKey, std::sync::Weak<Lookup>>>,
    slots: tokio::sync::Semaphore,
}

impl DnsEngine {
    pub fn new(plan: DnsPlan, fake: Arc<FakeRegistry>) -> Self {
        Self {
            plan,
            fake,
            cache: Mutex::new(LruCache::new(NonZeroUsize::new(4096).unwrap())),
            slots: tokio::sync::Semaphore::new(64),
            pending: Mutex::default(),
        }
    }

    pub fn restore_fake(&self, ip: IpAddr) -> Result<Option<String>> {
        let IpAddr::V4(ip) = ip else {
            return Ok(None);
        };
        let state = self.fake.state.lock();
        if let Some(domain) = state.names.get(&ip) {
            return Ok(Some(domain.clone()));
        }
        if (self.plan.enable
            && self.plan.mode == EnhancedMode::FakeIp
            && self.plan.range.contains(&ip))
            || state.ranges.keys().any(|range| range.contains(&ip))
        {
            bail!("未知或已经失效的 Fake IP");
        }
        Ok(None)
    }

    pub async fn lookup(&self, hostname: &str, ipv6: bool) -> Result<Vec<IpAddr>> {
        let host = crate::addr::parse_host(hostname)?;
        let crate::addr::Host::Domain(host) = host else {
            let crate::addr::Host::Ip(ip) = host else {
                unreachable!()
            };
            return Ok(vec![ip]);
        };
        let a = self.lookup_type(&host, RecordType::A);
        let mut ips = if ipv6 {
            let (v4, v6) = tokio::join!(a, self.lookup_type(&host, RecordType::AAAA));
            let mut ips = v4.unwrap_or_default();
            ips.extend(v6.unwrap_or_default());
            ips
        } else {
            a.await?
        };
        if ips.is_empty() {
            bail!("DNS 未返回可用地址");
        }
        let mut seen = HashSet::new();
        ips.retain(|ip| seen.insert(*ip));
        Ok(ips)
    }

    async fn lookup_type(&self, host: &str, kind: RecordType) -> Result<Vec<IpAddr>> {
        if let Some(ips) = self.plan.hosts.get(host) {
            return Ok(ips
                .iter()
                .copied()
                .filter(|ip| (kind == RecordType::A) == ip.is_ipv4())
                .collect());
        }
        let key = (host.to_owned(), kind);
        if let Some(cached) = self.cache.lock().get(&key)
            && Instant::now() < cached.expires
        {
            return Ok(cached.ips.clone());
        }
        // Join requests for the same (name, address family) within one generation.
        // OnceCell permits another waiter to take over if the leader is cancelled.
        // Weak entries cannot retain answers beyond the TTL cache.
        let cell = {
            let mut pending = self.pending.lock();
            if let Some(cell) = pending.get(&key).and_then(std::sync::Weak::upgrade) {
                cell
            } else {
                if pending.len() >= 64 {
                    pending.retain(|_, entry| entry.strong_count() > 0);
                }
                if pending.len() >= 64 {
                    bail!("DNS 并发上限");
                }
                let cell = Arc::new(Lookup::new());
                pending.insert(key.clone(), Arc::downgrade(&cell));
                cell
            }
        };
        cell.get_or_init(|| self.query_type(key)).await.clone()
    }

    async fn query_type(&self, key: LookupKey) -> Result<Vec<IpAddr>> {
        if let Some(cached) = self.cache.lock().get(&key)
            && Instant::now() < cached.expires
        {
            return Ok(cached.ips.clone());
        }
        let host = &key.0;
        let kind = key.1;
        let mut query = Message::query();
        query.metadata.recursion_desired = true;
        let name = Name::from_ascii(format!("{host}.")).map_err(|_| Error::new("DNS 名称无效"))?;
        query.add_query(Query::query(name, kind));
        let reply = self.forward(host, &query).await?;
        let (ips, ttl) = answer_ips(&reply);
        if ttl > 0 && !ips.is_empty() {
            self.cache.lock().put(
                key,
                Cached {
                    expires: Instant::now() + Duration::from_secs(u64::from(ttl.min(300))),
                    ips: ips.clone(),
                },
            );
        }
        Ok(ips)
    }

    pub async fn answer_query(&self, query: &[u8], udp: bool) -> Result<Vec<u8>> {
        let query = Message::from_vec(query).map_err(|_| Error::new("DNS 查询格式无效"))?;
        if query.metadata.message_type != MessageType::Query {
            bail!("DNS 收到非查询消息");
        }
        let mut reply = response(&query);
        if query.metadata.op_code != OpCode::Query {
            reply.metadata.response_code = ResponseCode::NotImp;
            return encode(reply, &query, udp);
        }
        let [question] = query.queries.as_slice() else {
            reply.metadata.response_code = ResponseCode::FormErr;
            return encode(reply, &query, udp);
        };
        if question.query_class() != DNSClass::IN || query.signature.is_some() {
            reply.metadata.response_code = ResponseCode::Refused;
            return encode(reply, &query, udp);
        }

        let host = question
            .name()
            .to_ascii()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let kind = question.query_type();
        let fake = self.plan.mode == EnhancedMode::FakeIp && !filtered(&host, &self.plan.filters);
        let addresses = self.plan.hosts.get(&host);
        if kind == RecordType::AAAA && (!self.plan.ipv6 || fake)
            || fake && matches!(kind, RecordType::HTTPS | RecordType::SVCB)
        {
            return encode(reply, &query, udp);
        }
        if let Some(ips) = addresses.filter(|_| matches!(kind, RecordType::A | RecordType::AAAA)) {
            write_ips(&mut reply, question, ips.iter().copied(), FAKE_TTL);
        } else if fake && kind == RecordType::A {
            match self.fake.allocate(self.plan.range, &host) {
                Ok(ip) => write_ips(&mut reply, question, std::iter::once(ip.into()), FAKE_TTL),
                Err(_) => reply.metadata.response_code = ResponseCode::ServFail,
            }
        } else {
            match self.forward(&host, &query).await {
                Ok(upstream) => reply = upstream,
                Err(_) => reply.metadata.response_code = ResponseCode::ServFail,
            }
        }
        encode(reply, &query, udp)
    }

    async fn forward(&self, host: &str, query: &Message) -> Result<Message> {
        let _slot = self
            .slots
            .try_acquire()
            .map_err(|_| Error::new("DNS 并发上限"))?;
        let policy = self
            .plan
            .policy
            .iter()
            .find(|(pattern, _)| domain_pattern(pattern, host));
        timeout(QUERY_TIMEOUT, async {
            let (servers, fallback) = match policy {
                Some((_, servers)) => (servers.as_slice(), &[][..]),
                None => (
                    self.plan.nameservers.as_slice(),
                    self.plan.fallback.as_slice(),
                ),
            };
            let mut last = None;
            for server in servers.iter().chain(fallback) {
                match timeout(
                    SERVER_TIMEOUT,
                    exchange(server, &self.plan.bootstrap, query),
                )
                .await
                {
                    Ok(Ok(reply))
                        if matches!(
                            reply.metadata.response_code,
                            ResponseCode::NoError | ResponseCode::NXDomain
                        ) =>
                    {
                        return Ok(reply);
                    }
                    Ok(Ok(reply)) => last = Some(reply),
                    _ => {}
                }
            }
            last.ok_or_else(|| Error::new("DNS 上游不可用"))
        })
        .await
        .map_err(|_| Error::new("DNS 查询超时"))?
    }
}

fn response(query: &Message) -> Message {
    let mut reply = Message::response(query.metadata.id, query.metadata.op_code);
    reply.metadata.recursion_desired = query.metadata.recursion_desired;
    reply.metadata.recursion_available = true;
    reply.queries = query.queries.clone();
    reply
}

fn encode(mut reply: Message, query: &Message, udp: bool) -> Result<Vec<u8>> {
    // Upstream AD is not a claim that this resolver validated DNSSEC.
    reply.metadata.authentic_data = false;
    reply.metadata.id = query.metadata.id;
    reply.queries = query.queries.clone();
    reply.signature = None;
    reply.edns = query.edns.as_ref().map(|edns| {
        let mut local = Edns::new();
        local.set_max_payload(edns.max_payload().min(1232));
        local
    });
    let wire = reply.to_vec().map_err(|_| Error::new("DNS 响应无法编码"))?;
    let limit = if udp {
        usize::from(reply.edns.as_ref().map_or(512, Edns::max_payload))
    } else {
        usize::from(u16::MAX)
    };
    if wire.len() > limit {
        return reply
            .truncate()
            .to_vec()
            .map_err(|_| Error::new("DNS 截断响应无法编码"));
    }
    Ok(wire)
}

fn write_ips(
    reply: &mut Message,
    question: &Query,
    ips: impl IntoIterator<Item = IpAddr>,
    ttl: u32,
) {
    for ip in ips.into_iter().take(64) {
        let data = match ip {
            IpAddr::V4(ip) if question.query_type() == RecordType::A => RData::A(A(ip)),
            IpAddr::V6(ip) if question.query_type() == RecordType::AAAA => RData::AAAA(AAAA(ip)),
            _ => continue,
        };
        reply.add_answer(Record::from_rdata(question.name().clone(), ttl, data));
    }
}

fn answer_ips(reply: &Message) -> (Vec<IpAddr>, u32) {
    let Some(query) = reply.queries.first() else {
        return (Vec::new(), 0);
    };
    if reply.metadata.response_code != ResponseCode::NoError {
        return (Vec::new(), 0);
    }
    let mut name = query.name();
    let mut ttl = u32::MAX;
    for _ in 0..16 {
        let mut ips = Vec::new();
        let mut alias = None;
        for row in reply
            .answers
            .iter()
            .filter(|row| &row.name == name && row.dns_class == DNSClass::IN)
        {
            match &row.data {
                RData::A(addr) if query.query_type() == RecordType::A => {
                    ips.push(IpAddr::V4(addr.0));
                    ttl = ttl.min(row.ttl);
                }
                RData::AAAA(addr) if query.query_type() == RecordType::AAAA => {
                    ips.push(IpAddr::V6(addr.0));
                    ttl = ttl.min(row.ttl);
                }
                RData::CNAME(next) => {
                    alias = Some(&next.0);
                    ttl = ttl.min(row.ttl);
                }
                _ => {}
            }
        }
        if !ips.is_empty() {
            ips.truncate(64);
            return (ips, ttl);
        }
        let Some(next) = alias else { break };
        name = next;
    }
    (Vec::new(), 0)
}

async fn exchange(server: &Server, bootstrap: &[Server], original: &Message) -> Result<Message> {
    let query = query_for_upstream(original);
    if matches!(server, Server::System) {
        return system_query(&query).await;
    }
    let wire = query
        .to_vec()
        .map_err(|_| Error::new("无法编码 DNS 查询"))?;
    let bytes = match server {
        Server::System => unreachable!(),
        Server::Udp(host, port) => {
            let addr = bootstrap_addr(host, *port, bootstrap).await?;
            let bytes = udp_query(addr, &wire).await?;
            let reply = checked_reply(&query, &bytes)?;
            if !reply.metadata.truncation {
                return Ok(reply);
            }
            wire_exchange(TcpStream::connect(addr).await?, &wire).await?
        }
        Server::Tcp(host, port) => {
            let addr = bootstrap_addr(host, *port, bootstrap).await?;
            wire_exchange(TcpStream::connect(addr).await?, &wire).await?
        }
        Server::Tls(host, port) => {
            let addr = bootstrap_addr(host, *port, bootstrap).await?;
            let stream = tls_connect(addr, host).await?;
            wire_exchange(stream, &wire).await?
        }
        Server::Https(url) => {
            let host = url.host_str().unwrap_or_default().trim_matches(['[', ']']);
            let addr = bootstrap_addr(host, url.port().unwrap_or(443), bootstrap).await?;
            let mut tls = tls_connect(addr, host).await?;
            let head = format!(
                "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                request_path(url),
                http_authority(url),
                wire.len()
            );
            tls.write_all(head.as_bytes()).await?;
            tls.write_all(&wire).await?;
            let reply = read_http_response(&mut tls, Some(65535)).await?;
            if reply.status != 200
                || !reply.header("content-type").is_some_and(|v| {
                    v.split(';').next().is_some_and(|mime| {
                        mime.trim().eq_ignore_ascii_case("application/dns-message")
                    })
                })
            {
                bail!("DoH 返回的状态或内容类型无效");
            }
            reply.body
        }
    };
    let reply = checked_reply(&query, &bytes)?;
    if reply.metadata.truncation {
        bail!("DNS 响应不完整");
    }
    Ok(reply)
}

fn query_for_upstream(original: &Message) -> Message {
    let mut query = Message::query();
    query.metadata.recursion_desired = true;
    query.queries = original.queries.clone();
    let mut edns = Edns::new();
    edns.set_max_payload(1232);
    query.set_edns(edns);
    query
}

fn checked_reply(query: &Message, bytes: &[u8]) -> Result<Message> {
    let reply = Message::from_vec(bytes).map_err(|_| Error::new("DNS 响应格式无效"))?;
    if reply.metadata.id != query.metadata.id
        || reply.metadata.message_type != MessageType::Response
        || reply.metadata.op_code != query.metadata.op_code
        || reply.queries != query.queries
    {
        bail!("DNS 响应与查询不匹配");
    }
    Ok(reply)
}

async fn system_query(query: &Message) -> Result<Message> {
    let mut reply = response(query);
    let question = &query.queries[0];
    if !matches!(question.query_type(), RecordType::A | RecordType::AAAA) {
        reply.metadata.response_code = ResponseCode::NotImp;
        return Ok(reply);
    }
    // Keep relative single-label names usable with the system search domains.
    let name = question.name().to_ascii();
    let name = name.trim_end_matches('.');
    let ips = tokio::net::lookup_host((name, 0))
        .await?
        .map(|addr| addr.ip())
        .collect::<HashSet<_>>();
    write_ips(&mut reply, question, ips, 15);
    Ok(reply)
}

async fn bootstrap_addr(host: &str, port: u16, bootstrap: &[Server]) -> Result<SocketAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let mut query = Message::query();
    query.metadata.recursion_desired = true;
    let name = Name::from_ascii(format!("{}.", host.trim_end_matches('.')))
        .map_err(|_| Error::new("DNS 引导名称无效"))?;
    for kind in [RecordType::A, RecordType::AAAA] {
        query.queries = vec![Query::query(name.clone(), kind)];
        let wire = query.to_vec().map_err(|_| Error::new("DNS 引导查询无效"))?;
        for server in bootstrap {
            let result = timeout(Duration::from_millis(800), async {
                let reply = match server {
                    Server::System => system_query(&query).await?,
                    Server::Udp(endpoint, port) | Server::Tcp(endpoint, port) => {
                        let ip = endpoint
                            .parse::<IpAddr>()
                            .map_err(|_| Error::new("DNS 引导地址不是 IP"))?;
                        let addr = SocketAddr::new(ip, *port);
                        let bytes = if matches!(server, Server::Tcp(_, _)) {
                            wire_exchange(TcpStream::connect(addr).await?, &wire).await?
                        } else {
                            udp_query(addr, &wire).await?
                        };
                        let reply = checked_reply(&query, &bytes)?;
                        if reply.metadata.truncation {
                            checked_reply(
                                &query,
                                &wire_exchange(TcpStream::connect(addr).await?, &wire).await?,
                            )?
                        } else {
                            reply
                        }
                    }
                    _ => bail!("DNS 引导方案无效"),
                };
                Ok::<_, Error>(answer_ips(&reply).0)
            })
            .await;
            if let Ok(Ok(ips)) = result
                && let Some(ip) = ips.into_iter().next()
            {
                return Ok(SocketAddr::new(ip, port));
            }
        }
    }
    bail!("无法引导解析 DNS 上游")
}

async fn udp_query(addr: SocketAddr, query: &[u8]) -> Result<Vec<u8>> {
    let socket = UdpSocket::bind(if addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .await?;
    socket.connect(addr).await?;
    socket.send(query).await?;
    let mut data = vec![0; 4096];
    let len = socket.recv(&mut data).await?;
    data.truncate(len);
    Ok(data)
}

async fn tls_connect(
    addr: SocketAddr,
    host: &str,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let tcp = TcpStream::connect(addr).await?;
    let connector = tokio_rustls::TlsConnector::from(client_config(false, &[])?);
    Ok(connector.connect(server_name(host)?, tcp).await?)
}

async fn wire_exchange(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    wire: &[u8],
) -> Result<Vec<u8>> {
    stream
        .write_u16(u16::try_from(wire.len()).map_err(|_| Error::new("DNS 查询过大"))?)
        .await?;
    stream.write_all(wire).await?;
    let len = stream.read_u16().await?;
    let mut bytes = vec![0; usize::from(len)];
    stream.read_exact(&mut bytes).await?;
    Ok(bytes)
}

pub async fn serve_tcp_stream(mut stream: TcpStream, dns: Arc<DnsEngine>) -> Result<()> {
    loop {
        timeout(Duration::from_secs(15), async {
            let len = stream.read_u16().await?;
            if !(12..=8192).contains(&len) {
                bail!("DNS TCP 请求长度无效");
            }
            let mut query = vec![0; usize::from(len)];
            stream.read_exact(&mut query).await?;
            let reply = dns.answer_query(&query, false).await?;
            stream.write_u16(reply.len() as u16).await?;
            stream.write_all(&reply).await?;
            Ok(())
        })
        .await
        .map_err(|_| Error::new("DNS TCP 请求超时"))??;
    }
}

pub fn filtered(domain: &str, filters: &[String]) -> bool {
    filters
        .iter()
        .any(|pattern| domain_pattern(pattern, domain))
}

fn domain_pattern(pattern: &str, domain: &str) -> bool {
    if let Some(base) = pattern.strip_prefix("+.") {
        return domain == base
            || domain
                .strip_suffix(base)
                .is_some_and(|prefix| prefix.ends_with('.'));
    }
    if let Some(base) = pattern.strip_prefix("*.")
        && !base.contains('*')
    {
        return domain
            .strip_suffix(base)
            .is_some_and(|prefix| prefix.ends_with('.'));
    }
    let (mut i, mut j, mut star, mut last) = (0, 0, None, 0);
    let (p, d) = (pattern.as_bytes(), domain.as_bytes());
    while j < d.len() {
        if p.get(i).is_some_and(|b| *b == d[j] || *b == b'?') {
            i += 1;
            j += 1;
        } else if p.get(i) == Some(&b'*') {
            star = Some(i);
            i += 1;
            last = j;
        } else if let Some(index) = star {
            i = index + 1;
            last += 1;
            j = last;
        } else {
            return false;
        }
    }
    p[i..].iter().all(|b| *b == b'*')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn fake_ip_is_stable_and_unknown_fake_ip_is_rejected() {
        let config = DnsConfig {
            enable: true,
            enhanced_mode: EnhancedMode::FakeIp,
            fake_ip_range: "198.18.0.0/30".into(),
            ..DnsConfig::default()
        };
        let registry = Arc::new(FakeRegistry::default());
        let plan = DnsPlan::from_config(&config, &HashMap::new()).unwrap();
        let dns = DnsEngine::new(plan.clone(), registry.clone());
        let mut query = Message::query();
        query.add_query(Query::query(
            Name::from_ascii("example.test.").unwrap(),
            RecordType::A,
        ));
        let response = dns
            .answer_query(&query.to_vec().unwrap(), true)
            .await
            .unwrap();
        let response = Message::from_vec(&response).unwrap();
        let ip = answer_ips(&response).0[0];
        let reloaded = DnsEngine::new(plan, registry);
        assert_eq!(
            reloaded.restore_fake(ip).unwrap().as_deref(),
            Some("example.test")
        );
        assert!(
            reloaded
                .restore_fake("198.18.0.2".parse().unwrap())
                .is_err()
        );
    }
}

#[tokio::test]
async fn concurrent_lookups_share_one_upstream_request() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream = socket.local_addr().unwrap();
    let config = DnsConfig {
        nameserver: vec![upstream.to_string()],
        ..DnsConfig::default()
    };
    let dns = DnsEngine::new(
        DnsPlan::from_config(&config, &HashMap::new()).unwrap(),
        Arc::default(),
    );
    let hits = Arc::new(AtomicUsize::new(0));
    let sent = hits.clone();
    let server = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
            sent.fetch_add(1, Ordering::Relaxed);
            let q = Message::from_vec(&buf[..n]).unwrap();
            let mut reply = response(&q);
            write_ips(
                &mut reply,
                &q.queries[0],
                ["192.0.2.42".parse::<IpAddr>().unwrap()],
                60,
            );
            socket
                .send_to(&reply.to_vec().unwrap(), peer)
                .await
                .unwrap();
        }
    });
    let results =
        futures_util::future::join_all((0..100).map(|_| dns.lookup("unit.example", false))).await;
    for r in results {
        assert_eq!(r.unwrap()[0].to_string(), "192.0.2.42");
    }
    dns.lookup("UNIT.example.", false).await.unwrap();
    assert_eq!(hits.load(Ordering::Relaxed), 1);
    server.abort();
}
