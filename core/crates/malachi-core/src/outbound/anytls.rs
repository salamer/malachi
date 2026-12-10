use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use md5::{Digest, Md5};
use parking_lot::{Mutex, RwLock};
use rand::Rng;
use sha2::Sha256;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio_rustls::TlsConnector;

use crate::addr::{self, socks_addr, Host, Target};
use crate::tlsutil::{self, client_config, server_name};
use crate::{bail, Error, Result, VERSION};

const CMD_WASTE: u8 = 0;
const CMD_SYN: u8 = 1;
const CMD_PSH: u8 = 2;
const CMD_FIN: u8 = 3;
const CMD_SETTINGS: u8 = 4;
const CMD_ALERT: u8 = 5;
const CMD_UPDATE_PADDING: u8 = 6;
const CMD_SYNACK: u8 = 7;
const CMD_HEART_REQUEST: u8 = 8;
const CMD_HEART_RESPONSE: u8 = 9;
const CMD_SERVER_SETTINGS: u8 = 10;
const UOT_HOST: &str = "sp.v2.udp-over-tcp.arpa";

#[derive(Clone, Debug)]
pub struct AnyTlsSettings {
    pub server: String,
    pub port: u16,
    pub password: String,
    pub sni: String,
    pub skip_verify: bool,
    pub alpn: Vec<String>,
    pub ipv6: bool,
    pub idle_check: Duration,
    pub idle_timeout: Duration,
    pub min_idle: usize,
}

#[derive(Clone)]
struct Padding {
    md5: String,
    stop: u32,
    scheme: HashMap<String, String>,
}

impl Padding {
    fn standard() -> Self {
        let raw = b"stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000".to_vec();
        Self::parse(&raw).expect("default padding")
    }

    fn parse(raw: &[u8]) -> Option<Self> {
        let text = String::from_utf8_lossy(raw);
        let mut scheme = HashMap::new();
        let mut stop = None;
        for line in text.split('\n') {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let (key, value) = line.split_once('=')?;
            if key == "stop" {
                stop = value.parse().ok();
            }
            scheme.insert(key.to_string(), value.to_string());
        }
        let stop = stop?;
        let md5 = hex::encode(Md5::digest(raw));
        Some(Self {
            md5,
            stop,
            scheme,
        })
    }

    fn sizes(&self, pkt: u32) -> Vec<i32> {
        let Some(spec) = self.scheme.get(&pkt.to_string()) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for part in spec.split(',') {
            if part == "c" {
                out.push(-1);
                continue;
            }
            let Some((left, right)) = part.split_once('-') else {
                continue;
            };
            let Ok(mut min) = left.parse::<i64>() else {
                continue;
            };
            let Ok(mut max) = right.parse::<i64>() else {
                continue;
            };
            if min > max {
                std::mem::swap(&mut min, &mut max);
            }
            if min <= 0 || max <= 0 {
                continue;
            }
            if min == max {
                out.push(min as i32);
            } else {
                let span = (max - min) as u64;
                let pick = rand::thread_rng().gen_range(0..span) as i64 + min;
                out.push(pick as i32);
            }
        }
        out
    }
}

enum Cmd {
    Bytes(Vec<u8>),
    Shutdown,
}

struct StreamSlot {
    to_app: Option<DuplexStream>,
    ready: Option<oneshot::Sender<std::result::Result<(), String>>>,
}

struct Session {
    seq: u64,
    cmd_tx: mpsc::UnboundedSender<Cmd>,
    streams: Mutex<HashMap<u32, StreamSlot>>,
    next_id: AtomicU32,
    broken: AtomicBool,
    active: AtomicUsize,
    idle_since: Mutex<Instant>,
    server_version: AtomicU8,
}

pub struct AnyTlsPool {
    cfg: AnyTlsSettings,
    tls: Arc<rustls::ClientConfig>,
    padding: Arc<RwLock<Padding>>,
    inner: Mutex<PoolInner>,
    seq: AtomicU64,
}

struct PoolInner {
    sessions: HashMap<u64, Arc<Session>>,
    idle: Vec<u64>,
}

impl AnyTlsPool {
    pub fn new(cfg: AnyTlsSettings) -> Result<Arc<Self>> {
        if cfg.password.is_empty() {
            bail!("AnyTLS 密码为空");
        }
        let pool = Arc::new(Self {
            tls: client_config(cfg.skip_verify, &cfg.alpn)?,
            cfg,
            padding: Arc::new(RwLock::new(Padding::standard())),
            inner: Mutex::new(PoolInner {
                sessions: HashMap::new(),
                idle: Vec::new(),
            }),
            seq: AtomicU64::new(0),
        });
        let weak = Arc::downgrade(&pool);
        let interval = pool.cfg.idle_check.max(Duration::from_secs(5));
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(interval).await;
                let Some(pool) = weak.upgrade() else {
                    break;
                };
                pool.cleanup();
            }
        });
        Ok(pool)
    }

    pub async fn connect_tcp(self: &Arc<Self>, target: &Target) -> Result<Conn> {
        if let Some(session) = self.take_idle() {
            return self.open_on(session, target).await;
        }
        self.open_new(target).await
    }

    pub async fn open_udp(self: &Arc<Self>) -> Result<AnyTlsUdp> {
        AnyTlsUdp::new(self.clone()).await
    }

    fn take_idle(&self) -> Option<Arc<Session>> {
        let mut inner = self.inner.lock();
        while let Some(seq) = inner.idle.pop() {
            if let Some(session) = inner.sessions.get(&seq) {
                if !session.broken.load(Ordering::Relaxed) {
                    session.active.store(1, Ordering::Relaxed);
                    return Some(session.clone());
                }
            }
        }
        None
    }

    fn make_idle(&self, session: &Arc<Session>) {
        if session.broken.load(Ordering::Relaxed) {
            return;
        }
        session.active.store(0, Ordering::Relaxed);
        *session.idle_since.lock() = Instant::now();
        let mut inner = self.inner.lock();
        if !inner.idle.contains(&session.seq) {
            inner.idle.push(session.seq);
            inner.idle.sort_unstable();
        }
    }

    fn cleanup(&self) {
        let timeout = self.cfg.idle_timeout.max(Duration::from_secs(5));
        let now = Instant::now();
        let mut closing = Vec::new();
        {
            let mut inner = self.inner.lock();
            inner.idle.sort_unstable();
            let mut kept_fresh = 0usize;
            let mut retained = Vec::new();
            for seq in inner.idle.iter().rev().copied() {
                let Some(session) = inner.sessions.get(&seq) else {
                    continue;
                };
                let fresh = now.duration_since(*session.idle_since.lock()) < timeout;
                if fresh {
                    kept_fresh += 1;
                    retained.push(seq);
                    continue;
                }
                if kept_fresh < self.cfg.min_idle {
                    *session.idle_since.lock() = now;
                    kept_fresh += 1;
                    retained.push(seq);
                    continue;
                }
                closing.push(session.clone());
            }
            retained.sort_unstable();
            inner.idle = retained;
        }
        for session in closing {
            self.drop_session(&session);
        }
    }

    fn drop_session(&self, session: &Session) {
        session.broken.store(true, Ordering::Relaxed);
        let _ = session.cmd_tx.send(Cmd::Shutdown);
        let mut inner = self.inner.lock();
        inner.sessions.remove(&session.seq);
        inner.idle.retain(|seq| *seq != session.seq);
    }

    async fn open_new(self: &Arc<Self>, target: &Target) -> Result<Conn> {
        let tcp = TcpStream::connect(
            tlsutil::resolve_socket(&self.cfg.server, self.cfg.port, self.cfg.ipv6).await?,
        )
        .await?;
        tcp.set_nodelay(true).ok();
        let sni = if self.cfg.sni.is_empty() {
            self.cfg.server.as_str()
        } else {
            self.cfg.sni.as_str()
        };
        let connector = TlsConnector::from(self.tls.clone());
        let mut tls = connector
            .connect(server_name(sni)?, tcp)
            .await
            .map_err(|err| Error::new(format!("AnyTLS 握手失败：{err}")))?;
        let padding = self.padding.read().clone();
        let pad = padding.sizes(0).first().copied().unwrap_or(0).max(0) as usize;
        let mut auth = Sha256::digest(self.cfg.password.as_bytes()).to_vec();
        auth.extend_from_slice(&(pad as u16).to_be_bytes());
        auth.extend(std::iter::repeat(0).take(pad));
        tls.write_all(&auth).await?;

        let (reader, mut writer) = tokio::io::split(tls);
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let session = Arc::new(Session {
            seq: self.seq.fetch_add(1, Ordering::Relaxed) + 1,
            cmd_tx: cmd_tx.clone(),
            streams: Mutex::new(HashMap::new()),
            next_id: AtomicU32::new(2),
            broken: AtomicBool::new(false),
            active: AtomicUsize::new(1),
            idle_since: Mutex::new(Instant::now()),
            server_version: AtomicU8::new(0),
        });
        let stream_id = 1u32;
        let (app, slot_out, upload) = pipe_ends();
        let (ready_tx, ready_rx) = oneshot::channel();
        session.streams.lock().insert(
            stream_id,
            StreamSlot {
                to_app: Some(slot_out),
                ready: Some(ready_tx),
            },
        );
        {
            let mut inner = self.inner.lock();
            inner.sessions.insert(session.seq, session.clone());
        }
        let settings_body = format!(
            "v=2\nclient=malachi/{VERSION}\npadding-md5={}",
            padding.md5
        );
        let settings = frame(CMD_SETTINGS, 0, settings_body.as_bytes());
        let mut initial = settings;
        initial.extend(frame(CMD_SYN, stream_id, &[]));
        initial.extend(frame(CMD_PSH, stream_id, &socks_addr(target)));
        let padding_ref = self.padding.clone();
        let version = Arc::new(AtomicU8::new(0));
        let version_writer = version.clone();
        let session_for_reader = session.clone();
        let padding_for_reader = self.padding.clone();
        tokio::spawn(async move {
            let _ = writer_loop(writer, cmd_rx, padding_ref, version_writer, initial).await;
        });
        let pool = self.clone();
        tokio::spawn(async move {
            reader_loop(reader, session_for_reader, padding_for_reader, version, pool).await;
        });
        spawn_upload(upload, cmd_tx.clone(), stream_id);
        wait_ready(ready_rx).await?;
        let session_drop = session.clone();
        let pool_drop = self.clone();
        Ok(Box::new(Tracked {
            inner: app,
            on_drop: Some(Box::new(move || {
                pool_drop.make_idle(&session_drop);
            })),
        }))
    }

    async fn open_on(self: &Arc<Self>, session: Arc<Session>, target: &Target) -> Result<Conn> {
        if session.broken.load(Ordering::Relaxed) {
            self.drop_session(&session);
            return self.open_new(target).await;
        }
        let stream_id = session.next_id.fetch_add(1, Ordering::Relaxed);
        let (app, slot_out, upload) = pipe_ends();
        let (ready_tx, ready_rx) = oneshot::channel();
        session.streams.lock().insert(
            stream_id,
            StreamSlot {
                to_app: Some(slot_out),
                ready: Some(ready_tx),
            },
        );
        session
            .cmd_tx
            .send(Cmd::Bytes(frame(CMD_SYN, stream_id, &[])))
            .map_err(|_| Error::new("AnyTLS 会话已关闭"))?;
        session
            .cmd_tx
            .send(Cmd::Bytes(frame(CMD_PSH, stream_id, &socks_addr(target))))
            .map_err(|_| Error::new("AnyTLS 会话已关闭"))?;
        spawn_upload(upload, session.cmd_tx.clone(), stream_id);
        if let Err(err) = wait_ready(ready_rx).await {
            session.streams.lock().remove(&stream_id);
            let _ = session.cmd_tx.send(Cmd::Bytes(frame(CMD_FIN, stream_id, &[])));
            self.make_idle(&session);
            return Err(err);
        }
        let session_drop = session.clone();
        let pool = self.clone();
        Ok(Box::new(Tracked {
            inner: app,
            on_drop: Some(Box::new(move || {
                pool.make_idle(&session_drop);
            })),
        }))
    }
}

fn pipe_ends() -> (Combined, DuplexStream, DuplexStream) {
    let (app_in, sess_out) = tokio::io::duplex(256 * 1024);
    let (sess_in, app_out) = tokio::io::duplex(256 * 1024);
    (
        Combined {
            reader: app_in,
            writer: app_out,
        },
        sess_out,
        sess_in,
    )
}

fn spawn_upload(mut upload: DuplexStream, cmd_tx: mpsc::UnboundedSender<Cmd>, stream_id: u32) {
    tokio::spawn(async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = match upload.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            let mut offset = 0;
            while offset < n {
                let end = (offset + 16 * 1024).min(n);
                if cmd_tx
                    .send(Cmd::Bytes(frame(CMD_PSH, stream_id, &buf[offset..end])))
                    .is_err()
                {
                    return;
                }
                offset = end;
            }
        }
        let _ = cmd_tx.send(Cmd::Bytes(frame(CMD_FIN, stream_id, &[])));
    });
}

async fn wait_ready(rx: oneshot::Receiver<std::result::Result<(), String>>) -> Result<()> {
    match tokio::time::timeout(Duration::from_secs(15), rx).await {
        Ok(Ok(Ok(()))) => Ok(()),
        Ok(Ok(Err(message))) => Err(Error::new(format!("AnyTLS 打开流失败：{message}"))),
        Ok(Err(_)) => Err(Error::new("AnyTLS 会话在收到回应前关闭")),
        Err(_) => Err(Error::new("AnyTLS 等待服务器确认超时")),
    }
}

async fn writer_loop(
    mut io: tokio::io::WriteHalf<tokio_rustls::client::TlsStream<TcpStream>>,
    mut rx: mpsc::UnboundedReceiver<Cmd>,
    padding: Arc<RwLock<Padding>>,
    version: Arc<AtomicU8>,
    initial: Vec<u8>,
) -> Result<()> {
    let mut pkt = 0u32;
    write_conn(&mut io, &padding, &mut pkt, initial).await?;
    loop {
        tokio::select! {
            cmd = rx.recv() => {
                match cmd {
                    Some(Cmd::Bytes(data)) => write_conn(&mut io, &padding, &mut pkt, data).await?,
                    Some(Cmd::Shutdown) | None => break,
                }
            }
            _ = tokio::time::sleep(Duration::from_secs(30)) => {
                if version.load(Ordering::Relaxed) >= 2 {
                    write_conn(&mut io, &padding, &mut pkt, frame(CMD_HEART_REQUEST, 0, &[])).await?;
                }
            }
        }
    }
    Ok(())
}

async fn write_conn<W: AsyncWrite + Unpin>(
    io: &mut W,
    padding: &RwLock<Padding>,
    pkt_counter: &mut u32,
    mut data: Vec<u8>,
) -> Result<()> {
    *pkt_counter += 1;
    let pkt = *pkt_counter;
    let current = padding.read().clone();
    if pkt < current.stop {
        for size in current.sizes(pkt) {
            if size == -1 {
                if data.is_empty() {
                    break;
                }
                continue;
            }
            let size = size as usize;
            let remain = data.len();
            if remain > size {
                io.write_all(&data[..size]).await?;
                data = data[size..].to_vec();
            } else if remain > 0 {
                let padding_len = size as isize - remain as isize - 7;
                if padding_len > 0 {
                    let mut waste = vec![0u8; 7 + padding_len as usize];
                    waste[0] = CMD_WASTE;
                    waste[5..7].copy_from_slice(&(padding_len as u16).to_be_bytes());
                    data.extend_from_slice(&waste);
                }
                io.write_all(&data).await?;
                data.clear();
            } else {
                let mut waste = vec![0u8; 7 + size];
                waste[0] = CMD_WASTE;
                let len = u16::try_from(size).unwrap_or(u16::MAX);
                waste[5..7].copy_from_slice(&len.to_be_bytes());
                io.write_all(&waste).await?;
            }
        }
        if !data.is_empty() {
            io.write_all(&data).await?;
        }
        return Ok(());
    }
    io.write_all(&data).await?;
    Ok(())
}

async fn reader_loop(
    mut io: tokio::io::ReadHalf<tokio_rustls::client::TlsStream<TcpStream>>,
    session: Arc<Session>,
    padding: Arc<RwLock<Padding>>,
    version: Arc<AtomicU8>,
    pool: Arc<AnyTlsPool>,
) {
    loop {
        let mut header = [0u8; 7];
        if io.read_exact(&mut header).await.is_err() {
            break;
        }
        let command = header[0];
        let sid = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
        let len = u16::from_be_bytes([header[5], header[6]]) as usize;
        let mut data = vec![0u8; len];
        if len > 0 && io.read_exact(&mut data).await.is_err() {
            break;
        }
        match command {
            CMD_WASTE => {}
            CMD_PSH => {
                signal(&session, sid, Ok(()));
                let writer = session
                    .streams
                    .lock()
                    .get_mut(&sid)
                    .and_then(|slot| slot.to_app.take());
                if let Some(mut writer) = writer {
                    if writer.write_all(&data).await.is_ok() {
                        if let Some(slot) = session.streams.lock().get_mut(&sid) {
                            slot.to_app = Some(writer);
                        }
                    }
                }
            }
            CMD_FIN => {
                signal(&session, sid, Err("服务器关闭了流".into()));
                if let Some(mut slot) = session.streams.lock().remove(&sid) {
                    slot.to_app.take();
                }
            }
            CMD_ALERT => {
                let message = String::from_utf8_lossy(&data).to_string();
                fail_all(&session, &message);
                break;
            }
            CMD_UPDATE_PADDING => {
                if let Some(next) = Padding::parse(&data) {
                    *padding.write() = next;
                }
            }
            CMD_SYNACK => {
                if data.is_empty() {
                    signal(&session, sid, Ok(()));
                } else {
                    let message = String::from_utf8_lossy(&data).to_string();
                    signal(&session, sid, Err(message.clone()));
                    if let Some(mut slot) = session.streams.lock().remove(&sid) {
                        slot.to_app.take();
                    }
                }
            }
            CMD_HEART_REQUEST => {
                let _ = session
                    .cmd_tx
                    .send(Cmd::Bytes(frame(CMD_HEART_RESPONSE, sid, &[])));
            }
            CMD_HEART_RESPONSE => {}
            CMD_SERVER_SETTINGS => {
                let text = String::from_utf8_lossy(&data);
                for line in text.split('\n') {
                    if let Some(value) = line.trim().strip_prefix("v=") {
                        if let Ok(parsed) = value.trim().parse::<u8>() {
                            version.store(parsed, Ordering::Relaxed);
                            session.server_version.store(parsed, Ordering::Relaxed);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    session.broken.store(true, Ordering::Relaxed);
    fail_all(&session, "AnyTLS 会话已断开");
    pool.drop_session(&session);
}

fn signal(session: &Session, sid: u32, result: std::result::Result<(), String>) {
    if let Some(slot) = session.streams.lock().get_mut(&sid) {
        if let Some(tx) = slot.ready.take() {
            let _ = tx.send(result);
        }
    }
}

fn fail_all(session: &Session, message: &str) {
    session.broken.store(true, Ordering::Relaxed);
    let mut streams = session.streams.lock();
    for (_, mut slot) in streams.drain() {
        if let Some(tx) = slot.ready.take() {
            let _ = tx.send(Err(message.to_string()));
        }
        slot.to_app.take();
    }
}

fn frame(command: u8, sid: u32, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(7 + data.len());
    out.push(command);
    out.extend_from_slice(&sid.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

struct Combined {
    reader: DuplexStream,
    writer: DuplexStream,
}

struct Tracked<T> {
    inner: T,
    on_drop: Option<Box<dyn FnOnce() + Send + Sync>>,
}

impl<T> Drop for Tracked<T> {
    fn drop(&mut self) {
        if let Some(callback) = self.on_drop.take() {
            callback();
        }
    }
}

impl AsyncRead for Combined {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

impl AsyncWrite for Combined {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.writer).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.writer).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.writer).poll_shutdown(cx)
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Tracked<T> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Tracked<T> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

type Conn = crate::outbound::Conn;

pub struct AnyTlsUdp {
    pool: Arc<AnyTlsPool>,
    incoming: tokio::sync::Mutex<mpsc::Receiver<(Target, Vec<u8>)>>,
    incoming_tx: mpsc::Sender<(Target, Vec<u8>)>,
    flows: tokio::sync::Mutex<HashMap<String, mpsc::Sender<Vec<u8>>>>,
}

impl AnyTlsUdp {
    async fn new(pool: Arc<AnyTlsPool>) -> Result<Self> {
        let (incoming_tx, incoming) = mpsc::channel(64);
        Ok(Self {
            pool,
            incoming: tokio::sync::Mutex::new(incoming),
            incoming_tx,
            flows: tokio::sync::Mutex::new(HashMap::new()),
        })
    }

    pub async fn send_to(&self, target: &Target, payload: &[u8]) -> Result<()> {
        let key = target.display();
        let mut flows = self.flows.lock().await;
        if !flows.contains_key(&key) {
            let tx = self.open_flow(target).await?;
            flows.insert(key.clone(), tx);
        }
        flows
            .get(&key)
            .expect("flow")
            .send(payload.to_vec())
            .await
            .map_err(|_| Error::new("AnyTLS UDP 已关闭"))?;
        Ok(())
    }

    pub async fn recv_from(&self) -> Result<(Target, Vec<u8>)> {
        self.incoming
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| Error::new("AnyTLS UDP 已关闭"))
    }

    async fn open_flow(&self, target: &Target) -> Result<mpsc::Sender<Vec<u8>>> {
        let magic = Target::new(Host::Domain(UOT_HOST.into()), 0);
        let mut stream = self.pool.connect_tcp(&magic).await?;
        let mut header = vec![1u8];
        addr::write_socks_addr(&mut header, target);
        stream.write_all(&header).await?;
        let (mut reader, mut writer) = tokio::io::split(stream);
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(32);
        let incoming = self.incoming_tx.clone();
        let target_for_read = target.clone();
        tokio::spawn(async move {
            let upload = async {
                while let Some(payload) = rx.recv().await {
                    let mut packet = (payload.len() as u16).to_be_bytes().to_vec();
                    packet.extend_from_slice(&payload);
                    if writer.write_all(&packet).await.is_err() {
                        break;
                    }
                }
            };
            let download = async {
                loop {
                    let mut len_buf = [0u8; 2];
                    if reader.read_exact(&mut len_buf).await.is_err() {
                        break;
                    }
                    let len = u16::from_be_bytes(len_buf) as usize;
                    if len > 65535 {
                        break;
                    }
                    let mut payload = vec![0u8; len];
                    if len > 0 && reader.read_exact(&mut payload).await.is_err() {
                        break;
                    }
                    if incoming
                        .send((target_for_read.clone(), payload))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            };
            tokio::join!(upload, download);
        });
        Ok(tx)
    }
}
