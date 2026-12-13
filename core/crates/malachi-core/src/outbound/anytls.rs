use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use md5::{Digest, Md5};
use parking_lot::{Mutex, RwLock};
use sha2::Sha256;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::net::TcpStream;
use tokio::sync::{Notify, mpsc, oneshot};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

use crate::addr::{self, Host, Target, socks_addr};
use crate::outbound::{Conn, DatagramOverStream};
use crate::tlsutil::{self, client_config, server_name};
use crate::{Error, ErrorKind, Result, VERSION, bail};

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
    scheme: HashMap<u32, String>,
}

impl Padding {
    fn standard() -> Self {
        let raw = b"stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000".to_vec();
        Self::parse(&raw).expect("default padding")
    }

    fn parse(raw: &[u8]) -> Option<Self> {
        if raw.len() > 8192 {
            return None;
        }
        let text = std::str::from_utf8(raw).ok()?;
        let mut scheme = HashMap::new();
        let mut stop = None;
        for line in text.split('\n') {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let (key, value) = line.split_once('=')?;
            if key == "stop" {
                stop = value.parse::<u32>().ok().filter(|n| *n <= 256);
            } else {
                scheme.insert(key.parse().ok()?, value.to_string());
            }
        }
        let stop = stop?;
        let md5 = hex::encode(Md5::digest(raw));
        Some(Self { md5, stop, scheme })
    }

    fn sizes(&self, pkt: u32) -> Vec<i32> {
        let Some(spec) = self.scheme.get(&pkt) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for part in spec.split(',').take(32) {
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
            if min <= 0 || max > i64::from(u16::MAX) {
                continue;
            }
            if min == max {
                out.push(min as i32);
            } else {
                let span = (max - min) as u64;
                let pick = rand::random_range(0..span) as i64 + min;
                out.push(pick as i32);
            }
        }
        out
    }
}

struct StreamSlot {
    to_app: Option<DuplexStream>,
    ready: Option<oneshot::Sender<Result<()>>>,
    peer_closed: CancellationToken,
}

struct Session {
    tx: mpsc::Sender<Vec<u8>>,
    streams: Mutex<HashMap<u32, StreamSlot>>,
    next_id: AtomicU32,
    cancel: CancellationToken,
    idle_since: Mutex<Instant>,
    server_version: AtomicU8,
    negotiated: Notify,
    epoch: u64,
}

pub struct AnyTlsPool {
    cfg: AnyTlsSettings,
    tls: Arc<rustls::ClientConfig>,
    padding: Arc<RwLock<Arc<Padding>>>,
    idle: Mutex<Vec<Arc<Session>>>,
    epoch: AtomicU64,
    cleaning: AtomicBool,
}

impl AnyTlsPool {
    pub fn new(cfg: AnyTlsSettings) -> Result<Arc<Self>> {
        if cfg.password.is_empty() {
            bail!("AnyTLS 密码为空");
        }
        Ok(Arc::new(Self {
            tls: client_config(cfg.skip_verify, &cfg.alpn)?,
            cfg,
            padding: Arc::new(RwLock::new(Arc::new(Padding::standard()))),
            idle: Mutex::new(Vec::new()),
            epoch: AtomicU64::new(0),
            cleaning: AtomicBool::new(false),
        }))
    }

    pub async fn connect_tcp(self: &Arc<Self>, target: &Target) -> Result<Conn> {
        self.ensure_cleanup();
        let existing = self.take_idle();
        if let Some(session) = existing {
            match self.open_stream(session.clone(), target, true).await {
                Ok(conn) => return Ok(conn),
                Err(err) if matches!(err.kind, ErrorKind::Network) => {
                    session.cancel.cancel();
                }
                Err(err) => return Err(err),
            }
        }
        let session = self.open_session().await?;
        self.open_stream(session, target, false).await
    }

    pub async fn open_udp(self: &Arc<Self>, target: &Target) -> Result<AnyTlsUdp> {
        let magic = Target::new(Host::Domain(UOT_HOST.into()), 0);
        let mut stream = self.connect_tcp(&magic).await?;
        let mut header = vec![1];
        addr::write_socks_addr(&mut header, target);
        stream.write_all(&header).await?;
        Ok(AnyTlsUdp(DatagramOverStream::new(stream, target.clone())))
    }

    fn ensure_cleanup(self: &Arc<Self>) {
        if self.cleaning.swap(true, Ordering::Relaxed) {
            return;
        }
        let weak = Arc::downgrade(self);
        let interval = self.cfg.idle_check.max(Duration::from_secs(5));
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(interval).await;
                let Some(pool) = weak.upgrade() else {
                    return;
                };
                pool.cleanup();
            }
        });
    }

    fn take_idle(&self) -> Option<Arc<Session>> {
        let mut idle = self.idle.lock();
        let timeout = self.cfg.idle_timeout.max(Duration::from_secs(5));
        while let Some(session) = idle.pop() {
            if session.idle_since.lock().elapsed() >= timeout && idle.len() >= self.cfg.min_idle {
                session.cancel.cancel();
                continue;
            }
            if !session.cancel.is_cancelled() {
                return Some(session);
            }
        }
        None
    }

    fn make_idle(&self, session: Arc<Session>) {
        let mut idle = self.idle.lock();
        if session.cancel.is_cancelled() || session.epoch != self.epoch.load(Ordering::Relaxed) {
            session.cancel.cancel();
            return;
        }
        *session.idle_since.lock() = Instant::now();
        idle.push(session);
        if idle.len() > 16 {
            idle.remove(0).cancel.cancel();
        }
    }

    fn cleanup(&self) {
        let mut idle = self.idle.lock();
        idle.retain(|session| !session.cancel.is_cancelled());
        let min = self.cfg.min_idle.min(idle.len());
        let timeout = self.cfg.idle_timeout.max(Duration::from_secs(5));
        let removable = idle.len() - min;
        let mut index = 0;
        idle.retain(|session| {
            index += 1;
            if index <= removable && session.idle_since.lock().elapsed() >= timeout {
                session.cancel.cancel();
                false
            } else {
                true
            }
        });
    }

    pub fn close_idle(&self) {
        let mut idle = self.idle.lock();
        self.epoch.fetch_add(1, Ordering::Relaxed);
        for session in idle.drain(..) {
            session.cancel.cancel();
        }
    }

    async fn open_session(self: &Arc<Self>) -> Result<Arc<Session>> {
        let tcp = tlsutil::connect_host(&self.cfg.server, self.cfg.port, self.cfg.ipv6).await?;
        let sni = if self.cfg.sni.is_empty() {
            &self.cfg.server
        } else {
            &self.cfg.sni
        };
        let mut tls = TlsConnector::from(self.tls.clone())
            .connect(server_name(sni)?, tcp)
            .await?;
        let padding = self.padding.read().clone();
        let pad = padding.sizes(0).first().copied().unwrap_or(0).max(0) as usize;
        let mut auth = Sha256::digest(self.cfg.password.as_bytes()).to_vec();
        auth.extend_from_slice(&(pad as u16).to_be_bytes());
        auth.resize(auth.len() + pad, 0);
        tls.write_all(&auth).await?;
        let initial = frame(
            CMD_SETTINGS,
            0,
            format!("v=2\nclient=malachi/{VERSION}\npadding-md5={}", padding.md5).as_bytes(),
        );
        let (reader, writer) = tokio::io::split(tls);
        let (tx, rx) = mpsc::channel(16);
        let session = Arc::new(Session {
            tx,
            streams: Mutex::new(HashMap::new()),
            next_id: AtomicU32::new(1),
            cancel: CancellationToken::new(),
            idle_since: Mutex::new(Instant::now()),
            server_version: AtomicU8::new(0),
            negotiated: Notify::new(),
            epoch: self.epoch.load(Ordering::Relaxed),
        });
        let task = session.clone();
        let padding = self.padding.clone();
        tokio::spawn(async move {
            tokio::select! {
                biased;
                _ = task.cancel.cancelled() => {},
                _ = writer_loop(writer, rx, padding.clone(), &task, initial) => {},
                _ = reader_loop(reader, &task, padding) => {},
            }
            task.cancel.cancel();
            for (_, mut slot) in task.streams.lock().drain() {
                if let Some(tx) = slot.ready.take() {
                    let _ = tx.send(Err(Error::with_kind(
                        ErrorKind::Network,
                        "AnyTLS 会话已断开",
                    )));
                }
            }
        });
        Ok(session)
    }

    async fn open_stream(
        self: &Arc<Self>,
        session: Arc<Session>,
        target: &Target,
        reused: bool,
    ) -> Result<Conn> {
        if session.cancel.is_cancelled() {
            return Err(Error::with_kind(ErrorKind::Network, "AnyTLS 会话已关闭"));
        }
        let id = session.next_id.fetch_add(1, Ordering::Relaxed);
        if id == u32::MAX {
            session.cancel.cancel();
            return Err(Error::with_kind(
                ErrorKind::Network,
                "AnyTLS 会话流标识已用完",
            ));
        }
        let (app_in, to_app) = tokio::io::duplex(64 * 1024);
        let (upload, app_out) = tokio::io::duplex(64 * 1024);
        let (ready, mut ack) = oneshot::channel();
        let released = CancellationToken::new();
        let peer_closed = CancellationToken::new();
        session.streams.lock().insert(
            id,
            StreamSlot {
                to_app: Some(to_app),
                ready: Some(ready),
                peer_closed: peer_closed.clone(),
            },
        );
        let combined = Combined {
            reader: app_in,
            writer: app_out,
        };
        let mut connection = Stream {
            io: combined,
            id,
            released: released.clone(),
            session: session.clone(),
            reuse: false,
        };
        let mut open = frame(CMD_SYN, id, &[]);
        open.extend(frame(CMD_PSH, id, &socks_addr(target)));
        if session.tx.send(open).await.is_err() {
            session.cancel.cancel();
            return Err(Error::with_kind(ErrorKind::Network, "AnyTLS 会话已关闭"));
        }

        let tx_session = session.clone();
        let pool = Arc::downgrade(self);
        tokio::spawn(async move {
            tokio::select! {
                biased;
                _ = tx_session.cancel.cancelled() => return,
                _ = peer_closed.cancelled() => {},
                result = upload_stream(upload, &tx_session, id) => {
                    if result.is_err() { tx_session.cancel.cancel(); return; }
                }
            }
            tokio::select! {
                biased;
                _ = tx_session.cancel.cancelled() => return,
                _ = released.cancelled() => {},
            }
            if let Some(pool) = pool.upgrade() {
                pool.make_idle(tx_session);
            } else {
                tx_session.cancel.cancel();
            }
        });

        let version = session.server_version.load(Ordering::Relaxed);
        if version == 0 {
            tokio::select! {
                result = &mut ack => { receive_ack(result)?; connection.reuse = true; return Ok(Box::new(connection)); }
                _ = session.negotiated.notified() => {},
                _ = tokio::time::sleep(Duration::from_millis(600)) => {},
            }
        }
        if session.server_version.load(Ordering::Relaxed) >= 2 {
            let wait = if reused {
                Duration::from_millis(1700)
            } else {
                Duration::from_secs(6)
            };
            match tokio::time::timeout(wait, ack).await {
                Ok(result) => receive_ack(result)?,
                Err(_) => {
                    session.cancel.cancel();
                    return Err(Error::with_kind(
                        ErrorKind::Network,
                        "AnyTLS 等待服务器确认超时",
                    ));
                }
            }
        }
        connection.reuse = true;
        Ok(Box::new(connection))
    }
}

impl Drop for AnyTlsPool {
    fn drop(&mut self) {
        for session in self.idle.get_mut().drain(..) {
            session.cancel.cancel();
        }
    }
}

fn receive_ack(reply: std::result::Result<Result<()>, oneshot::error::RecvError>) -> Result<()> {
    reply.map_err(|_| Error::with_kind(ErrorKind::Network, "AnyTLS 会话未确认"))?
}

async fn upload_stream(mut upload: DuplexStream, session: &Session, id: u32) -> Result<()> {
    let mut buf = [0; 16 * 1024];
    loop {
        let n = upload.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        session
            .tx
            .send(frame(CMD_PSH, id, &buf[..n]))
            .await
            .map_err(|_| Error::new("AnyTLS 会话写入已关闭"))?;
    }
    session
        .tx
        .send(frame(CMD_FIN, id, &[]))
        .await
        .map_err(|_| Error::new("AnyTLS 会话写入已关闭"))?;
    Ok(())
}

async fn writer_loop(
    mut io: tokio::io::WriteHalf<tokio_rustls::client::TlsStream<TcpStream>>,
    mut rx: mpsc::Receiver<Vec<u8>>,
    padding: Arc<RwLock<Arc<Padding>>>,
    session: &Session,
    initial: Vec<u8>,
) -> Result<()> {
    let mut pkt = 0;
    write_conn(&mut io, &padding, &mut pkt, initial).await?;
    loop {
        let bytes = tokio::select! {
            cmd = rx.recv() => match cmd { Some(bytes) => bytes, None => break },
            _ = tokio::time::sleep(Duration::from_secs(30)) => {
                if session.server_version.load(Ordering::Relaxed) < 2 { continue; }
                frame(CMD_HEART_REQUEST, 0, &[])
            }
        };
        write_conn(&mut io, &padding, &mut pkt, bytes).await?;
    }
    Ok(())
}

async fn write_conn<W: AsyncWrite + Unpin>(
    io: &mut W,
    padding: &RwLock<Arc<Padding>>,
    pkt_counter: &mut u32,
    mut data: Vec<u8>,
) -> Result<()> {
    *pkt_counter = pkt_counter.saturating_add(1);
    let pkt = *pkt_counter;
    let current = padding.read().clone();
    if pkt < current.stop {
        let mut start = 0usize;
        for size in current.sizes(pkt) {
            if size == -1 {
                if start == data.len() {
                    break;
                }
                continue;
            }
            let size = size as usize;
            let remain = data.len() - start;
            if remain > size {
                io.write_all(&data[start..start + size]).await?;
                start += size;
            } else if remain > 0 {
                if let Some(len) = size.checked_sub(remain + 7).filter(|n| *n > 0) {
                    data.extend_from_slice(&[CMD_WASTE, 0, 0, 0, 0]);
                    data.extend_from_slice(&(len as u16).to_be_bytes());
                    data.resize(data.len() + len, 0);
                }
                io.write_all(&data[start..]).await?;
                data.clear();
                start = 0;
            } else {
                data.resize(7 + size, 0);
                data[0] = CMD_WASTE;
                data[5..7].copy_from_slice(&(size as u16).to_be_bytes());
                io.write_all(&data).await?;
                data.clear();
                start = 0;
            }
        }
        if start < data.len() {
            io.write_all(&data[start..]).await?;
        }
        return Ok(());
    }
    io.write_all(&data).await?;
    Ok(())
}

async fn reader_loop(
    mut io: tokio::io::ReadHalf<tokio_rustls::client::TlsStream<TcpStream>>,
    session: &Session,
    padding: Arc<RwLock<Arc<Padding>>>,
) -> Result<()> {
    let mut data = Vec::new();
    loop {
        let command = io.read_u8().await?;
        let sid = io.read_u32().await?;
        let len = usize::from(io.read_u16().await?);
        data.resize(len, 0);
        io.read_exact(&mut data).await?;
        match command {
            CMD_PSH => {
                signal(session, sid, Ok(()));
                let writer = session
                    .streams
                    .lock()
                    .get_mut(&sid)
                    .and_then(|slot| slot.to_app.take());
                if let Some(mut writer) = writer
                    && writer.write_all(&data).await.is_ok()
                    && let Some(slot) = session.streams.lock().get_mut(&sid)
                {
                    slot.to_app = Some(writer);
                }
            }
            CMD_FIN => close_stream(session, sid, "AnyTLS 上游关闭了流"),
            CMD_ALERT => bail!("AnyTLS 上游关闭了会话"),
            CMD_UPDATE_PADDING => {
                if let Some(next) = Padding::parse(&data) {
                    *padding.write() = Arc::new(next);
                }
            }
            CMD_SYNACK if data.is_empty() => signal(session, sid, Ok(())),
            CMD_SYNACK => close_stream(session, sid, "AnyTLS 上游拒绝打开流"),
            CMD_HEART_REQUEST => {
                session
                    .tx
                    .send(frame(CMD_HEART_RESPONSE, sid, &[]))
                    .await
                    .map_err(|_| Error::new("AnyTLS 会话已关闭"))?;
            }
            CMD_SERVER_SETTINGS => {
                for line in String::from_utf8_lossy(&data).lines() {
                    if let Some(version) = line
                        .strip_prefix("v=")
                        .and_then(|value| value.parse::<u8>().ok())
                    {
                        session.server_version.store(version, Ordering::Relaxed);
                        session.negotiated.notify_one();
                    }
                }
            }
            _ => {}
        }
    }
}

fn signal(session: &Session, sid: u32, result: Result<()>) {
    if let Some(slot) = session.streams.lock().get_mut(&sid)
        && let Some(tx) = slot.ready.take()
    {
        let _ = tx.send(result);
    }
}

fn close_stream(session: &Session, sid: u32, message: &str) {
    if let Some(mut slot) = session.streams.lock().remove(&sid) {
        slot.peer_closed.cancel();
        if let Some(tx) = slot.ready.take() {
            let _ = tx.send(Err(Error::new(message)));
        }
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

struct Stream {
    io: Combined,
    id: u32,
    session: Arc<Session>,
    released: CancellationToken,
    reuse: bool,
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.session.streams.lock().remove(&self.id);
        if !self.reuse {
            self.session.cancel.cancel();
        }
        self.released.cancel();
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

impl AsyncRead for Stream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        data: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.io).poll_write(cx, data)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

pub struct AnyTlsUdp(DatagramOverStream);

impl AnyTlsUdp {
    pub async fn send_to(&self, _: &Target, payload: &[u8]) -> Result<()> {
        self.0.send(payload).await
    }
    pub async fn recv_from(&self) -> Result<(Target, Vec<u8>)> {
        self.0.recv().await
    }
}
