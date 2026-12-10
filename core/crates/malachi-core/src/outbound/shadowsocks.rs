use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use aes_gcm::{
    Aes128Gcm, Aes256Gcm, Nonce,
    aead::{Aead, Payload},
};
use base64::Engine;
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use md5::{Digest, Md5};
use parking_lot::Mutex;
use sha1::Sha1;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, ReadHalf, WriteHalf,
};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpStream, UdpSocket};

use crate::addr::{self, Target, socks_addr};
use crate::outbound::Conn;
use crate::{Error, Result, bail};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SsMethod {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20,
    Aes128_2022,
    Aes256_2022,
}

impl SsMethod {
    pub fn parse(name: &str) -> Result<Self> {
        match name.to_ascii_lowercase().as_str() {
            "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "aes-256-gcm" => Ok(Self::Aes256Gcm),
            "chacha20-ietf-poly1305" | "chacha20-poly1305" => Ok(Self::ChaCha20),
            "2022-blake3-aes-128-gcm" => Ok(Self::Aes128_2022),
            "2022-blake3-aes-256-gcm" => Ok(Self::Aes256_2022),
            other => bail!("不支持的 Shadowsocks 加密方式 \"{other}\""),
        }
    }

    pub fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm | Self::Aes128_2022 => 16,
            Self::Aes256Gcm | Self::ChaCha20 | Self::Aes256_2022 => 32,
        }
    }

    pub fn is_2022(self) -> bool {
        matches!(self, Self::Aes128_2022 | Self::Aes256_2022)
    }
}

pub fn prepare_key(method: SsMethod, password: &str) -> Result<Vec<u8>> {
    if method.is_2022() {
        let key = base64::engine::general_purpose::STANDARD
            .decode(password.trim())
            .map_err(|_| Error::new("Shadowsocks 2022 密码不是合法的 Base64 PSK"))?;
        if key.len() != method.key_len() {
            bail!(
                "Shadowsocks 2022 密钥长度是 {} 字节，实际 {}",
                method.key_len(),
                key.len()
            );
        }
        Ok(key)
    } else {
        Ok(evp_bytes_to_key(password.as_bytes(), method.key_len()))
    }
}

fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut prev = Vec::new();
    while out.len() < key_len {
        let mut hasher = Md5::new();
        hasher.update(&prev);
        hasher.update(password);
        prev = hasher.finalize_reset().to_vec();
        out.extend_from_slice(&prev);
    }
    out.truncate(key_len);
    out
}

fn subkey_2017(key: &[u8], salt: &[u8]) -> Vec<u8> {
    let hk = Hkdf::<Sha1>::new(Some(salt), key);
    let mut okm = vec![0u8; key.len()];
    hk.expand(b"ss-subkey", &mut okm).expect("hkdf");
    okm
}

fn subkey_2022(key: &[u8], salt: &[u8]) -> Vec<u8> {
    let mut hasher = blake3::Hasher::new_derive_key("shadowsocks 2022 session subkey");
    hasher.update(key);
    hasher.update(salt);
    let mut out = vec![0u8; key.len()];
    hasher.finalize_xof().fill(&mut out);
    out
}

fn inc_nonce(nonce: &mut [u8; 12]) {
    for byte in nonce.iter_mut() {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            break;
        }
    }
}

fn seal(method: SsMethod, key: &[u8], nonce: &[u8; 12], plain: &[u8]) -> Result<Vec<u8>> {
    let nonce = &Nonce::from(*nonce);
    let result = match method {
        SsMethod::Aes128Gcm | SsMethod::Aes128_2022 => Aes128Gcm::new_from_slice(key)
            .map_err(|err| Error::new(err.to_string()))?
            .encrypt(
                nonce,
                Payload {
                    msg: plain,
                    aad: b"",
                },
            ),
        SsMethod::Aes256Gcm | SsMethod::Aes256_2022 => Aes256Gcm::new_from_slice(key)
            .map_err(|err| Error::new(err.to_string()))?
            .encrypt(
                nonce,
                Payload {
                    msg: plain,
                    aad: b"",
                },
            ),
        SsMethod::ChaCha20 => ChaCha20Poly1305::new_from_slice(key)
            .map_err(|err| Error::new(err.to_string()))?
            .encrypt(
                nonce,
                Payload {
                    msg: plain,
                    aad: b"",
                },
            ),
    };
    result.map_err(|_| Error::new("Shadowsocks 加密失败"))
}

fn open(method: SsMethod, key: &[u8], nonce: &[u8; 12], cipher: &[u8]) -> Result<Vec<u8>> {
    let nonce = &Nonce::from(*nonce);
    let result = match method {
        SsMethod::Aes128Gcm | SsMethod::Aes128_2022 => Aes128Gcm::new_from_slice(key)
            .map_err(|err| Error::new(err.to_string()))?
            .decrypt(
                nonce,
                Payload {
                    msg: cipher,
                    aad: b"",
                },
            ),
        SsMethod::Aes256Gcm | SsMethod::Aes256_2022 => Aes256Gcm::new_from_slice(key)
            .map_err(|err| Error::new(err.to_string()))?
            .decrypt(
                nonce,
                Payload {
                    msg: cipher,
                    aad: b"",
                },
            ),
        SsMethod::ChaCha20 => ChaCha20Poly1305::new_from_slice(key)
            .map_err(|err| Error::new(err.to_string()))?
            .decrypt(
                nonce,
                Payload {
                    msg: cipher,
                    aad: b"",
                },
            ),
    };
    result.map_err(|_| Error::new("Shadowsocks 解密失败"))
}

fn aes_block(key: &[u8], block: &[u8; 16], encrypt: bool) -> Result<[u8; 16]> {
    let mut out = aes::cipher::Block::<aes::Aes128>::from(*block);
    match key.len() {
        16 => {
            let cipher =
                aes::Aes128::new_from_slice(key).map_err(|err| Error::new(err.to_string()))?;
            if encrypt {
                cipher.encrypt_block(&mut out);
            } else {
                cipher.decrypt_block(&mut out);
            }
        }
        32 => {
            let cipher =
                aes::Aes256::new_from_slice(key).map_err(|err| Error::new(err.to_string()))?;
            if encrypt {
                cipher.encrypt_block(&mut out);
            } else {
                cipher.decrypt_block(&mut out);
            }
        }
        _ => bail!("AES 密钥长度无效"),
    }
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&out);
    Ok(bytes)
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|item| item.as_secs())
        .unwrap_or(0)
}

fn check_time(stamp: u64) -> Result<()> {
    let now = now_secs();
    if now.abs_diff(stamp) > 30 {
        bail!("Shadowsocks 2022 时间戳超出 30 秒窗口");
    }
    Ok(())
}

pub async fn connect_tcp(
    tcp: TcpStream,
    method: SsMethod,
    key: Vec<u8>,
    target: &Target,
) -> Result<Conn> {
    tcp.set_nodelay(true).ok();
    let (reader, mut writer) = tcp.into_split();
    let request_salt = random_bytes(method.key_len());
    let write_key = if method.is_2022() {
        subkey_2022(&key, &request_salt)
    } else {
        subkey_2017(&key, &request_salt)
    };
    let mut write_nonce = [0u8; 12];
    let mut preface = request_salt.clone();
    if method.is_2022() {
        let mut variable = socks_addr(target);
        let pad_len = 16 + (rand::random::<u8>() % 48) as usize;
        variable.extend_from_slice(&(pad_len as u16).to_be_bytes());
        variable.extend_from_slice(&random_bytes(pad_len));
        let mut fixed = vec![0u8];
        fixed.extend_from_slice(&now_secs().to_be_bytes());
        fixed.extend_from_slice(&(variable.len() as u16).to_be_bytes());
        preface.extend(seal(method, &write_key, &write_nonce, &fixed)?);
        inc_nonce(&mut write_nonce);
        preface.extend(seal(method, &write_key, &write_nonce, &variable)?);
        inc_nonce(&mut write_nonce);
    } else {
        let chunk = seal_chunk(method, &write_key, &mut write_nonce, &socks_addr(target))?;
        preface.extend(chunk);
    }
    writer.write_all(&preface).await?;

    let (app, crypt) = tokio::io::duplex(64 * 1024);
    let max_chunk = if method.is_2022() { 0xFFFF } else { 0x3FFF };
    let pump = tokio::spawn(async move {
        let (mut plain_r, mut plain_w) = tokio::io::split(crypt);
        let upload = encrypt_loop(
            method,
            writer,
            write_key,
            write_nonce,
            &mut plain_r,
            max_chunk,
        );
        let download = open_response(method, reader, &key, &request_salt, &mut plain_w, max_chunk);
        let _ = tokio::try_join!(upload, download);
    });
    Ok(Box::new(SsStream { inner: app, pump }))
}

struct SsStream {
    inner: DuplexStream,
    pump: tokio::task::JoinHandle<()>,
}

impl Drop for SsStream {
    fn drop(&mut self) {
        self.pump.abort();
    }
}

impl AsyncRead for SsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for SsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn open_response(
    method: SsMethod,
    mut reader: OwnedReadHalf,
    key: &[u8],
    request_salt: &[u8],
    plain: &mut WriteHalf<DuplexStream>,
    max_chunk: usize,
) -> Result<()> {
    // Most servers send their salt only after the destination sends data.
    let response_salt = read_exact_n(&mut reader, method.key_len()).await?;
    let read_key = if method.is_2022() {
        subkey_2022(key, &response_salt)
    } else {
        subkey_2017(key, &response_salt)
    };
    let mut nonce = [0; 12];
    if method.is_2022() {
        let header_ct = read_exact_n(&mut reader, 1 + 8 + method.key_len() + 2 + 16).await?;
        let header = open(method, &read_key, &nonce, &header_ct)?;
        inc_nonce(&mut nonce);
        if header[0] != 1 {
            bail!("Shadowsocks 2022 响应类型不正确");
        }
        check_time(u64::from_be_bytes(
            header[1..9].try_into().expect("timestamp field"),
        ))?;
        if &header[9..9 + method.key_len()] != request_salt {
            bail!("Shadowsocks 2022 响应没有绑定请求 salt");
        }
        let length = u16::from_be_bytes(
            header[9 + method.key_len()..]
                .try_into()
                .expect("length field"),
        );
        let payload_ct = read_exact_n(&mut reader, usize::from(length) + 16).await?;
        let initial = open(method, &read_key, &nonce, &payload_ct)?;
        inc_nonce(&mut nonce);
        plain.write_all(&initial).await?;
    }
    decrypt_loop(method, reader, read_key, nonce, plain, max_chunk).await?;
    plain.shutdown().await?;
    Ok(())
}

async fn encrypt_loop(
    method: SsMethod,
    mut writer: OwnedWriteHalf,
    key: Vec<u8>,
    mut nonce: [u8; 12],
    plain: &mut ReadHalf<tokio::io::DuplexStream>,
    max_chunk: usize,
) -> Result<()> {
    let mut buf = vec![0u8; max_chunk];
    loop {
        let n = plain.read(&mut buf).await?;
        if n == 0 {
            let _ = writer.shutdown().await;
            return Ok(());
        }
        let mut offset = 0;
        while offset < n {
            let end = (offset + max_chunk).min(n);
            let chunk = seal_chunk(method, &key, &mut nonce, &buf[offset..end])?;
            writer.write_all(&chunk).await?;
            offset = end;
        }
    }
}

async fn decrypt_loop(
    method: SsMethod,
    mut reader: OwnedReadHalf,
    key: Vec<u8>,
    mut nonce: [u8; 12],
    plain: &mut WriteHalf<tokio::io::DuplexStream>,
    max_chunk: usize,
) -> Result<()> {
    loop {
        let len_ct = match read_exact_n(&mut reader, 18).await {
            Ok(bytes) => bytes,
            Err(err) if err.message.contains("连接已关闭") => return Ok(()),
            Err(err) => return Err(err),
        };
        let len_plain = open(method, &key, &nonce, &len_ct)?;
        inc_nonce(&mut nonce);
        if len_plain.len() != 2 {
            bail!("Shadowsocks 长度块无效");
        }
        let len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
        if len > max_chunk {
            bail!("Shadowsocks 数据块过大");
        }
        let body_ct = read_exact_n(&mut reader, len + 16).await?;
        let body = open(method, &key, &nonce, &body_ct)?;
        inc_nonce(&mut nonce);
        if !body.is_empty() {
            plain.write_all(&body).await?;
        }
    }
}

fn seal_chunk(
    method: SsMethod,
    key: &[u8],
    nonce: &mut [u8; 12],
    payload: &[u8],
) -> Result<Vec<u8>> {
    let len = (payload.len() as u16).to_be_bytes();
    let mut out = seal(method, key, nonce, &len)?;
    inc_nonce(nonce);
    out.extend(seal(method, key, nonce, payload)?);
    inc_nonce(nonce);
    Ok(out)
}

async fn read_exact_n<R: AsyncReadExt + Unpin>(reader: &mut R, len: usize) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; len];
    match reader.read_exact(&mut buf).await {
        Ok(_) => Ok(buf),
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => {
            Err(Error::new("连接已关闭"))
        }
        Err(err) => Err(err.into()),
    }
}

fn random_bytes(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    rand::fill(&mut buf);
    buf
}

pub struct SsUdp {
    socket: UdpSocket,
    method: SsMethod,
    key: Vec<u8>,
    session_id: [u8; 8],
    packet_id: AtomicU64,
    received_packets: Mutex<lru::LruCache<[u8; 8], PacketWindow>>,
}

impl SsUdp {
    pub async fn bind(server: SocketAddr, method: SsMethod, key: Vec<u8>) -> Result<Self> {
        let socket = UdpSocket::bind(if server.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        })
        .await?;
        socket.connect(server).await?;
        let mut session_id = [0u8; 8];
        rand::fill(&mut session_id);
        Ok(Self {
            socket,
            method,
            key,
            session_id,
            packet_id: AtomicU64::new(0),
            received_packets: Mutex::new(lru::LruCache::new(
                std::num::NonZeroUsize::new(8).unwrap(),
            )),
        })
    }

    pub async fn send_to(&self, target: &Target, payload: &[u8]) -> Result<()> {
        let packet = if self.method.is_2022() {
            self.seal_2022(target, payload)?
        } else {
            seal_udp_2017(self.method, &self.key, target, payload)?
        };
        self.socket.send(&packet).await?;
        Ok(())
    }

    pub async fn recv_from(&self) -> Result<(Target, Vec<u8>)> {
        let mut buf = vec![0u8; 65535];
        loop {
            let n = self.socket.recv(&mut buf).await?;
            let result = if self.method.is_2022() {
                self.open_2022(&buf[..n])
            } else {
                open_udp_2017(self.method, &self.key, &buf[..n])
            };
            if result.is_ok() {
                return result;
            }
        }
    }

    fn seal_2022(&self, target: &Target, payload: &[u8]) -> Result<Vec<u8>> {
        let packet_id = self.packet_id.fetch_add(1, Ordering::Relaxed);
        let mut header = [0u8; 16];
        header[..8].copy_from_slice(&self.session_id);
        header[8..].copy_from_slice(&packet_id.to_be_bytes());
        let encrypted_header = aes_block(&self.key, &header, true)?;
        let session_key = subkey_2022(&self.key, &self.session_id);
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&header[4..16]);
        let mut body = vec![0u8];
        body.extend_from_slice(&now_secs().to_be_bytes());
        body.extend_from_slice(&0u16.to_be_bytes());
        body.extend(socks_addr(target));
        body.extend_from_slice(payload);
        let mut packet = encrypted_header.to_vec();
        packet.extend(seal(self.method, &session_key, &nonce, &body)?);
        Ok(packet)
    }

    fn open_2022(&self, packet: &[u8]) -> Result<(Target, Vec<u8>)> {
        if packet.len() < 16 + 16 {
            bail!("Shadowsocks 2022 UDP 包过短");
        }
        let mut header = [0u8; 16];
        header.copy_from_slice(&packet[..16]);
        let header = aes_block(&self.key, &header, false)?;
        let mut session_id = [0u8; 8];
        session_id.copy_from_slice(&header[..8]);
        let session_key = subkey_2022(&self.key, &session_id);
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&header[4..16]);
        let body = open(self.method, &session_key, &nonce, &packet[16..])?;
        if body.len() < 1 + 8 + 8 + 2 {
            bail!("Shadowsocks 2022 UDP 头过短");
        }
        if body[0] != 1 {
            bail!("Shadowsocks 2022 UDP 响应类型不正确");
        }
        let stamp = u64::from_be_bytes(body[1..9].try_into().unwrap());
        check_time(stamp)?;
        if body[9..17] != self.session_id {
            bail!("Shadowsocks 2022 UDP 会话不匹配");
        }
        let pad = u16::from_be_bytes(body[17..19].try_into().unwrap()) as usize;
        let rest = 19 + pad;
        if rest > body.len() {
            bail!("Shadowsocks 2022 UDP 填充无效");
        }
        let (target, n) = addr::parse_socks_addr(&body[rest..])?;
        let packet_id = u64::from_be_bytes(header[8..].try_into().expect("packet id field"));
        let mut windows = self.received_packets.lock();
        if !windows
            .get_or_insert_mut(session_id, PacketWindow::default)
            .accept(packet_id)
        {
            bail!("Shadowsocks 2022 UDP 数据报已收到或过旧");
        }
        Ok((target, body[rest + n..].to_vec()))
    }
}

#[derive(Default)]
struct PacketWindow {
    highest: u64,
    received: u128,
}

impl PacketWindow {
    fn accept(&mut self, id: u64) -> bool {
        if id > self.highest {
            let n = id - self.highest;
            self.highest = id;
            self.received = if n >= 128 { 0 } else { self.received << n };
        }
        let offset = self.highest - id;
        if offset >= 128 {
            return false;
        }
        let bit = 1u128 << offset;
        if self.received & bit != 0 {
            return false;
        }
        self.received |= bit;
        true
    }
}

fn seal_udp_2017(method: SsMethod, key: &[u8], target: &Target, payload: &[u8]) -> Result<Vec<u8>> {
    let salt = random_bytes(method.key_len());
    let sub = subkey_2017(key, &salt);
    let mut plain = socks_addr(target);
    plain.extend_from_slice(payload);
    let mut out = salt;
    out.extend(seal(method, &sub, &[0u8; 12], &plain)?);
    Ok(out)
}

fn open_udp_2017(method: SsMethod, key: &[u8], packet: &[u8]) -> Result<(Target, Vec<u8>)> {
    if packet.len() < method.key_len() + 16 {
        bail!("Shadowsocks UDP 包过短");
    }
    let salt = &packet[..method.key_len()];
    let sub = subkey_2017(key, salt);
    let plain = open(method, &sub, &[0u8; 12], &packet[method.key_len()..])?;
    let (target, n) = addr::parse_socks_addr(&plain)?;
    Ok((target, plain[n..].to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::addr::Host;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn aead_udp_roundtrip() {
        let method = SsMethod::Aes256Gcm;
        let key = prepare_key(method, "test-password").unwrap();
        let target = Target::new(Host::Ip(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))), 53);
        let packet = seal_udp_2017(method, &key, &target, b"ping").unwrap();
        let (parsed, payload) = open_udp_2017(method, &key, &packet).unwrap();
        assert_eq!(parsed, target);
        assert_eq!(payload, b"ping");
    }

    #[test]
    fn ss2022_udp_roundtrip() {
        let method = SsMethod::Aes128_2022;
        let key = prepare_key(
            method,
            &base64::engine::general_purpose::STANDARD.encode([7u8; 16]),
        )
        .unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let socket = SsUdp::bind("127.0.0.1:1".parse().unwrap(), method, key.clone())
                .await
                .unwrap();
            let target = Target::new(Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)), 9);
            let packet = socket.seal_2022(&target, b"abc").unwrap();
            let header = aes_block(&key, packet[..16].try_into().unwrap(), false).unwrap();
            assert_eq!(&header[..8], &socket.session_id);
            let session_key = subkey_2022(&key, &socket.session_id);
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&header[4..16]);
            let body = open(method, &session_key, &nonce, &packet[16..]).unwrap();
            assert_eq!(body[0], 0);
            let (parsed, n) = addr::parse_socks_addr(&body[11..]).unwrap();
            assert_eq!(parsed.port, 9);
            assert_eq!(&body[11 + n..], b"abc");
        });
    }
}
