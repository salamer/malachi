use sha2::{Digest, Sha224};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::addr::{self, Target, socks_addr};
use crate::config::TlsOptions;
use crate::outbound::{Conn, dial_endpoint};
use crate::{Result, bail};

pub async fn connect_tcp(
    server: &str,
    port: u16,
    password: &str,
    tls: &TlsOptions,
    target: &Target,
    ipv6: bool,
) -> Result<Conn> {
    let mut stream = dial_endpoint(server, port, tls, ipv6).await?;
    stream.write_all(&request(password, 0x01, target)).await?;
    Ok(stream)
}

pub struct TrojanUdp {
    incoming: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<(Target, Vec<u8>)>>,
    writer: tokio::sync::mpsc::Sender<(Target, Vec<u8>)>,
    task: tokio::task::JoinHandle<()>,
}

impl TrojanUdp {
    pub async fn connect(
        server: &str,
        port: u16,
        password: &str,
        tls: &TlsOptions,
        ipv6: bool,
    ) -> Result<Self> {
        let mut stream = dial_endpoint(server, port, tls, ipv6).await?;
        let header = request(
            password,
            0x03,
            &Target::new(
                crate::addr::Host::Ip(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
                0,
            ),
        );
        stream.write_all(&header).await?;
        let (mut reader, mut writer) = tokio::io::split(stream);
        let (incoming_tx, incoming) = tokio::sync::mpsc::channel(4);
        let (out_tx, mut out_rx) = tokio::sync::mpsc::channel::<(Target, Vec<u8>)>(4);
        let task = tokio::spawn(async move {
            let upload = async {
                while let Some((target, payload)) = out_rx.recv().await {
                    if write_packet(&mut writer, &target, &payload).await.is_err() {
                        break;
                    }
                }
            };
            let download = async {
                loop {
                    match read_packet(&mut reader).await {
                        Ok(packet) => {
                            if incoming_tx.send(packet).await.is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            };
            tokio::select! { _ = upload => {}, _ = download => {} }
        });
        Ok(Self {
            incoming: tokio::sync::Mutex::new(incoming),
            writer: out_tx,
            task,
        })
    }

    pub async fn send_to(&self, target: &Target, payload: &[u8]) -> Result<()> {
        self.writer
            .send((target.clone(), payload.to_vec()))
            .await
            .map_err(|_| crate::Error::new("Trojan UDP 已关闭"))?;
        Ok(())
    }

    pub async fn recv_from(&self) -> Result<(Target, Vec<u8>)> {
        self.incoming
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| crate::Error::new("Trojan UDP 已关闭"))
    }
}

impl Drop for TrojanUdp {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn request(password: &str, command: u8, target: &Target) -> Vec<u8> {
    let hash = hex::encode(Sha224::digest(password.as_bytes()));
    let mut out = hash.into_bytes();
    out.extend_from_slice(b"\r\n");
    out.push(command);
    addr::write_socks_addr(&mut out, target);
    out.extend_from_slice(b"\r\n");
    out
}

async fn write_packet<W: AsyncWrite + Unpin>(
    writer: &mut W,
    target: &Target,
    payload: &[u8],
) -> Result<()> {
    let mut packet = socks_addr(target);
    packet.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    packet.extend_from_slice(b"\r\n");
    packet.extend_from_slice(payload);
    writer.write_all(&packet).await?;
    Ok(())
}

async fn read_packet<R: AsyncRead + Unpin>(reader: &mut R) -> Result<(Target, Vec<u8>)> {
    let mut addr_buf = Vec::new();
    let mut byte = [0u8; 1];
    reader.read_exact(&mut byte).await?;
    addr_buf.push(byte[0]);
    let rest = match byte[0] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => {
            reader.read_exact(&mut byte).await?;
            addr_buf.push(byte[0]);
            byte[0] as usize + 2
        }
        _ => bail!("Trojan UDP 地址类型无效"),
    };
    let mut tail = vec![0u8; rest];
    reader.read_exact(&mut tail).await?;
    addr_buf.extend_from_slice(&tail);
    let (target, _) = addr::parse_socks_addr(&addr_buf)?;
    let mut len_buf = [0u8; 2];
    reader.read_exact(&mut len_buf).await?;
    let len = u16::from_be_bytes(len_buf) as usize;
    let mut crlf = [0u8; 2];
    reader.read_exact(&mut crlf).await?;
    if &crlf != b"\r\n" {
        bail!("Trojan UDP 包缺少 CRLF");
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        reader.read_exact(&mut payload).await?;
    }
    Ok((target, payload))
}
