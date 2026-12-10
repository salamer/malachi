use std::collections::HashMap;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::addr::{self, Target};
use crate::config::TlsOptions;
use crate::outbound::{dial_endpoint, Conn};
use crate::{bail, Error, Result};

pub async fn connect_tcp(
    server: &str,
    port: u16,
    user: &str,
    tls: &TlsOptions,
    target: &Target,
    ipv6: bool,
) -> Result<Conn> {
    let mut stream = dial_endpoint(server, port, tls, ipv6).await?;
    stream.write_all(&request(user, 0x01, target)?).await?;
    read_response(&mut stream).await?;
    Ok(stream)
}

pub struct VlessUdp {
    incoming: tokio::sync::Mutex<mpsc::Receiver<(Target, Vec<u8>)>>,
    incoming_tx: mpsc::Sender<(Target, Vec<u8>)>,
    slots: tokio::sync::Mutex<HashMap<String, mpsc::Sender<Vec<u8>>>>,
    server: String,
    port: u16,
    user: String,
    tls: TlsOptions,
    ipv6: bool,
}

impl VlessUdp {
    pub fn create(server: String, port: u16, user: String, tls: TlsOptions, ipv6: bool) -> Self {
        let (incoming_tx, incoming) = mpsc::channel(64);
        Self {
            incoming: tokio::sync::Mutex::new(incoming),
            incoming_tx,
            slots: tokio::sync::Mutex::new(HashMap::new()),
            server,
            port,
            user,
            tls,
            ipv6,
        }
    }

    pub async fn send_to(&self, target: &Target, payload: &[u8]) -> Result<()> {
        let key = target.display();
        let mut slots = self.slots.lock().await;
        if !slots.contains_key(&key) {
            let tx = open_flow(
                &self.server,
                self.port,
                &self.user,
                &self.tls,
                target,
                self.ipv6,
                self.incoming_tx.clone(),
            )
            .await?;
            slots.insert(key.clone(), tx);
        }
        slots
            .get(&key)
            .expect("slot")
            .send(payload.to_vec())
            .await
            .map_err(|_| Error::new("VLESS UDP 已关闭"))?;
        Ok(())
    }

    pub async fn recv_from(&self) -> Result<(Target, Vec<u8>)> {
        self.incoming
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| Error::new("VLESS UDP 已关闭"))
    }
}

async fn open_flow(
    server: &str,
    port: u16,
    user: &str,
    tls: &TlsOptions,
    target: &Target,
    ipv6: bool,
    incoming: mpsc::Sender<(Target, Vec<u8>)>,
) -> Result<mpsc::Sender<Vec<u8>>> {
    let mut stream = dial_endpoint(server, port, tls, ipv6).await?;
    stream.write_all(&request(user, 0x02, target)?).await?;
    read_response(&mut stream).await?;
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(32);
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

fn request(user: &str, command: u8, target: &Target) -> Result<Vec<u8>> {
    let id = Uuid::parse_str(user).map_err(|_| Error::new("VLESS UUID 无效"))?;
    let mut out = Vec::new();
    out.push(0);
    out.extend_from_slice(id.as_bytes());
    out.push(0);
    out.push(command);
    out.extend_from_slice(&target.port.to_be_bytes());
    addr::write_vless_host(&mut out, &target.host)?;
    Ok(out)
}

async fn read_response(stream: &mut Conn) -> Result<()> {
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await?;
    if head[0] != 0 {
        bail!("VLESS 响应版本 {} 不受支持", head[0]);
    }
    if head[1] > 0 {
        let mut addons = vec![0u8; head[1] as usize];
        stream.read_exact(&mut addons).await?;
    }
    Ok(())
}
