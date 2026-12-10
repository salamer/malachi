use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinHandle;

use crate::addr::Target;
use crate::outbound::Conn;
use crate::{Error, Result};

pub(super) struct DatagramOverStream {
    target: Target,
    tx: mpsc::Sender<Vec<u8>>,
    rx: Mutex<mpsc::Receiver<Vec<u8>>>,
    pump: JoinHandle<()>,
}

impl DatagramOverStream {
    pub fn new(stream: Conn, target: Target) -> Self {
        let (mut reader, mut writer) = tokio::io::split(stream);
        let (tx, mut outgoing) = mpsc::channel::<Vec<u8>>(4);
        let (incoming, rx) = mpsc::channel(4);
        let pump = tokio::spawn(async move {
            let upload = async {
                while let Some(bytes) = outgoing.recv().await {
                    let len = bytes.len() as u16;
                    if writer.write_u16(len).await.is_err()
                        || writer.write_all(&bytes).await.is_err()
                    {
                        break;
                    }
                }
            };
            let download = async {
                while let Ok(len) = reader.read_u16().await {
                    let mut bytes = vec![0; usize::from(len)];
                    if reader.read_exact(&mut bytes).await.is_err()
                        || incoming.send(bytes).await.is_err()
                    {
                        break;
                    }
                }
            };
            tokio::select! { _ = upload => {}, _ = download => {} }
        });
        Self {
            target,
            tx,
            rx: Mutex::new(rx),
            pump,
        }
    }

    pub async fn send(&self, payload: &[u8]) -> Result<()> {
        if payload.len() > usize::from(u16::MAX) {
            return Err(Error::new("UDP 数据报过大"));
        }
        self.tx
            .send(payload.to_vec())
            .await
            .map_err(|_| Error::new("UDP 流已关闭"))
    }

    pub async fn recv(&self) -> Result<(Target, Vec<u8>)> {
        let bytes = self
            .rx
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| Error::new("UDP 流已关闭"))?;
        Ok((self.target.clone(), bytes))
    }
}

impl Drop for DatagramOverStream {
    fn drop(&mut self) {
        self.pump.abort();
    }
}
