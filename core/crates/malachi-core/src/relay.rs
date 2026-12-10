use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

use crate::monitor::TrafficHandle;
use crate::Result;

pub async fn tunnel<L, R>(
    mut left: L,
    mut right: R,
    traffic: TrafficHandle,
    cancel: CancellationToken,
) -> Result<()>
where
    L: AsyncRead + AsyncWrite + Unpin,
    R: AsyncRead + AsyncWrite + Unpin,
{
    let (mut left_r, mut left_w) = tokio::io::split(left);
    let (mut right_r, mut right_w) = tokio::io::split(right);
    let up = traffic.clone_upload();
    let down = traffic.clone_download();
    let cancel_up = cancel.clone();
    let upload = async move {
        copy_count(&mut left_r, &mut right_w, up, cancel_up).await?;
        let _ = right_w.shutdown().await;
        Ok::<(), crate::Error>(())
    };
    let download = async move {
        copy_count(&mut right_r, &mut left_w, down, cancel).await?;
        let _ = left_w.shutdown().await;
        Ok::<(), crate::Error>(())
    };
    let (up_result, down_result) = tokio::join!(upload, download);
    up_result?;
    down_result?;
    Ok(())
}

async fn copy_count<R, W>(
    reader: &mut R,
    writer: &mut W,
    counter: Arc<dyn Fn(u64) + Send + Sync>,
    cancel: CancellationToken,
) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let read = tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            result = reader.read(&mut buf) => result?,
        };
        if read == 0 {
            return Ok(());
        }
        counter(read as u64);
        tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            result = writer.write_all(&buf[..read]) => result?,
        };
    }
}

impl TrafficHandle {
    fn clone_upload(&self) -> Arc<dyn Fn(u64) + Send + Sync> {
        let upload = self.upload.clone();
        let global = self.global_up.clone();
        Arc::new(move |n: u64| {
            upload.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
            global.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
        })
    }

    fn clone_download(&self) -> Arc<dyn Fn(u64) + Send + Sync> {
        let download = self.download.clone();
        let global = self.global_down.clone();
        Arc::new(move |n: u64| {
            download.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
            global.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
        })
    }
}
