use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use uuid::Uuid;

use crate::addr::{self, Target};
use crate::config::TlsOptions;
use crate::outbound::{Conn, DatagramOverStream, dial_endpoint};
use crate::{Error, Result};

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
    Ok(Box::new(VlessStream::new(stream)))
}

pub struct VlessUdp(DatagramOverStream);

impl VlessUdp {
    pub async fn connect(
        server: &str,
        port: u16,
        user: &str,
        tls: &TlsOptions,
        target: &Target,
        ipv6: bool,
    ) -> Result<Self> {
        let mut stream = dial_endpoint(server, port, tls, ipv6).await?;
        stream.write_all(&request(user, 0x02, target)?).await?;
        let stream = Box::new(VlessStream::new(stream));
        Ok(Self(DatagramOverStream::new(stream, target.clone())))
    }

    pub async fn send_to(&self, _: &Target, payload: &[u8]) -> Result<()> {
        self.0.send(payload).await
    }
    pub async fn recv_from(&self) -> Result<(Target, Vec<u8>)> {
        self.0.recv().await
    }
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

// The server can defer its response header until there is a downstream payload.
struct VlessStream {
    stream: Conn,
    header: [u8; 2],
    read: usize,
    addons: usize,
}

impl VlessStream {
    fn new(stream: Conn) -> Self {
        Self {
            stream,
            header: [0; 2],
            read: 0,
            addons: 0,
        }
    }
}

impl AsyncRead for VlessStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.read < 2 {
            let mut head = ReadBuf::new(&mut this.header[this.read..]);
            ready!(Pin::new(&mut this.stream).poll_read(cx, &mut head))?;
            if head.filled().is_empty() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "VLESS 响应头不完整",
                )));
            }
            this.read += head.filled().len();
            if this.read == 2 {
                if this.header[0] != 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "VLESS 响应版本不受支持",
                    )));
                }
                this.addons = usize::from(this.header[1]);
            }
        }
        while this.addons > 0 {
            let mut skip = [0u8; 255];
            let mut pending = ReadBuf::new(&mut skip[..this.addons]);
            ready!(Pin::new(&mut this.stream).poll_read(cx, &mut pending))?;
            if pending.filled().is_empty() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "VLESS 响应扩展头不完整",
                )));
            }
            this.addons -= pending.filled().len();
        }
        Pin::new(&mut this.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for VlessStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
