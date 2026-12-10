mod http;
mod socks;

use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::sync::OwnedSemaphorePermit;

use crate::engine::{Active, Engine};
use crate::listeners::RunScope;
use crate::runtime::ListenerKind;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) struct Client {
    pub engine: Arc<Engine>,
    pub active: Arc<Active>,
    pub run: RunScope,
    pub port: u16,
    pub permit: Arc<OwnedSemaphorePermit>,
}

pub(crate) async fn handle(kind: ListenerKind, socket: TcpStream, client: Client) {
    let kind = if kind == ListenerKind::Mixed {
        let mut first = [0; 1];
        match tokio::time::timeout(HANDSHAKE_TIMEOUT, socket.peek(&mut first)).await {
            Ok(Ok(1)) if first[0] == 5 => ListenerKind::Socks,
            Ok(Ok(1)) => ListenerKind::Http,
            _ => return,
        }
    } else {
        kind
    };
    match kind {
        ListenerKind::Http => http::handle(socket, Arc::new(client)).await,
        ListenerKind::Socks => {
            if let Err(error) = socks::handle(socket, &client).await {
                client.engine.monitor().log(
                    crate::config::LogLevel::Debug,
                    format!("SOCKS 入站：{error}"),
                );
            }
        }
        ListenerKind::Mixed => unreachable!(),
    }
}
