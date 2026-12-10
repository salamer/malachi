mod http;
mod socks;

use std::sync::Arc;

use tokio::net::TcpStream;

use crate::engine::Engine;
use crate::runtime::ListenerKind;

pub async fn handle(kind: ListenerKind, socket: TcpStream, engine: Arc<Engine>, inbound_port: u16) {
    match kind {
        ListenerKind::Http => http::handle(socket, engine, inbound_port).await,
        ListenerKind::Socks => socks::handle(socket, engine, inbound_port).await,
        ListenerKind::Mixed => {
            let mut first = [0u8; 1];
            if socket.peek(&mut first).await.is_err() {
                return;
            }
            if first[0] == 0x05 {
                socks::handle(socket, engine, inbound_port).await;
            } else {
                http::handle(socket, engine, inbound_port).await;
            }
        }
    }
}
