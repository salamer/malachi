use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use bytes::Bytes;
use http_body_util::{BodyExt, Empty, combinators::UnsyncBoxBody};
use hyper::body::Incoming;
use hyper::header::{
    CONNECTION, HOST, HeaderName, HeaderValue, PROXY_AUTHENTICATE, PROXY_AUTHORIZATION,
};
use hyper::service::service_fn;
use hyper::{HeaderMap, Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpStream;

use crate::addr::{Network, Target, parse_host};
use crate::config::LogLevel;
use crate::engine::Engine;
use crate::httputil::{http_authority, parse_web_url, request_path};
use crate::inbound::{Client, HANDSHAKE_TIMEOUT};
use crate::relay;
use crate::runtime::auth_ok;

type Body = UnsyncBoxBody<Bytes, hyper::Error>;

pub async fn handle(socket: TcpStream, client: Arc<Client>) {
    let Ok(peer) = socket.peer_addr() else { return };
    let service = service_fn(|request| {
        let client = client.clone();
        async move { Ok::<_, Infallible>(serve(request, client, peer).await) }
    });
    let _ = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(HANDSHAKE_TIMEOUT)
        .keep_alive(false)
        .max_buf_size(32 * 1024)
        .serve_connection(TokioIo::new(socket), service)
        .with_upgrades()
        .await;
}

async fn serve(
    mut request: Request<Incoming>,
    client: Arc<Client>,
    peer: SocketAddr,
) -> Response<Body> {
    let runtime = &client.active.config.runtime;
    if !runtime.auth.is_empty()
        && !request
            .headers()
            .get(PROXY_AUTHORIZATION)
            .is_some_and(|value| basic_matches(value, runtime))
    {
        let mut reply = empty(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
        reply.headers_mut().insert(
            PROXY_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"Malachi\""),
        );
        return reply;
    }

    let target = if request.method() == Method::CONNECT {
        request
            .uri()
            .authority()
            .and_then(|authority| {
                if request.uri().scheme().is_some() || request.uri().path_and_query().is_some() {
                    return None;
                }
                Some(Target::new(
                    parse_host(authority.host()).ok()?,
                    authority.port_u16()?,
                ))
            })
            .map(|target| (target, None))
    } else {
        parse_web_url(&request.uri().to_string(), false)
            .ok()
            .and_then(|url| {
                if url.scheme() != "http" || request.headers().contains_key(hyper::header::UPGRADE)
                {
                    return None;
                }
                let host = parse_host(url.host_str()?).ok()?;
                Some((Target::new(host, url.port().unwrap_or(80)), Some(url)))
            })
    };
    let Some((target, url)) = target else {
        return empty(StatusCode::BAD_REQUEST);
    };
    let Ok(mut meta) = Engine::meta(&client.active, peer, client.port, Network::Tcp, target) else {
        return empty(StatusCode::BAD_REQUEST);
    };
    if let Some(agent) = request
        .headers()
        .get(hyper::header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
    {
        meta.user_agent = agent.to_string();
    }
    let mut session = match client
        .engine
        .open_tcp(&client.active, &client.run, &meta)
        .await
    {
        Ok(session) => session,
        Err(err) => {
            client
                .engine
                .monitor()
                .log(LogLevel::Warning, format!("HTTP 拨号失败：{err}"));
            return empty(StatusCode::BAD_GATEWAY);
        }
    };
    let Some(remote) = session.remote.take() else {
        return empty(StatusCode::FORBIDDEN);
    };

    let permit = client.permit.clone();
    if let Some(url) = url {
        let path = request_path(&url);
        let Ok(uri) = path.parse() else {
            return empty(StatusCode::BAD_REQUEST);
        };
        let Ok(host) = HeaderValue::from_str(&http_authority(&url)) else {
            return empty(StatusCode::BAD_REQUEST);
        };
        *request.uri_mut() = uri;
        strip_hop_headers(request.headers_mut());
        request.headers_mut().insert(HOST, host);
        request
            .headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("close"));
        let io = relay::CountedConnection {
            stream: remote,
            traffic: session.traffic,
        };
        let Ok(Ok((mut sender, connection))) = tokio::time::timeout(
            Duration::from_secs(5),
            hyper::client::conn::http1::handshake(TokioIo::new(io)),
        )
        .await
        else {
            return empty(StatusCode::BAD_GATEWAY);
        };
        let guard = session.guard;
        client.run.tasks.spawn(async move {
            let _permit = permit;
            tokio::select! {
                biased;
                _ = guard.cancel.cancelled() => {},
                _ = connection => {},
            }
        });
        return match sender.send_request(request).await {
            Ok(mut response) => {
                strip_hop_headers(response.headers_mut());
                response.map(BodyExt::boxed_unsync)
            }
            Err(_) => empty(StatusCode::BAD_GATEWAY),
        };
    }

    let upgraded = hyper::upgrade::on(&mut request);
    let guard = session.guard;
    client.run.tasks.spawn(async move {
        let _permit = permit;
        let stream = tokio::select! {
            biased;
            _ = guard.cancel.cancelled() => return,
            result = upgraded => result,
        };
        if let Ok(stream) = stream {
            let _ = relay::tunnel(
                TokioIo::new(stream),
                remote,
                &session.traffic,
                &guard.cancel,
            )
            .await;
        }
    });
    empty(StatusCode::OK)
}

fn strip_hop_headers(headers: &mut HeaderMap) {
    let dynamic: Vec<_> = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| HeaderName::from_bytes(name.trim().as_bytes()).ok())
        .filter(|name| !matches!(name.as_str(), "content-length" | "host"))
        .collect();
    for name in dynamic {
        headers.remove(name);
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
}

fn basic_matches(value: &HeaderValue, runtime: &crate::runtime::Runtime) -> bool {
    (|| {
        let (scheme, raw) = value.to_str().ok()?.split_once(' ')?;
        if !scheme.eq_ignore_ascii_case("basic") || raw.len() > 1024 {
            return None;
        }
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(raw.trim())
            .ok()?;
        let (user, pass) = std::str::from_utf8(&decoded).ok()?.split_once(':')?;
        Some(auth_ok(runtime, user, pass))
    })()
    .unwrap_or(false)
}

fn empty(status: StatusCode) -> Response<Body> {
    let mut response = Response::new(Empty::new().map_err(|never| match never {}).boxed_unsync());
    *response.status_mut() = status;
    response
}
