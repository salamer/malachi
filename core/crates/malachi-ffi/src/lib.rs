use std::ffi::CStr;
use std::os::raw::{c_char, c_int};
use std::path::PathBuf;
use std::sync::OnceLock;

use malachi_core::snapshot::CoreEvent;
use malachi_core::{Engine, Snapshot};
use parking_lot::Mutex;
use prost::Message;

pub mod pb {
    include!(concat!(env!("OUT_DIR"), "/malachi.v1.rs"));
}

struct State {
    runtime: tokio::runtime::Runtime,
    engine: std::sync::Arc<Engine>,
    queue: Mutex<std::collections::VecDeque<Vec<u8>>>,
    read_fd: std::os::unix::io::RawFd,
    write_fd: std::os::unix::io::RawFd,
}

static STATE: OnceLock<State> = OnceLock::new();

fn state() -> Option<&'static State> {
    STATE.get()
}

fn push(bytes: Vec<u8>) {
    let Some(state) = state() else { return };
    state.queue.lock().push_back(bytes);
    let _ = unsafe { libc::write(state.write_fd, [1u8].as_ptr().cast(), 1) };
}

/// Starts the in-process runtime. `data_dir` may be null; the default is
/// ~/Library/Application Support/Malachi. Safe to call once.
#[no_mangle]
pub extern "C" fn malachi_init(data_dir: *const c_char) -> c_int {
    if STATE.get().is_some() {
        return 0;
    }
    let path = if data_dir.is_null() {
        default_dir()
    } else {
        let text = unsafe { CStr::from_ptr(data_dir) }.to_string_lossy();
        if text.is_empty() {
            default_dir()
        } else {
            PathBuf::from(text.as_ref())
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(_) => return -1,
    };
    let engine = runtime.block_on(async { Engine::new(path) });
    let mut fds = [0; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return -1;
    }
    unsafe {
        libc::fcntl(fds[0], libc::F_SETFL, libc::O_NONBLOCK);
    }
    if STATE
        .set(State {
            runtime,
            engine,
            queue: Mutex::new(std::collections::VecDeque::new()),
            read_fd: fds[0],
            write_fd: fds[1],
        })
        .is_err()
    {
        return -1;
    }
    if let Some(state) = STATE.get() {
        let mut rx = state.engine.subscribe();
        state.runtime.spawn(async move {
            loop {
                match rx.recv().await {
                    Ok(event) => {
                        if let Some(bytes) = encode_event(&event) {
                            push(bytes);
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        });
    }
    0
}

#[no_mangle]
pub extern "C" fn malachi_poll_fd() -> c_int {
    state().map(|item| item.read_fd).unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn malachi_submit(ptr: *const u8, len: usize) -> c_int {
    let Some(state) = state() else { return -1 };
    if ptr.is_null() || len == 0 {
        return -2;
    }
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len) }.to_vec();
    let engine = state.engine.clone();
    state.runtime.spawn(async move {
        let response = handle_command(&engine, &bytes).await;
        push(response);
    });
    0
}

#[no_mangle]
pub extern "C" fn malachi_poll(out_ptr: *mut *mut u8, out_len: *mut usize) -> c_int {
    let Some(state) = state() else { return -1 };
    if out_ptr.is_null() || out_len.is_null() {
        return -2;
    }
    let Some(bytes) = state.queue.lock().pop_front() else {
        return 0;
    };
    let len = bytes.len();
    let mut boxed = bytes.into_boxed_slice();
    let ptr = boxed.as_mut_ptr();
    std::mem::forget(boxed);
    unsafe {
        *out_ptr = ptr;
        *out_len = len;
    }
    1
}

#[no_mangle]
pub extern "C" fn malachi_free(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    unsafe {
        drop(Vec::from_raw_parts(ptr, len, len));
    }
}

fn default_dir() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
    PathBuf::from(home).join("Library/Application Support/Malachi")
}

async fn handle_command(engine: &std::sync::Arc<Engine>, bytes: &[u8]) -> Vec<u8> {
    let message = match pb::ClientMessage::decode(bytes) {
        Ok(message) => message,
        Err(err) => {
            return result_message(0, false, &format!("无法解析命令：{err}"), &engine.snapshot(), &[])
        }
    };
    let id = message.request_id;
    let Some(body) = message.body else {
        return result_message(id, false, "命令为空", &engine.snapshot(), &[]);
    };
    use pb::client_message::Body;
    match body {
        Body::Validate(req) => match engine.validate(&req.yaml).await {
            Ok(text) => result_message(id, true, &text, &engine.snapshot(), &[]),
            Err(err) => result_message(id, false, &err.message, &engine.snapshot(), &[]),
        },
        Body::Apply(req) => {
            let listen = req.has_listen.then(|| listen_from(req.listen.as_ref()));
            match engine.apply(&req.yaml, &req.profile_name, listen).await {
                Ok(snapshot) => result_message(id, true, "配置已应用", &snapshot, &[]),
                Err(err) => result_message(id, false, &err.message, &engine.snapshot(), &[]),
            }
        }
        Body::Start(_) => match engine.start().await {
            Ok(snapshot) => result_message(id, true, "代理已启动", &snapshot, &[]),
            Err(err) => result_message(id, false, &err.message, &engine.snapshot(), &[]),
        },
        Body::Stop(_) => match engine.stop().await {
            Ok(snapshot) => result_message(id, true, "代理已停止", &snapshot, &[]),
            Err(err) => result_message(id, false, &err.message, &engine.snapshot(), &[]),
        },
        Body::SetMode(req) => match engine.set_mode(&req.mode).await {
            Ok(snapshot) => result_message(id, true, "", &snapshot, &[]),
            Err(err) => result_message(id, false, &err.message, &engine.snapshot(), &[]),
        },
        Body::Select(req) => match engine.select(&req.group, &req.proxy).await {
            Ok(snapshot) => result_message(id, true, "", &snapshot, &[]),
            Err(err) => result_message(id, false, &err.message, &engine.snapshot(), &[]),
        },
        Body::TestDelay(req) => match engine
            .test_delay(&req.name, &req.url, req.timeout_ms)
            .await
        {
            Ok((snapshot, delays)) => result_message(id, true, "", &snapshot, &delays),
            Err(err) => result_message(id, false, &err.message, &engine.snapshot(), &[]),
        },
        Body::CloseConnection(req) => match engine.close_connection(req.id).await {
            Ok(snapshot) => result_message(id, true, "", &snapshot, &[]),
            Err(err) => result_message(id, false, &err.message, &engine.snapshot(), &[]),
        },
        Body::SetSystemProxy(req) => match engine.set_system_proxy(req.enabled).await {
            Ok(snapshot) => result_message(id, true, "", &snapshot, &[]),
            Err(err) => result_message(id, false, &err.message, &engine.snapshot(), &[]),
        },
        Body::GetSnapshot(_) => result_message(id, true, "", &engine.snapshot(), &[]),
        Body::FetchSubscription(req) => {
            let response = match engine.fetch_subscription(&req.url, &req.user_agent).await {
                Ok(yaml) => pb::ServerMessage {
                    request_id: id,
                    body: Some(pb::server_message::Body::Subscription(pb::SubscriptionResult {
                        ok: true,
                        message: String::new(),
                        yaml,
                    })),
                },
                Err(err) => pb::ServerMessage {
                    request_id: id,
                    body: Some(pb::server_message::Body::Subscription(pb::SubscriptionResult {
                        ok: false,
                        message: err.message,
                        yaml: String::new(),
                    })),
                },
            };
            response.encode_to_vec()
        }
        Body::SetLogLevel(req) => match engine.set_log_level(&req.level).await {
            Ok(snapshot) => result_message(id, true, "", &snapshot, &[]),
            Err(err) => result_message(id, false, &err.message, &engine.snapshot(), &[]),
        },
    }
}

fn listen_from(listen: Option<&pb::ListenOverride>) -> malachi_core::config::ListenOverride {
    let Some(listen) = listen else {
        return malachi_core::config::ListenOverride {
            http: None,
            socks: None,
            mixed: None,
            allow_lan: None,
        };
    };
    malachi_core::config::ListenOverride {
        http: listen.set_http.then_some(listen.http_port as u16),
        socks: listen.set_socks.then_some(listen.socks_port as u16),
        mixed: listen.set_mixed.then_some(listen.mixed_port as u16),
        allow_lan: listen.set_allow_lan.then_some(listen.allow_lan),
    }
}

fn result_message(
    id: u64,
    ok: bool,
    message: &str,
    snapshot: &Snapshot,
    delays: &[malachi_core::snapshot::DelaySnap],
) -> Vec<u8> {
    pb::ServerMessage {
        request_id: id,
        body: Some(pb::server_message::Body::Result(pb::CommandResult {
            ok,
            message: message.to_string(),
            snapshot: Some(snapshot_to_pb(snapshot)),
            delays: delays.iter().map(delay_to_pb).collect(),
        })),
    }
    .encode_to_vec()
}

fn encode_event(event: &CoreEvent) -> Option<Vec<u8>> {
    let body = match event {
        CoreEvent::Log(log) => pb::event::Body::Log(log_to_pb(log)),
        CoreEvent::Connection(conn) => pb::event::Body::Connection(conn_to_pb(conn)),
        CoreEvent::Delay(delay) => pb::event::Body::ProxyDelay(delay_to_pb(delay)),
        CoreEvent::Snapshot(snapshot) => pb::event::Body::Snapshot(snapshot_to_pb(snapshot)),
    };
    Some(
        pb::ServerMessage {
            request_id: 0,
            body: Some(pb::server_message::Body::Event(pb::Event { body: Some(body) })),
        }
        .encode_to_vec(),
    )
}

fn snapshot_to_pb(snapshot: &Snapshot) -> pb::Snapshot {
    pb::Snapshot {
        running: snapshot.running,
        mode: snapshot.mode.clone(),
        profile_name: snapshot.profile_name.clone(),
        system_proxy: snapshot.system_proxy,
        traffic: Some(pb::Traffic {
            upload_total: snapshot.traffic.upload_total,
            download_total: snapshot.traffic.download_total,
            upload_speed: snapshot.traffic.upload_speed,
            download_speed: snapshot.traffic.download_speed,
        }),
        proxies: snapshot.proxies.iter().map(proxy_to_pb).collect(),
        groups: snapshot.groups.iter().map(group_to_pb).collect(),
        rules: snapshot.rules.iter().map(rule_to_pb).collect(),
        connections: snapshot.connections.iter().map(conn_to_pb).collect(),
        logs: snapshot.logs.iter().map(log_to_pb).collect(),
        listen: Some(pb::ListenView {
            http_port: snapshot.listen.http_port,
            socks_port: snapshot.listen.socks_port,
            mixed_port: snapshot.listen.mixed_port,
            allow_lan: snapshot.listen.allow_lan,
            bind: snapshot.listen.bind.clone(),
            dns_enabled: snapshot.listen.dns_enabled,
            dns_listen: snapshot.listen.dns_listen.clone(),
        }),
        has_config: snapshot.has_config,
        warnings: snapshot.warnings.clone(),
        version: snapshot.version.clone(),
    }
}

fn proxy_to_pb(item: &malachi_core::snapshot::ProxySnap) -> pb::ProxyView {
    pb::ProxyView {
        name: item.name.clone(),
        kind: item.kind.clone(),
        server: item.server.clone(),
        port: item.port,
        delay_ms: item.delay_ms,
        has_delay: item.has_delay,
        error: item.error.clone(),
        udp: item.udp,
    }
}

fn group_to_pb(item: &malachi_core::snapshot::GroupSnap) -> pb::GroupView {
    pb::GroupView {
        name: item.name.clone(),
        kind: item.kind.clone(),
        now: item.now.clone(),
        proxies: item.proxies.clone(),
    }
}

fn rule_to_pb(item: &malachi_core::snapshot::RuleSnap) -> pb::RuleView {
    pb::RuleView {
        r#type: item.kind.clone(),
        payload: item.payload.clone(),
        target: item.target.clone(),
        text: item.text.clone(),
    }
}

fn conn_to_pb(item: &malachi_core::snapshot::ConnectionSnap) -> pb::ConnectionView {
    pb::ConnectionView {
        id: item.id,
        network: item.network.clone(),
        source: item.source.clone(),
        destination: item.destination.clone(),
        host: item.host.clone(),
        rule: item.rule.clone(),
        proxy: item.proxy.clone(),
        chain: item.chain.clone(),
        upload: item.upload,
        download: item.download,
        start_unix_ms: item.start_unix_ms,
        end_unix_ms: item.end_unix_ms,
        active: item.active,
    }
}

fn log_to_pb(item: &malachi_core::snapshot::LogSnap) -> pb::LogView {
    pb::LogView {
        id: item.id,
        unix_ms: item.unix_ms,
        level: item.level.clone(),
        message: item.message.clone(),
    }
}

fn delay_to_pb(item: &malachi_core::snapshot::DelaySnap) -> pb::DelaySample {
    pb::DelaySample {
        name: item.name.clone(),
        delay_ms: item.delay_ms,
        ok: item.ok,
        error: item.error.clone(),
    }
}
