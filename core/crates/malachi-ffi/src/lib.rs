use std::os::fd::IntoRawFd;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use malachi_core::Engine;
use parking_lot::Mutex;
use prost::Message;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod commands;
mod mailbox;
mod wire;

pub mod pb {
    include!(concat!(env!("OUT_DIR"), "/malachi.v2.rs"));
}

const ABI_VERSION: u32 = 2;
const PB_MAX_BYTES: usize = malachi_core::config::MAX_PROFILE_BYTES + 512 * 1024;
const MAX_PENDING: usize = 16;
const MAX_BATCH: usize = 64;
const MAX_PAGE: usize = 64;

#[repr(i32)]
#[derive(Clone, Copy, Debug)]
enum Status {
    Ok = 0,
    Batch = 1,
    BadHandle = -1,
    BadArgument = -2,
    Busy = -3,
    BadVersion = -4,
    Io = -5,
    Internal = -6,
    RestorePending = -7,
    BadRequestId = -8,
    TooLarge = -9,
}

struct Command {
    request: pb::ClientMessage,
    input: usize,
    output: usize,
}

struct Session {
    id: u64,
    commands: mpsc::Sender<Command>,
    mailbox: Arc<mailbox::Mailbox>,
    cancel: CancellationToken,
    executor: Mutex<Option<Executor>>,
}

struct Executor {
    runtime: tokio::runtime::Runtime,
    engine: Arc<Engine>,
    worker: tokio::task::JoinHandle<()>,
    events: tokio::task::JoinHandle<()>,
}

enum Slot {
    Empty,
    Transition,
    Open(Arc<Session>),
}

static OPEN: Mutex<Slot> = Mutex::new(Slot::Empty);
static NEXT_HANDLE: AtomicU64 = AtomicU64::new(1);

struct Transition(bool);

impl Drop for Transition {
    fn drop(&mut self) {
        if !self.0 {
            return;
        }
        let mut current = OPEN.lock();
        if matches!(*current, Slot::Transition) {
            *current = Slot::Empty;
        }
    }
}

fn session(id: u64) -> Option<Arc<Session>> {
    match &*OPEN.lock() {
        Slot::Open(session) if session.id == id => Some(session.clone()),
        _ => None,
    }
}

fn boundary(f: impl FnOnce() -> Status) -> i32 {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or(Status::Internal) as i32
}

#[unsafe(no_mangle)]
pub extern "C" fn malachi_abi_version() -> u32 {
    ABI_VERSION
}

/// # Safety
/// The handle and wakeup_fd parameters must be writable, aligned, non-overlapping outputs.
/// When len is nonzero, data_dir must reference that many readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn malachi_open(
    data_dir: *const u8,
    len: usize,
    handle: *mut u64,
    wakeup_fd: *mut i32,
) -> i32 {
    boundary(|| {
        if handle.is_null() || wakeup_fd.is_null() {
            return Status::BadArgument;
        }
        unsafe {
            handle.write(0);
            wakeup_fd.write(-1);
        }
        let path = if len == 0 {
            let Some(home) = std::env::var_os("HOME") else {
                return Status::BadArgument;
            };
            PathBuf::from(home).join("Library/Application Support/Malachi")
        } else {
            if len > 4096 || data_dir.is_null() {
                return Status::BadArgument;
            }
            let Ok(text) =
                std::str::from_utf8(unsafe { std::slice::from_raw_parts(data_dir, len) })
            else {
                return Status::BadArgument;
            };
            if text.contains('\0') {
                return Status::BadArgument;
            }
            let path = PathBuf::from(text);
            if !path.is_absolute() {
                return Status::BadArgument;
            }
            path
        };
        {
            let mut open = OPEN.lock();
            if !matches!(*open, Slot::Empty) {
                return Status::Busy;
            }
            *open = Slot::Transition;
        }
        let mut transition = Transition(true);
        let Ok((mailbox, fd)) = mailbox::Mailbox::new() else {
            return Status::Io;
        };
        let Ok(runtime) = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(std::thread::available_parallelism().map_or(2, |n| n.get().clamp(2, 8)))
            .max_blocking_threads(16)
            .thread_name("malachi")
            .build()
        else {
            return Status::Io;
        };
        let engine = runtime.block_on(Engine::new(path));
        let cancel = CancellationToken::new();
        let (commands, rx) = mpsc::channel(MAX_PENDING);
        let mailbox = Arc::new(mailbox);
        let events = runtime.spawn(wire::events(
            engine.subscribe(),
            mailbox.clone(),
            cancel.clone(),
        ));
        let worker = runtime.spawn(commands::run(
            rx,
            engine.clone(),
            mailbox.clone(),
            cancel.clone(),
        ));
        let id = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
        let executor = Executor {
            runtime,
            engine,
            worker,
            events,
        };
        let session = Arc::new(Session {
            id,
            commands,
            mailbox,
            cancel,
            executor: Mutex::new(Some(executor)),
        });
        transition.0 = false;
        *OPEN.lock() = Slot::Open(session);
        unsafe {
            handle.write(id);
            wakeup_fd.write(fd.into_raw_fd());
        }
        Status::Ok
    })
}

/// # Safety
/// The bytes pointer must reference len readable bytes for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn malachi_submit(handle: u64, bytes: *const u8, len: usize) -> i32 {
    boundary(|| {
        let Some(session) = session(handle) else {
            return Status::BadHandle;
        };
        if len > PB_MAX_BYTES {
            return Status::TooLarge;
        }
        if bytes.is_null() || len == 0 {
            return Status::BadArgument;
        }
        let Ok(request) =
            pb::ClientMessage::decode(unsafe { std::slice::from_raw_parts(bytes, len) })
        else {
            return Status::BadArgument;
        };
        if request.protocol_major != ABI_VERSION {
            return Status::BadVersion;
        }
        session.mailbox.admit(&session.commands, request, len)
    })
}

/// # Safety
/// The bytes and len outputs must be writable, aligned and non-overlapping.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn malachi_poll(handle: u64, bytes: *mut *const u8, len: *mut usize) -> i32 {
    boundary(|| {
        if bytes.is_null() || len.is_null() {
            return Status::BadArgument;
        }
        unsafe {
            bytes.write(std::ptr::null());
            len.write(0);
        }
        let Some(session) = session(handle) else {
            return Status::BadHandle;
        };
        let Some(batch) = session.mailbox.take() else {
            return Status::Ok;
        };
        let owned = batch.encode_to_vec().into_boxed_slice();
        let count = owned.len();
        let ptr = Box::into_raw(owned).cast::<u8>();
        unsafe {
            bytes.write(ptr);
            len.write(count);
        }
        Status::Batch
    })
}

/// # Safety
/// Pass the exact pointer and length returned by a successful poll, once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn malachi_free(bytes: *const u8, len: usize) {
    if !bytes.is_null() && len != 0 {
        unsafe {
            drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(
                bytes.cast_mut(),
                len,
            )));
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn malachi_close(handle: u64) -> i32 {
    boundary(|| {
        let session = {
            let mut open = OPEN.lock();
            let Slot::Open(session) = &*open else {
                return Status::BadHandle;
            };
            if session.id != handle {
                return Status::BadHandle;
            }
            let session = session.clone();
            *open = Slot::Transition;
            session
        };
        let _transition = Transition(true);
        session.mailbox.close();
        session.cancel.cancel();
        let Some(executor) = session.executor.lock().take() else {
            return Status::Internal;
        };
        let Executor {
            runtime,
            engine,
            worker,
            events,
        } = executor;
        let status = runtime.block_on(async {
            let worker = worker.await;
            let _ = events.await;
            if engine.stop().await.is_err() {
                Status::RestorePending
            } else if worker.is_err() {
                Status::Internal
            } else {
                Status::Ok
            }
        });
        runtime.shutdown_timeout(Duration::from_secs(2));
        status
    })
}
