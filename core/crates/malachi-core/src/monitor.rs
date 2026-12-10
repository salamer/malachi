use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use tokio::sync::broadcast;

use crate::config::LogLevel;
use crate::snapshot::{ConnectionSnap, CoreEvent, LogSnap, TrafficSnap};

struct ConnState {
    snap: ConnectionSnap,
    upload: Arc<AtomicU64>,
    download: Arc<AtomicU64>,
}

pub struct TrafficHandle {
    pub upload: Arc<AtomicU64>,
    pub download: Arc<AtomicU64>,
    pub(crate) global_up: Arc<AtomicU64>,
    pub(crate) global_down: Arc<AtomicU64>,
}

impl TrafficHandle {
    pub fn add_upload(&self, n: u64) {
        self.upload.fetch_add(n, Ordering::Relaxed);
        self.global_up.fetch_add(n, Ordering::Relaxed);
    }

    pub fn add_download(&self, n: u64) {
        self.download.fetch_add(n, Ordering::Relaxed);
        self.global_down.fetch_add(n, Ordering::Relaxed);
    }
}

pub struct Monitor {
    conns: Mutex<HashMap<u64, ConnState>>,
    closed_order: Mutex<VecDeque<u64>>,
    next_id: AtomicU64,
    upload: Arc<AtomicU64>,
    download: Arc<AtomicU64>,
    upload_speed: AtomicU64,
    download_speed: AtomicU64,
    logs: Mutex<VecDeque<LogSnap>>,
    next_log: AtomicU64,
    level: Mutex<LogLevel>,
    events: broadcast::Sender<CoreEvent>,
}

impl Monitor {
    pub fn new(events: broadcast::Sender<CoreEvent>) -> Self {
        Self {
            conns: Mutex::new(HashMap::new()),
            closed_order: Mutex::new(VecDeque::new()),
            next_id: AtomicU64::new(1),
            upload: Arc::new(AtomicU64::new(0)),
            download: Arc::new(AtomicU64::new(0)),
            upload_speed: AtomicU64::new(0),
            download_speed: AtomicU64::new(0),
            logs: Mutex::new(VecDeque::new()),
            next_log: AtomicU64::new(1),
            level: Mutex::new(LogLevel::Info),
            events,
        }
    }

    pub fn set_level(&self, level: LogLevel) {
        *self.level.lock() = level;
    }

    pub fn level(&self) -> LogLevel {
        *self.level.lock()
    }

    pub fn log(&self, level: LogLevel, message: impl Into<String>) {
        if level < self.level() || self.level() == LogLevel::Silent || level == LogLevel::Silent {
            return;
        }
        let record = LogSnap {
            id: self.next_log.fetch_add(1, Ordering::Relaxed),
            unix_ms: now_ms(),
            level: level.as_str().to_string(),
            message: message.into(),
        };
        {
            let mut logs = self.logs.lock();
            logs.push_back(record.clone());
            while logs.len() > 1000 {
                logs.pop_front();
            }
        }
        let _ = self.events.send(CoreEvent::Log(record));
    }

    pub fn open(&self, mut snap: ConnectionSnap) -> (u64, TrafficHandle) {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let upload = Arc::new(AtomicU64::new(0));
        let download = Arc::new(AtomicU64::new(0));
        snap.id = id;
        snap.active = true;
        snap.start_unix_ms = now_ms();
        snap.end_unix_ms = 0;
        let view = snap.clone();
        self.conns.lock().insert(
            id,
            ConnState {
                snap,
                upload: upload.clone(),
                download: download.clone(),
            },
        );
        let _ = self.events.send(CoreEvent::Connection(view));
        (
            id,
            TrafficHandle {
                upload,
                download,
                global_up: self.upload.clone(),
                global_down: self.download.clone(),
            },
        )
    }

    pub fn close(&self, id: u64) {
        let mut view = None;
        if let Some(state) = self.conns.lock().get_mut(&id) {
            if state.snap.active {
                state.snap.active = false;
                state.snap.end_unix_ms = now_ms();
                state.snap.upload = state.upload.load(Ordering::Relaxed);
                state.snap.download = state.download.load(Ordering::Relaxed);
                view = Some(state.snap.clone());
            }
        }
        if let Some(view) = view {
            let mut order = self.closed_order.lock();
            order.push_back(id);
            while order.len() > 400 {
                if let Some(old) = order.pop_front() {
                    self.conns.lock().remove(&old);
                }
            }
            let _ = self.events.send(CoreEvent::Connection(view));
        }
    }

    pub fn traffic(&self) -> TrafficSnap {
        TrafficSnap {
            upload_total: self.upload.load(Ordering::Relaxed),
            download_total: self.download.load(Ordering::Relaxed),
            upload_speed: self.upload_speed.load(Ordering::Relaxed),
            download_speed: self.download_speed.load(Ordering::Relaxed),
        }
    }

    pub fn note_speed(&self, upload_speed: u64, download_speed: u64) {
        self.upload_speed.store(upload_speed, Ordering::Relaxed);
        self.download_speed.store(download_speed, Ordering::Relaxed);
    }

    pub fn connections(&self) -> Vec<ConnectionSnap> {
        let mut active = Vec::new();
        let mut closed = Vec::new();
        for state in self.conns.lock().values() {
            let mut snap = state.snap.clone();
            snap.upload = state.upload.load(Ordering::Relaxed);
            snap.download = state.download.load(Ordering::Relaxed);
            if snap.active {
                active.push(snap);
            } else {
                closed.push(snap);
            }
        }
        active.sort_by_key(|item| std::cmp::Reverse(item.id));
        closed.sort_by_key(|item| std::cmp::Reverse(item.id));
        active.extend(closed);
        active
    }

    pub fn logs(&self) -> Vec<LogSnap> {
        self.logs.lock().iter().cloned().collect()
    }

    pub fn totals(&self) -> (u64, u64) {
        (
            self.upload.load(Ordering::Relaxed),
            self.download.load(Ordering::Relaxed),
        )
    }
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|item| item.as_millis() as i64)
        .unwrap_or(0)
}
