use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use tokio::sync::broadcast;

use crate::config::LogLevel;
use crate::snapshot::{ConnectionSnap, CoreEvent, LogSnap, TrafficSnap};

const CLOSED_LIMIT: usize = 400;
const LOG_LIMIT: usize = 1000;

#[derive(Default)]
struct Counters {
    up: AtomicU64,
    down: AtomicU64,
}

#[derive(Clone)]
pub struct TrafficHandle {
    local: Arc<Counters>,
    global: Arc<Counters>,
}

impl TrafficHandle {
    pub fn add_upload(&self, n: u64) {
        self.local.up.fetch_add(n, Relaxed);
        self.global.up.fetch_add(n, Relaxed);
    }

    pub fn add_download(&self, n: u64) {
        self.local.down.fetch_add(n, Relaxed);
        self.global.down.fetch_add(n, Relaxed);
    }
}

struct ConnState {
    snap: ConnectionSnap,
    counts: Arc<Counters>,
}

#[derive(Default)]
struct ConnectionTable {
    rows: BTreeMap<u64, ConnState>,
    closed: VecDeque<u64>,
    next_id: u64,
}

#[derive(Default)]
struct RateSample {
    id: u64,
    up: u64,
    down: u64,
}

pub struct Monitor {
    connections: Mutex<ConnectionTable>,
    counts: Arc<Counters>,
    speed: Mutex<RateSample>,
    logs: Mutex<(u64, VecDeque<LogSnap>)>,
    level: Mutex<LogLevel>,
    events: broadcast::Sender<CoreEvent>,
}

impl Monitor {
    pub fn new(events: broadcast::Sender<CoreEvent>) -> Self {
        Self {
            connections: Mutex::default(),
            counts: Arc::default(),
            speed: Mutex::default(),
            logs: Mutex::default(),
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
        let threshold = self.level();
        if level < threshold || level == LogLevel::Silent {
            return;
        }
        let mut history = self.logs.lock();
        history.0 += 1;
        let record = LogSnap {
            id: history.0,
            unix_ms: now_ms(),
            level,
            message: limit_text(message.into(), 1024),
        };
        if history.1.len() == LOG_LIMIT {
            history.1.pop_front();
        }
        history.1.push_back(record.clone());
        let _ = self.events.send(CoreEvent::Log(record));
    }

    pub fn open(&self, mut snap: ConnectionSnap) -> (u64, TrafficHandle) {
        let mut table = self.connections.lock();
        table.next_id += 1;
        let id = table.next_id;
        let local = Arc::<Counters>::default();
        snap.id = id;
        snap.revision = 1;
        snap.start_unix_ms = now_ms();
        table.rows.insert(
            id,
            ConnState {
                snap: snap.clone(),
                counts: local.clone(),
            },
        );
        let _ = self.events.send(CoreEvent::Connection(snap));
        (
            id,
            TrafficHandle {
                local,
                global: self.counts.clone(),
            },
        )
    }

    pub fn reroute(&self, id: u64, chain: Vec<String>) {
        let mut table = self.connections.lock();
        if let Some(state) = table.rows.get_mut(&id)
            && state.snap.chain != chain
        {
            state.snap.leaf = chain.last().cloned().unwrap_or_default();
            state.snap.chain = chain;
            state.snap.revision += 1;
            let _ = self.events.send(CoreEvent::Connection(state.snap.clone()));
        }
    }

    pub fn close(&self, id: u64) {
        let mut table = self.connections.lock();
        if let Some(state) = table.rows.get_mut(&id) {
            if state.snap.end_unix_ms.is_some() {
                return;
            }
            state.snap.end_unix_ms = Some(now_ms());
            state.snap.revision += 1;
            state.snap.upload = state.counts.up.load(Relaxed);
            state.snap.download = state.counts.down.load(Relaxed);
            let _ = self.events.send(CoreEvent::Connection(state.snap.clone()));
            table.closed.push_back(id);
            if table.closed.len() > CLOSED_LIMIT {
                let old = table.closed.pop_front().expect("nonempty history");
                table.rows.remove(&old);
            }
        }
    }

    pub fn traffic(&self) -> TrafficSnap {
        let sample = self.speed.lock();
        TrafficSnap {
            upload_total: self.counts.up.load(Relaxed),
            download_total: self.counts.down.load(Relaxed),
            upload_speed: sample.up,
            download_speed: sample.down,
            rate_sample_id: sample.id,
        }
    }

    pub fn note_speed(&self, up: u64, down: u64) {
        {
            let mut sample = self.speed.lock();
            *sample = RateSample {
                id: sample.id + 1,
                up,
                down,
            };
        }
        let _ = self.events.send(CoreEvent::Traffic(self.traffic()));
    }

    pub fn connections(
        &self,
        before: Option<u64>,
        limit: usize,
        active_only: bool,
    ) -> Vec<ConnectionSnap> {
        self.connections
            .lock()
            .rows
            .range(..before.unwrap_or(u64::MAX))
            .rev()
            .filter(|(_, state)| !active_only || state.snap.end_unix_ms.is_none())
            .take(limit)
            .map(|(_, state)| {
                let mut snap = state.snap.clone();
                snap.upload = state.counts.up.load(Relaxed);
                snap.download = state.counts.down.load(Relaxed);
                snap
            })
            .collect()
    }

    pub fn logs(&self, before: Option<u64>, limit: usize) -> Vec<LogSnap> {
        self.logs
            .lock()
            .1
            .iter()
            .rev()
            .filter(|log| before.is_none_or(|id| log.id < id))
            .take(limit)
            .cloned()
            .collect()
    }
}

pub fn limit_text(mut text: String, max: usize) -> String {
    if text.len() > max {
        text.truncate(text.floor_char_boundary(max));
    }
    text
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}
