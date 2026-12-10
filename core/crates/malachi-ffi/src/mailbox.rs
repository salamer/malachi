use std::collections::VecDeque;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use parking_lot::Mutex;
use prost::Message;
use tokio::sync::mpsc;

use crate::{Command, MAX_BATCH, MAX_PENDING, PB_MAX_BYTES, Status, commands, pb};

const EVENT_CAPACITY: usize = 256;
const BATCH_BUDGET: usize = 384 * 1024;
const BYTE_BUDGET: usize = 24 * 1024 * 1024;
const NORMAL_REPLY_BUDGET: usize = 512 * 1024;

pub struct Mailbox {
    wake: WakePipe,
    inner: Mutex<Queue>,
}

struct Queue {
    closing: bool,
    last_id: u64,
    pending: usize,
    input_bytes: usize,
    reserved_output: usize,
    replies: VecDeque<(pb::Reply, usize)>,
    events: VecDeque<pb::Event>,
    traffic: Option<pb::Traffic>,
    dropped: u64,
    sequence: u64,
    filter: pb::EventFilter,
}

impl Default for Queue {
    fn default() -> Self {
        Self {
            closing: false,
            last_id: 0,
            pending: 0,
            input_bytes: 0,
            reserved_output: 0,
            replies: VecDeque::new(),
            events: VecDeque::new(),
            traffic: None,
            dropped: 0,
            sequence: 0,
            filter: pb::EventFilter {
                traffic: true,
                connections: true,
                logs: true,
                delays: true,
            },
        }
    }
}

impl Queue {
    fn ready(&self) -> bool {
        !self.replies.is_empty()
            || !self.events.is_empty()
            || self.traffic.is_some()
            || self.dropped != 0
    }
}

impl Mailbox {
    pub fn new() -> io::Result<(Self, OwnedFd)> {
        let (wake, reader) = WakePipe::new()?;
        Ok((
            Self {
                wake,
                inner: Mutex::default(),
            },
            reader,
        ))
    }

    pub fn admit(
        &self,
        tx: &mpsc::Sender<Command>,
        request: pb::ClientMessage,
        input: usize,
    ) -> Status {
        let id = request.request_id;
        let output = match request.body {
            Some(pb::client_message::Body::FetchSubscription(_))
            | Some(pb::client_message::Body::Inspect(_)) => PB_MAX_BYTES,
            _ => NORMAL_REPLY_BUDGET,
        };
        let mut queue = self.inner.lock();
        if queue.closing {
            return Status::BadHandle;
        }
        if id == 0 || id <= queue.last_id {
            return Status::BadRequestId;
        }
        if queue.pending == MAX_PENDING
            || queue.input_bytes + input > BYTE_BUDGET
            || queue.reserved_output + output > BYTE_BUDGET
        {
            return Status::Busy;
        }
        match tx.try_send(Command {
            request,
            input,
            output,
        }) {
            Ok(()) => {
                queue.last_id = id;
                queue.pending += 1;
                queue.input_bytes += input;
                queue.reserved_output += output;
                Status::Ok
            }
            Err(mpsc::error::TrySendError::Full(_)) => Status::Busy,
            Err(mpsc::error::TrySendError::Closed(_)) => Status::BadHandle,
        }
    }

    pub fn reply(&self, mut reply: pb::Reply, input: usize, output: usize) {
        if reply.encoded_len() > output {
            reply = commands::failed(
                reply.request_id,
                reply.generation,
                pb::failure::Code::TooLarge,
                "应答超过大小限制，请缩小查询范围",
            );
        }
        let mut queue = self.inner.lock();
        let ready = queue.ready();
        queue.input_bytes -= input;
        queue.replies.push_back((reply, output));
        if !ready {
            self.wake.signal();
        }
    }

    pub fn event(&self, generation: u64, body: pb::event::Body) {
        use pb::event::Body;
        let mut queue = self.inner.lock();
        let enabled = match &body {
            Body::State(_) | Body::GroupsChanged(_) => true,
            Body::Connection(_) => queue.filter.connections,
            Body::Log(_) => queue.filter.logs,
            Body::Delay(_) => queue.filter.delays,
        };
        if !enabled {
            return;
        }
        let ready = queue.ready();
        queue.sequence += 1;
        if queue.events.len() == EVENT_CAPACITY {
            queue.events.pop_front();
            queue.dropped = queue.dropped.saturating_add(1);
        }
        let sequence = queue.sequence;
        queue.events.push_back(pb::Event {
            sequence,
            generation,
            body: Some(body),
        });
        if !ready {
            self.wake.signal();
        }
    }

    pub fn traffic(&self, traffic: pb::Traffic) {
        let mut queue = self.inner.lock();
        if !queue.filter.traffic {
            return;
        }
        let ready = queue.ready();
        queue.traffic = Some(traffic);
        if !ready {
            self.wake.signal();
        }
    }

    pub fn lagged(&self, skipped: u64) {
        let mut queue = self.inner.lock();
        let ready = queue.ready();
        queue.sequence = queue.sequence.saturating_add(skipped);
        queue.dropped = queue.dropped.saturating_add(skipped);
        if !ready {
            self.wake.signal();
        }
    }

    pub fn set_filter(&self, filter: pb::EventFilter) {
        self.inner.lock().filter = filter;
    }

    pub fn close(&self) {
        self.inner.lock().closing = true;
    }

    pub fn take(&self) -> Option<pb::PollBatch> {
        let mut queue = self.inner.lock();
        if !queue.ready() {
            return None;
        }
        let mut batch = pb::PollBatch {
            traffic: queue.traffic.take(),
            dropped_events: std::mem::take(&mut queue.dropped),
            ..Default::default()
        };
        let mut bytes = batch.encoded_len();
        let mut count = 0;
        while let Some((next, _)) = queue.replies.front() {
            let cost = next.encoded_len() + 8;
            if count > 0 && bytes + cost > BATCH_BUDGET {
                break;
            }
            let (reply, reserved) = queue.replies.pop_front().expect("front available");
            queue.pending -= 1;
            queue.reserved_output -= reserved;
            bytes += cost;
            count += 1;
            batch.replies.push(reply);
        }
        while count < MAX_BATCH
            && let Some(next) = queue.events.front()
        {
            let cost = next.encoded_len() + 8;
            if count > 0 && bytes + cost > BATCH_BUDGET {
                break;
            }
            let event = queue.events.pop_front().expect("front available");
            batch.events.push(event);
            bytes += cost;
            count += 1;
        }
        if !queue.ready() {
            self.wake.clear();
        }
        Some(batch)
    }
}

struct WakePipe {
    read: OwnedFd,
    write: OwnedFd,
}

impl WakePipe {
    fn new() -> io::Result<(Self, OwnedFd)> {
        let mut fds = [-1, -1];
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // pipe transferred ownership of both descriptors even if a later fcntl fails.
        let read = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let write = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        for fd in [&read, &write] {
            let fd = fd.as_raw_fd();
            let flags = fcntl(fd, libc::F_GETFL, 0)?;
            fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK)?;
            fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC)?;
        }
        let reader =
            unsafe { OwnedFd::from_raw_fd(fcntl(read.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0)?) };
        Ok((Self { read, write }, reader))
    }

    fn signal(&self) {
        let byte = 1u8;
        loop {
            let wrote = unsafe { libc::write(self.write.as_raw_fd(), (&raw const byte).cast(), 1) };
            if wrote >= 0 || io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                break;
            }
        }
    }

    fn clear(&self) {
        let mut bytes = [0u8; 64];
        loop {
            let read = unsafe {
                libc::read(
                    self.read.as_raw_fd(),
                    bytes.as_mut_ptr().cast(),
                    bytes.len(),
                )
            };
            if read == 0
                || read < 0 && io::Error::last_os_error().raw_os_error() != Some(libc::EINTR)
            {
                break;
            }
        }
    }
}

fn fcntl(fd: RawFd, cmd: libc::c_int, arg: libc::c_int) -> io::Result<libc::c_int> {
    loop {
        let result = unsafe { libc::fcntl(fd, cmd, arg) };
        if result >= 0 {
            return Ok(result);
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EINTR) {
            return Err(error);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queue_reports_loss_and_keeps_wakeup_until_empty() {
        let (mailbox, reader) = Mailbox::new().unwrap();
        let mut fd = libc::pollfd {
            fd: reader.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let readable = |fd: &mut libc::pollfd| unsafe { libc::poll(fd, 1, 0) > 0 };
        assert!(!readable(&mut fd));
        for _ in 0..EVENT_CAPACITY + 9 {
            mailbox.event(1, pb::event::Body::GroupsChanged(pb::Empty {}));
        }
        assert!(readable(&mut fd));
        let first = mailbox.take().unwrap();
        assert_eq!(first.dropped_events, 9);
        assert_eq!(first.events[0].sequence, 10);
        assert_eq!(first.events.len(), MAX_BATCH);
        assert!(readable(&mut fd));
        while mailbox.take().is_some() {}
        assert!(!readable(&mut fd));
        mailbox.traffic(pb::Traffic::default());
        assert!(readable(&mut fd));
    }
}
