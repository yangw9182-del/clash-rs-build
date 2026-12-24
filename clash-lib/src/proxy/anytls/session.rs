use std::{
    collections::HashMap,
    future::Future,
    io,
    pin::Pin,
    sync::{
        Arc, Mutex, MutexGuard, Weak,
        atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use tokio::{
    io::{
        AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf,
        WriteHalf,
    },
    sync::mpsc,
    task::JoinHandle,
};
use tracing::{debug, warn};

use super::{
    CMD_ALERT, CMD_FIN, CMD_HEART_REQUEST, CMD_HEART_RESPONSE, CMD_PSH,
    CMD_SERVER_SETTINGS, CMD_SETTINGS, CMD_SYN, CMD_SYNACK,
    CMD_UPDATE_PADDING_SCHEME, CMD_WASTE, CLIENT_PADDING_SCHEME_MD5,
    CLIENT_SETTINGS_PREFIX, MAX_FRAME_PAYLOAD, decode_header, encode_header,
    relay_buffer_size,
};
use crate::{
    proxy::{AnyStream, ProxyStream},
    session::Session,
};

/// Outgoing frame queue depth per session. Each slot holds one complete frame
/// (at most ~16 KiB); write backpressure is applied once the writer task
/// falls behind.
const SESSION_QUEUE_CAP: usize = 64;
/// Per-stream inbox depth (frames queued for the stream owner to read).
const STREAM_QUEUE_CAP: usize = 16;

const DEFAULT_IDLE_CHECK_INTERVAL_SECS: u64 = 30;
const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 30;
/// Upper bound on how long a task waits for space in the shared session
/// write queue before giving up (stream error / failed stream open). Prevents
/// a stalled TLS writer from hanging new connections on the pooled session.
pub(super) const SESSION_SEND_TIMEOUT: Duration = Duration::from_secs(10);
/// Cap on detached control-frame sends (FIN / heartbeat replies) waiting for
/// writer-queue space, so a stuck peer cannot accumulate unbounded tasks.
const CONTROL_TASK_BUDGET: usize = 16;
/// Upper bound on reading the remainder of a frame once its first byte has
/// arrived.  A peer that trickles frame bytes could otherwise hold the whole
/// multiplexed session hostage without ever sending a complete frame.
const FRAME_READ_TIMEOUT: Duration = Duration::from_secs(10);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Per-stream terminal state shared between the reader task and the stream.
struct StreamEnd {
    error: Mutex<Option<String>>,
    /// Set once the stream has been accounted as finished (remote FIN, local
    /// drop, or session close) so `active_streams` is decremented exactly once.
    finished: AtomicBool,
}

impl Default for StreamEnd {
    fn default() -> Self {
        Self {
            error: Mutex::new(None),
            finished: AtomicBool::new(false),
        }
    }
}

struct StreamEntry {
    tx: mpsc::Sender<Bytes>,
    end: Arc<StreamEnd>,
}

struct PendingSend {
    fut: Pin<
        Box<
            dyn Future<Output = Result<(), mpsc::error::SendError<Bytes>>>
                + Send
                + Sync,
        >,
    >,
    take: usize,
    fin: bool,
    /// Deadline for the queued send.  Without it a stuck TLS writer leaves
    /// `poll_write`/`poll_shutdown` pending forever.
    sleep: Pin<Box<tokio::time::Sleep>>,
}

/// Cancellation guard for [`MuxSession::open_stream`]: if the future is
/// dropped before the SYN+address frame is queued (or the send fails), remove
/// the stream entry and release its active slot so the session can return to
/// the idle pool instead of leaking a phantom active stream.
struct StreamOpenGuard {
    session: Arc<MuxSession>,
    sid: u32,
    end: Arc<StreamEnd>,
    armed: bool,
}

impl Drop for StreamOpenGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let _ = lock(&self.session.streams).remove(&self.sid);
        if !self.end.finished.swap(true, Ordering::AcqRel) {
            self.session.stream_finished();
        }
    }
}

/// One multiplexed AnyTLS session: a single TLS stream carrying frames for
/// many logical streams.  The reader task demultiplexes PSH/FIN/control
/// frames; the writer task serialises queued frames from all streams.
pub(super) struct MuxSession {
    name: String,
    seq: u64,
    tx: mpsc::Sender<Bytes>,
    streams: Mutex<HashMap<u32, StreamEntry>>,
    next_stream_id: AtomicU32,
    closed: AtomicBool,
    active_streams: AtomicUsize,
    idle_since: Mutex<Option<Instant>>,
    pool: Weak<SessionPool>,
    reader_task: Mutex<Option<JoinHandle<()>>>,
    writer_task: Mutex<Option<JoinHandle<()>>>,
    /// Wakes `writer_loop` when the session is closed so it never stays parked
    /// on `rx.recv()` holding an `Arc<MuxSession>` (and keeps the session alive).
    closed_notify: tokio::sync::Notify,
    /// Bounds detached control-frame sender tasks.
    control_budget: Arc<tokio::sync::Semaphore>,
}

impl MuxSession {
    /// Dial-side session establishment.  Sends the auth header, SETTINGS,
    /// and the first stream's SYN + destination PSH in one write (matching
    /// the single-record handshake the server expects), then starts the
    /// reader/writer tasks.
    pub(super) async fn start(
        name: String,
        pool: Arc<SessionPool>,
        mut stream: AnyStream,
        password_sha256: &[u8; 32],
        sess: &Session,
    ) -> io::Result<MuxStream> {
        const ADDR_BUF_LEN: usize = 260;
        let mut addr_buf = [0u8; ADDR_BUF_LEN];
        let mut addr_slice = &mut addr_buf[..];
        sess.destination.write_buf(&mut addr_slice);
        let addr_len = ADDR_BUF_LEN - addr_slice.len();
        let settings_len =
            CLIENT_SETTINGS_PREFIX.len() + CLIENT_PADDING_SCHEME_MD5.len();
        let mut handshake = BytesMut::with_capacity(
            32 + 2 + (7 + settings_len) + 7 + (7 + addr_len),
        );
        handshake.put_slice(password_sha256);
        handshake.put_u16(0);
        handshake.put_slice(&encode_header(
            CMD_SETTINGS,
            0,
            settings_len as u16,
        ));
        handshake.put_slice(CLIENT_SETTINGS_PREFIX.as_bytes());
        handshake.put_slice(CLIENT_PADDING_SCHEME_MD5.as_bytes());
        handshake.put_slice(&encode_header(CMD_SYN, 1, 0));
        handshake.put_slice(&encode_header(CMD_PSH, 1, addr_len as u16));
        handshake.put_slice(&addr_buf[..addr_len]);

        tokio::time::timeout(SESSION_SEND_TIMEOUT, async {
            stream.write_all(&handshake).await?;
            stream.flush().await
        })
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "anytls handshake write timed out",
            )
        })??;

        let (reader, writer) = tokio::io::split(stream);
        let seq = pool.next_seq();
        let (tx, w_rx) = mpsc::channel::<Bytes>(SESSION_QUEUE_CAP);
        let session = Arc::new(Self {
            name,
            seq,
            tx,
            streams: Mutex::new(HashMap::new()),
            next_stream_id: AtomicU32::new(1),
            closed: AtomicBool::new(false),
            active_streams: AtomicUsize::new(1),
            idle_since: Mutex::new(None),
            pool: Arc::downgrade(&pool),
            reader_task: Mutex::new(None),
            writer_task: Mutex::new(None),
            closed_notify: tokio::sync::Notify::new(),
            control_budget: Arc::new(tokio::sync::Semaphore::new(
                CONTROL_TASK_BUDGET,
            )),
        });

        let (stx, srx) = mpsc::channel::<Bytes>(STREAM_QUEUE_CAP);
        let end = Arc::new(StreamEnd::default());
        lock(&session.streams).insert(
            1,
            StreamEntry {
                tx: stx,
                end: Arc::clone(&end),
            },
        );
        pool.register(Arc::downgrade(&session));

        // Spawn and record the writer first: `close()` may run as soon as the
        // reader task starts (e.g. immediate EOF), and it must be able to see
        // and abort the writer task.  If the session closes during startup,
        // abort whatever we spawned and fail instead of handing out a stream
        // on a dead session.
        let writer_session = Arc::clone(&session);
        let writer_handle = tokio::spawn(async move {
            writer_session.writer_loop(writer, w_rx).await;
        });
        *lock(&session.writer_task) = Some(writer_handle);
        if session.is_closed() {
            if let Some(h) = lock(&session.writer_task).take() {
                h.abort();
            }
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "anytls session closed",
            ));
        }

        let reader_session = Arc::clone(&session);
        let reader_handle = tokio::spawn(async move {
            reader_session.reader_loop(reader).await;
        });
        *lock(&session.reader_task) = Some(reader_handle);
        if session.is_closed() {
            if let Some(h) = lock(&session.reader_task).take() {
                h.abort();
            }
            if let Some(h) = lock(&session.writer_task).take() {
                h.abort();
            }
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "anytls session closed",
            ));
        }

        Ok(MuxStream::new(session, 1, srx, end))
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    fn idle_since(&self) -> Option<Instant> {
        *lock(&self.idle_since)
    }

    fn clear_idle(&self) {
        *lock(&self.idle_since) = None;
    }

    fn touch_idle(&self) {
        *lock(&self.idle_since) = Some(Instant::now());
    }

    /// Opens a new logical stream on an existing (idle) session.
    pub(super) async fn open_stream(
        self: &Arc<Self>,
        sess: &Session,
    ) -> io::Result<MuxStream> {
        if self.is_closed() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "anytls session closed",
            ));
        }
        let sid = self.next_stream_id.fetch_add(1, Ordering::AcqRel) + 1;
        let mut addr = BytesMut::new();
        sess.destination.write_buf(&mut addr);
        let mut frames = BytesMut::with_capacity(14 + addr.len());
        frames.put_slice(&encode_header(CMD_SYN, sid, 0));
        frames.put_slice(&encode_header(
            CMD_PSH,
            sid,
            addr.len() as u16,
        ));
        frames.put_slice(&addr);

        let (stx, srx) = mpsc::channel::<Bytes>(STREAM_QUEUE_CAP);
        let end = Arc::new(StreamEnd::default());
        {
            let mut g = lock(&self.streams);
            if self.is_closed() {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "anytls session closed",
                ));
            }
            g.insert(
                sid,
                StreamEntry {
                    tx: stx,
                    end: Arc::clone(&end),
                },
            );
            // Increment under the same lock `close()` drains under, so a
            // concurrent close() cannot store `active_streams = 0` before this
            // increment and leave the counter stuck at 1.
            self.active_streams.fetch_add(1, Ordering::AcqRel);
        }
        self.clear_idle();
        let mut guard = StreamOpenGuard {
            session: Arc::clone(self),
            sid,
            end: Arc::clone(&end),
            armed: true,
        };

        if tokio::time::timeout(SESSION_SEND_TIMEOUT, self.tx.send(frames.freeze()))
            .await
            .is_err()
        {
            // Timeout or closed channel.  The shared writer is stalled/dead,
            // so close the whole session: leaving it open would hand the same
            // stuck session back to the idle pool (prev active == 1) and the
            // next pooled open would retry the same broken session forever.
            // `close` drains the stream and marks `end.finished`, so the
            // guard's drop will not mark the closed session idle.
            self.close(Some("anytls session send failed or timed out"));
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "anytls session send failed or timed out",
            ));
        }
        guard.armed = false;
        Ok(MuxStream::new(Arc::clone(self), sid, srx, end))
    }

    fn stream_finished(self: &Arc<Self>) {
        if self.is_closed() {
            return;
        }
        let Ok(prev) = self.active_streams.try_update(
            Ordering::AcqRel,
            Ordering::Acquire,
            |n| n.checked_sub(1),
        ) else {
            return;
        };
        if prev == 1
            && !self.is_closed()
            && let Some(pool) = self.pool.upgrade()
        {
            pool.ensure_cleanup();
            pool.mark_idle(Arc::clone(self));
        }
    }

    /// Remote FIN: drop the stream's inbox sender so the owning MuxStream sees
    /// EOF.  The active slot is intentionally NOT released here: the local
    /// write half may still be uploading, so the session must stay active
    /// until the MuxStream itself is dropped (or the session closes).
    fn finish_remote(self: &Arc<Self>, sid: u32) {
        let _ = lock(&self.streams).remove(&sid);
    }

    fn fail_stream(self: &Arc<Self>, sid: u32, msg: String) {
        // Removing the entry drops the inbox sender (the stream sees EOF once
        // buffered frames drain) and records the error for its next read.  The
        // active slot is released by drop_local / close, never here.
        let entry = lock(&self.streams).remove(&sid);
        if let Some(e) = entry {
            *lock(&e.end.error) = Some(msg);
        }
    }

    /// Local drop: the stream will never read again, so remove its entry right
    /// away (later remote frames for this sid are ignored) and optionally
    /// notify the peer with FIN.
    fn drop_local(
        self: &Arc<Self>,
        sid: u32,
        end: &Arc<StreamEnd>,
        send_fin: bool,
    ) {
        let _ = lock(&self.streams).remove(&sid);
        // Release the active slot even when the remote FIN already removed the
        // entry (that path no longer decrements it).
        if !end.finished.swap(true, Ordering::AcqRel) {
            self.stream_finished();
        }
        if send_fin {
            self.enqueue_fin(sid);
        }
    }

    /// Try to queue a control frame without blocking the caller.  When the
    /// writer queue is full, a detached task is spawned only if the session's
    /// control-task budget has a free slot.  Returns false when the frame was
    /// dropped (queue closed, or budget exhausted).
    fn try_send_control(&self, frame: Bytes) -> bool {
        if self.is_closed() {
            return false;
        }
        match self.tx.try_send(frame) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Closed(_)) => false,
            Err(mpsc::error::TrySendError::Full(frame)) => {
                let Ok(permit) = Arc::clone(&self.control_budget)
                    .try_acquire_owned()
                else {
                    return false;
                };
                let Ok(handle) = tokio::runtime::Handle::try_current() else {
                    return false;
                };
                let tx = self.tx.clone();
                handle.spawn(async move {
                    let _permit = permit;
                    let _ = tokio::time::timeout(
                        SESSION_SEND_TIMEOUT,
                        tx.send(frame),
                    )
                    .await;
                });
                true
            }
        }
    }

    fn enqueue_fin(&self, sid: u32) {
        let frame = Bytes::copy_from_slice(&encode_header(CMD_FIN, sid, 0));
        if !self.try_send_control(frame) && !self.is_closed() {
            // The writer queue has been full long enough to exhaust the
            // control budget; the peer is effectively stalled, close so all
            // streams fail fast instead of accumulating pending FIN tasks.
            self.close(Some("anytls control send budget exhausted"));
        }
    }

    /// Called by the pool owner when an idle session could not open a new
    /// stream; closes it so it is never retried.
    pub(super) fn close_from_pool(&self) {
        self.close(Some("anytls idle session open failed"));
    }

    /// Close the session: wake all streams with an optional error, abort both
    /// tasks, and remove the session from the pool.
    fn close(&self, err: Option<&str>) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        {
            let mut g = lock(&self.streams);
            for e in g.drain().map(|(_, e)| e) {
                if let Some(msg) = err {
                    *lock(&e.end.error) = Some(msg.to_owned());
                }
                let _ = e.end.finished.swap(true, Ordering::AcqRel);
            }
        }
        self.active_streams.store(0, Ordering::Release);
        // Wake the writer loop (stored permit covers a close that happened
        // before it parked in `notified()`), then abort the tasks as well.
        self.closed_notify.notify_one();
        if let Some(h) = lock(&self.writer_task).take() {
            h.abort();
        }
        if let Some(h) = lock(&self.reader_task).take() {
            h.abort();
        }
        if let Some(pool) = self.pool.upgrade() {
            pool.remove(self.seq);
        }
    }

    async fn reader_loop(self: Arc<Self>, mut reader: ReadHalf<AnyStream>) {
        loop {
            let mut hdr = [0u8; 7];
            // An idle session may stay silent indefinitely, so only the wait
            // for the first byte is unbounded.  Once a frame has started, the
            // rest of the header and payload must arrive within
            // `FRAME_READ_TIMEOUT`, otherwise one slow/trickling peer stalls
            // every multiplexed stream behind it.
            match reader.read(&mut hdr[..1]).await {
                Ok(0) => {
                    self.close(None);
                    break;
                }
                Ok(_) => {}
                Err(err) => {
                    self.close(Some(&format!("anytls session read: {err}")));
                    break;
                }
            }
            match tokio::time::timeout(
                FRAME_READ_TIMEOUT,
                reader.read_exact(&mut hdr[1..]),
            )
            .await
            {
                Ok(Ok(_)) => {}
                Ok(Err(err)) => {
                    if err.kind() == io::ErrorKind::UnexpectedEof {
                        self.close(None);
                    } else {
                        self.close(Some(&format!(
                            "anytls session read: {err}"
                        )));
                    }
                    break;
                }
                Err(_) => {
                    self.close(Some("anytls session read timed out"));
                    break;
                }
            }
            let (cmd, sid, len) = decode_header(&hdr);
            let payload = if len == 0 {
                Bytes::new()
            } else {
                let mut buf = vec![0u8; len as usize];
                match tokio::time::timeout(
                    FRAME_READ_TIMEOUT,
                    reader.read_exact(&mut buf[..]),
                )
                .await
                {
                    Ok(Ok(_)) => {}
                    Ok(Err(err)) => {
                        if err.kind() == io::ErrorKind::UnexpectedEof {
                            self.close(None);
                        } else {
                            self.close(Some(&format!(
                                "anytls session read: {err}"
                            )));
                        }
                        break;
                    }
                    Err(_) => {
                        self.close(Some("anytls session read timed out"));
                        break;
                    }
                }
                Bytes::from(buf)
            };
            match cmd {
                CMD_PSH => {
                    let tx = lock(&self.streams).get(&sid).map(|e| e.tx.clone());
                    if let Some(tx) = tx {
                        // Fast path: hand the frame straight to the stream's
                        // inbox when it has room.  This keeps the shared
                        // reader loop from parking on a slow consumer.
                        if let Err(mpsc::error::TrySendError::Full(_)) =
                            tx.try_send(payload)
                        {
                            // Slow consumer: never await on the shared reader
                            // (that would head-of-line block every other
                            // multiplexed stream).  Fail just this stream.
                            self.fail_stream(
                                sid,
                                "anytls stream backpressure timeout"
                                    .to_string(),
                            );
                        }
                    }
                }
                CMD_FIN => {
                    self.finish_remote(sid);
                }
                CMD_ALERT => {
                    let msg = String::from_utf8_lossy(&payload);
                    warn!("anytls {} alert: {}", self.name, msg);
                    self.close(Some(&format!("anytls alert: {msg}")));
                    break;
                }
                CMD_SYNACK => {
                    if !payload.is_empty() {
                        let msg = String::from_utf8_lossy(&payload).into_owned();
                        debug!(
                            "anytls {} synack error sid {}: {}",
                            self.name, sid, msg
                        );
                        self.fail_stream(
                            sid,
                            format!("anytls synack: {msg}"),
                        );
                    }
                }
                CMD_SERVER_SETTINGS => {
                    let s = String::from_utf8_lossy(&payload);
                    debug!(
                        "anytls {} server settings: {}",
                        self.name,
                        s.replace('\n', " ")
                    );
                }
                CMD_SETTINGS => {
                    debug!(
                        "anytls {} server sent settings ({} bytes)",
                        self.name,
                        payload.len()
                    );
                }
                CMD_UPDATE_PADDING_SCHEME => {
                    debug!(
                        "anytls {} update padding scheme ({} bytes ignored)",
                        self.name,
                        payload.len()
                    );
                }
                CMD_HEART_REQUEST => {
                    let frame = Bytes::copy_from_slice(&encode_header(
                        CMD_HEART_RESPONSE,
                        sid,
                        0,
                    ));
                    // Never block the reader on a full writer queue.  A reply
                    // is best-effort: when the control budget is exhausted it
                    // is dropped rather than spawning an unbounded task.
                    let _ = self.try_send_control(frame);
                }
                CMD_WASTE => {}
                _ => {
                    debug!(
                        "anytls {} ignore cmd {} sid {} len {}",
                        self.name,
                        cmd,
                        sid,
                        payload.len()
                    );
                }
            }
        }
    }

    async fn writer_loop(
        self: Arc<Self>,
        mut writer: WriteHalf<AnyStream>,
        mut rx: mpsc::Receiver<Bytes>,
    ) {
        loop {
            if self.is_closed() {
                break;
            }
            let frame = tokio::select! {
                biased;
                _ = self.closed_notify.notified() => break,
                frame = rx.recv() => match frame {
                    Some(frame) => frame,
                    None => break,
                },
            };
            if let Err(err) = writer.write_all(&frame).await {
                self.close(Some(&format!("anytls session write: {err}")));
                break;
            }
            if let Err(err) = writer.flush().await {
                self.close(Some(&format!("anytls session flush: {err}")));
                break;
            }
        }
    }
}

/// A single logical stream multiplexed on a [`MuxSession`].
pub(super) struct MuxStream {
    session: Arc<MuxSession>,
    sid: u32,
    rx: mpsc::Receiver<Bytes>,
    end: Arc<StreamEnd>,
    pending: Option<PendingSend>,
    leftover: Bytes,
    fin_sent: bool,
    shutdown_done: bool,
}

impl MuxStream {
    fn new(
        session: Arc<MuxSession>,
        sid: u32,
        rx: mpsc::Receiver<Bytes>,
        end: Arc<StreamEnd>,
    ) -> Self {
        Self {
            session,
            sid,
            rx,
            end,
            pending: None,
            leftover: Bytes::new(),
            fin_sent: false,
            shutdown_done: false,
        }
    }

    fn poll_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(p) = self.pending.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        match p.fut.as_mut().poll(cx) {
            Poll::Ready(Ok(())) => {
                self.pending = None;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(_)) => {
                self.pending = None;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "anytls session closed",
                )))
            }
            Poll::Pending => {
                if p.sleep.as_mut().poll(cx).is_ready() {
                    let msg = "anytls stream send timed out";
                    self.pending = None;
                    // The shared writer is stuck; close the session so its
                    // other streams fail promptly instead of hanging too.
                    self.session.close(Some(msg));
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        msg,
                    )));
                }
                Poll::Pending
            }
        }
    }
}

impl AsyncRead for MuxStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let start = buf.filled().len();
        loop {
            if !this.leftover.is_empty() {
                let n = buf.remaining().min(this.leftover.len());
                buf.put_slice(&this.leftover[..n]);
                this.leftover.advance(n);
                if buf.remaining() == 0 {
                    return Poll::Ready(Ok(()));
                }
            }
            match this.rx.poll_recv(cx) {
                Poll::Pending => {
                    return if buf.filled().len() > start {
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Pending
                    };
                }
                Poll::Ready(Some(bytes)) => {
                    if bytes.is_empty() {
                        continue;
                    }
                    this.leftover = bytes;
                }
                Poll::Ready(None) => {
                    if buf.filled().len() > start {
                        return Poll::Ready(Ok(()));
                    }
                    if let Some(err) = lock(&this.end.error).take() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::ConnectionReset,
                            err,
                        )));
                    }
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl AsyncWrite for MuxStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        if this.fin_sent || this.shutdown_done {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "anytls stream is shut down",
            )));
        }
        if let Some(p) = this.pending.as_ref() {
            let take = p.take;
            let fin = p.fin;
            match this.poll_pending(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(())) => {
                    if fin {
                        // The pending frame was a FIN from a previous
                        // `poll_shutdown`; the write half is now closed.
                        this.fin_sent = true;
                        this.shutdown_done = true;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "anytls stream is shut down",
                        )));
                    }
                    if buf.len() < take {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "anytls pending write buffer is shorter than the queued frame",
                        )));
                    }
                    return Poll::Ready(Ok(take));
                }
            }
        }
        let max_payload = relay_buffer_size().clamp(1, MAX_FRAME_PAYLOAD);
        let take = buf.len().min(max_payload);
        let mut frame = BytesMut::with_capacity(7 + take);
        frame.put_slice(&encode_header(CMD_PSH, this.sid, take as u16));
        frame.put_slice(&buf[..take]);
        let mut frame = Some(frame.freeze());
        let tx = this.session.tx.clone();
        let mut closed = false;
        {
            match tx.try_reserve() {
                Ok(permit) => {
                    permit.send(frame.take().unwrap());
                }
                Err(mpsc::error::TrySendError::Full(())) => {}
                Err(mpsc::error::TrySendError::Closed(())) => closed = true,
            }
        }
        if frame.is_none() {
            return Poll::Ready(Ok(take));
        }
        if closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "anytls session closed",
            )));
        }
        let frame = frame.unwrap();
        let fut = Box::pin(async move { tx.send(frame).await.map(|_| ()) });
        this.pending = Some(PendingSend {
            fut,
            take,
            fin: false,
            sleep: Box::pin(tokio::time::sleep(SESSION_SEND_TIMEOUT)),
        });
        match this.poll_pending(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => Poll::Ready(Ok(take)),
        }
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(p) = this.pending.as_ref() {
            let fin = p.fin;
            match this.poll_pending(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(())) => {
                    if fin {
                        this.fin_sent = true;
                        this.shutdown_done = true;
                    }
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.shutdown_done {
            return Poll::Ready(Ok(()));
        }
        if let Some(p) = this.pending.as_ref() {
            let fin = p.fin;
            match this.poll_pending(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(())) => {}
            }
            if fin {
                this.fin_sent = true;
                this.shutdown_done = true;
                return Poll::Ready(Ok(()));
            }
        }
        if this.fin_sent {
            this.shutdown_done = true;
            return Poll::Ready(Ok(()));
        }
        // Send FIN, keep the TLS session and this stream's read half open so
        // late remote data can still be delivered until the peer's FIN/EOF.
        let mut frame = Some(Bytes::copy_from_slice(&encode_header(
            CMD_FIN, this.sid, 0,
        )));
        let tx = this.session.tx.clone();
        let mut closed = false;
        {
            match tx.try_reserve() {
                Ok(permit) => {
                    permit.send(frame.take().unwrap());
                }
                Err(mpsc::error::TrySendError::Full(())) => {}
                Err(mpsc::error::TrySendError::Closed(())) => closed = true,
            }
        }
        if frame.is_none() {
            this.fin_sent = true;
            this.shutdown_done = true;
            return Poll::Ready(Ok(()));
        }
        if closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "anytls session closed",
            )));
        }
        let frame = frame.unwrap();
        let fut = Box::pin(async move { tx.send(frame).await.map(|_| ()) });
        this.pending = Some(PendingSend {
            fut,
            take: 0,
            fin: true,
            sleep: Box::pin(tokio::time::sleep(SESSION_SEND_TIMEOUT)),
        });
        // Do not set `fin_sent` until the pending send actually completes, so
        // dropping the stream while it is pending still sends FIN via Drop.
        match this.poll_pending(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => {
                this.fin_sent = true;
                this.shutdown_done = true;
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl Drop for MuxStream {
    fn drop(&mut self) {
        self.session.drop_local(
            self.sid,
            &self.end,
            !self.fin_sent,
        );
    }
}

impl ProxyStream for MuxStream {}

struct PoolInner {
    /// Idle sessions sorted by descending sequence number (newest first).
    idle: Vec<Arc<MuxSession>>,
    sessions: Vec<Weak<MuxSession>>,
    next_seq: u64,
}

/// Idle-session pool per AnyTLS handler.  Reuses the newest healthy idle
/// session when opening a stream; otherwise the caller dials a new session.
pub(super) struct SessionPool {
    inner: Mutex<PoolInner>,
    idle_timeout: Duration,
    min_idle: usize,
    check_interval: Duration,
    /// Set once the background cleanup task has been spawned.  If the pool is
    /// created before the tokio runtime exists, `register` retries the spawn
    /// when the first session starts.
    cleanup_started: AtomicBool,
}

fn effective_secs(v: Option<u64>, default: u64) -> u64 {
    match v {
        Some(0) | None => default,
        Some(v) => v,
    }
}

impl SessionPool {
    pub(super) fn new(
        check_interval: Option<u64>,
        idle_timeout: Option<u64>,
        min_idle: Option<u64>,
    ) -> Arc<Self> {
        let check = Duration::from_secs(effective_secs(
            check_interval,
            DEFAULT_IDLE_CHECK_INTERVAL_SECS,
        ));
        let timeout = Duration::from_secs(effective_secs(
            idle_timeout,
            DEFAULT_IDLE_TIMEOUT_SECS,
        ));
        let pool = Arc::new(Self {
            inner: Mutex::new(PoolInner {
                idle: Vec::new(),
                sessions: Vec::new(),
                next_seq: 0,
            }),
            idle_timeout: timeout,
            min_idle: min_idle.unwrap_or(0).min(usize::MAX as u64) as usize,
            check_interval: check,
            cleanup_started: AtomicBool::new(false),
        });
        pool.ensure_cleanup();
        pool
    }

    /// Spawn the periodic idle-session cleanup task exactly once, retrying if
    /// called outside a tokio runtime.
    fn ensure_cleanup(self: &Arc<Self>) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        if self.cleanup_started.swap(true, Ordering::AcqRel) {
            return;
        }
        let weak = Arc::downgrade(self);
        let interval = self.check_interval;
        handle.spawn(async move {
            loop {
                tokio::time::sleep(interval).await;
                let Some(pool) = weak.upgrade() else {
                    break;
                };
                pool.cleanup();
            }
        });
    }

    fn next_seq(&self) -> u64 {
        let mut g = lock(&self.inner);
        g.next_seq += 1;
        g.next_seq
    }

    fn register(self: &Arc<Self>, weak: Weak<MuxSession>) {
        {
            let mut g = lock(&self.inner);
            g.sessions.retain(|w| w.upgrade().is_some());
            g.sessions.push(weak);
        }
        self.ensure_cleanup();
    }

    fn remove(&self, seq: u64) {
        let mut g = lock(&self.inner);
        g.idle.retain(|s| s.seq != seq);
        g.sessions.retain(|w| match w.upgrade() {
            Some(s) => s.seq != seq,
            None => false,
        });
    }

    /// Picks the newest non-closed idle session, or None.
    pub(super) fn take_idle(&self) -> Option<Arc<MuxSession>> {
        let mut g = lock(&self.inner);
        while !g.idle.is_empty() {
            let s = g.idle.remove(0);
            if !s.is_closed() {
                s.clear_idle();
                return Some(s);
            }
        }
        None
    }

    fn mark_idle(&self, session: Arc<MuxSession>) {
        if session.is_closed() {
            return;
        }
        let mut g = lock(&self.inner);
        session.touch_idle();
        if g.idle.iter().any(|s| s.seq == session.seq) {
            return;
        }
        g.idle.push(session);
        g.idle.sort_by_key(|s| std::cmp::Reverse(s.seq));
    }

    fn cleanup(&self) {
        let mut to_close = Vec::new();
        {
            let mut g = lock(&self.inner);
            let now = Instant::now();
            let total = g.idle.len();
            let mut kept = Vec::with_capacity(total);
            for (i, session) in g.idle.drain(..).enumerate() {
                let expired = session
                    .idle_since()
                    .map(|t| now.duration_since(t) > self.idle_timeout)
                    .unwrap_or(false);
                // The first `min_idle` newest sessions are always kept and
                // have their idle timer refreshed.
                let protected = i < self.min_idle;
                if session.is_closed() || (expired && !protected) {
                    to_close.push(session);
                } else {
                    if expired {
                        session.touch_idle();
                    }
                    kept.push(session);
                }
            }
            g.idle = kept;
            g.sessions.retain(|w| w.upgrade().is_some());
        }
        for s in to_close {
            s.close(Some("anytls idle session timeout"));
        }
    }
}

impl Drop for SessionPool {
    fn drop(&mut self) {
        let (idle, sessions) = {
            let mut g = lock(&self.inner);
            (
                std::mem::take(&mut g.idle),
                std::mem::take(&mut g.sessions),
            )
        };
        for s in idle {
            s.close(None);
        }
        for w in sessions {
            if let Some(s) = w.upgrade() {
                s.close(None);
            }
        }
    }
}
