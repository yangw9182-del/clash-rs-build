/// copy of https://github.com/eycorsican/leaf/blob/a77a1e497ae034f3a2a89c8628d5e7ebb2af47f0/leaf/src/common/io.rs
use std::future::Future;
use std::{
    io,
    mem::MaybeUninit,
    pin::Pin,
    sync::{LazyLock, Mutex},
    task::{Context, Poll},
    time::Duration,
};

use bytes::BytesMut;
use futures::ready;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[cfg(all(target_os = "linux", feature = "zero_copy"))]
mod splice;
#[cfg(all(target_os = "linux", feature = "zero_copy"))]
pub use splice::zero_copy_bidirectional;

use crate::{app::dispatcher::BoxedInstrumentedStream, proxy::ProxyStream};

/// Number of bytes processed by a single `CopyBuffer::poll_copy` invocation
/// before we cooperatively yield back to the tokio runtime.
///
/// Without this, a CPU-bound proxy stream (e.g. Shadowsocks AES-GCM on a
/// 78 BogoMIPS ARMv7 dual-core router) can keep a worker thread busy for
/// tens of milliseconds per `poll_write` call. With 16 concurrent SS flows
/// (32 directions) on only 2 worker threads, that starves short control
/// tasks (DNS resolution, API polling, SSH keepalive) which share the same
/// runtime, manifesting as "speedtest crashes the router / DNS times out".
///
/// Yielding every 256 KiB lets the runtime interleave ~60 DNS-sized tasks
/// per second per flow at 67 Mbit/s while costing only one extra schedule
/// per ~3 ms of cipher work. The threshold is deliberately a multiple of
/// the typical 64 KiB tcp-buffer so a single buffer-fill/write cycle is
/// not interrupted; we yield between cycles, not mid-write.
const YIELD_EVERY_BYTES: u64 = 256 * 1024;

#[derive(Debug)]
pub enum CopyBidirectionalError {
    LeftClosed(std::io::Error),
    RightClosed(std::io::Error),
    Other(std::io::Error),
}

impl std::fmt::Display for CopyBidirectionalError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            CopyBidirectionalError::LeftClosed(e) => {
                write!(f, "left side closed with error: {e}")
            }
            CopyBidirectionalError::RightClosed(e) => {
                write!(f, "right side closed with error: {e}")
            }
            CopyBidirectionalError::Other(e) => {
                write!(f, "error: {e}")
            }
        }
    }
}

impl std::error::Error for CopyBidirectionalError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            CopyBidirectionalError::LeftClosed(e) => Some(e),
            CopyBidirectionalError::RightClosed(e) => Some(e),
            CopyBidirectionalError::Other(e) => Some(e),
        }
    }
}

impl From<std::io::Error> for CopyBidirectionalError {
    fn from(e: std::io::Error) -> Self {
        CopyBidirectionalError::Other(e)
    }
}

/// Free-list caps for the copy-buffer pool.  Short connections on the router
/// each allocate two buffers (one per direction) for a single request/response
/// round-trip; recycling them avoids an allocator call and a memset of
/// `tcp-buffer-size` bytes on every new connection.
///
/// `MAX_PER_SIZE` bounds live retention for a single buffer size (32 x 32 KiB
/// = 1 MiB), `MAX_BYTES` is the global retention budget (accounted by capacity,
/// since truncating a reused buffer does not shrink its allocation), and
/// buffers larger than `MAX_POOLED_BYTES` (e.g. the 64 KiB default in tests)
/// are never pooled so memory stays modest on the low-RAM router.
const COPY_BUF_POOL_MAX_PER_SIZE: usize = 32;
const COPY_BUF_POOL_MAX_BYTES: usize = 1024 * 1024;
const COPY_BUF_POOL_MAX_POOLED_BYTES: usize = 64 * 1024;

static COPY_BUF_POOL: LazyLock<Mutex<Vec<Vec<u8>>>> =
    LazyLock::new(|| Mutex::new(Vec::new()));

/// Exclusive lease of a zero-initialised copy buffer.  Returned to
/// [`COPY_BUF_POOL`] on drop.
#[derive(Debug)]
struct BufferLease {
    buf: Option<Vec<u8>>,
    /// Requested slice length.  Kept separately so reusing a larger pooled
    /// buffer never truncates its real length; otherwise a 32 KiB buffer lent
    /// as 16 KiB would come back as a 16 KiB buffer and could never satisfy a
    /// later 32 KiB request (it merely retained spare capacity).
    len: usize,
}

impl BufferLease {
    fn acquire(size: usize) -> Result<Self, std::io::Error> {
        if size > 0
            && size <= COPY_BUF_POOL_MAX_POOLED_BYTES
            && let Ok(mut pool) = COPY_BUF_POOL.lock()
        {
            // Prefer an exact-size buffer, otherwise reuse a larger one; the
            // slice length is reported through `len`, the backing Vec keeps
            // its full original length.
            let mut exact = None;
            let mut larger: Option<(usize, usize)> = None;
            for (i, buf) in pool.iter().enumerate() {
                if buf.len() == size {
                    exact = Some(i);
                    break;
                }
                if buf.len() > size {
                    match larger {
                        Some((_, best_len)) if buf.len() >= best_len => {}
                        _ => larger = Some((i, buf.len())),
                    }
                }
            }
            if let Some(i) = exact.or(larger.map(|(i, _)| i)) {
                let buf = pool.swap_remove(i);
                return Ok(Self {
                    buf: Some(buf),
                    len: size,
                });
            }
        }
        let mut buf = Vec::new();
        buf.try_reserve(size)
            .map_err(|e| std::io::Error::other(format!("new buffer failed: {e}")))?;
        buf.resize(size, 0);
        Ok(Self {
            buf: Some(buf),
            len: size,
        })
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        let len = self.len;
        &mut self.buf.as_mut().expect("buffer lease already released")[..len]
    }
}

impl Drop for BufferLease {
    fn drop(&mut self) {
        let Some(buf) = self.buf.take() else {
            return;
        };
        let len = buf.len();
        if len == 0 || len > COPY_BUF_POOL_MAX_POOLED_BYTES {
            return;
        }
        if let Ok(mut pool) = COPY_BUF_POOL.lock() {
            let mut exact_count = 0usize;
            let mut total_bytes = 0usize;
            for b in pool.iter() {
                total_bytes += b.capacity();
                if b.len() == len {
                    exact_count += 1;
                }
            }
            if exact_count < COPY_BUF_POOL_MAX_PER_SIZE
                && total_bytes + buf.capacity() <= COPY_BUF_POOL_MAX_BYTES
            {
                pool.push(buf);
            }
        }
    }
}

#[derive(Debug)]
pub struct CopyBuffer {
    read_done: bool,
    need_flush: bool,
    pos: usize,
    cap: usize,
    amt: u64,
    lease: BufferLease,
    /// Bytes transferred since the last cooperative yield. See
    /// [`YIELD_EVERY_BYTES`] for rationale.
    bytes_since_yield: u64,
    /// When the idle timer was last refreshed due to read or write progress.
    last_idle_reset: Option<tokio::time::Instant>,
}

/// Read or write progress refreshes the idle timer at most once per
/// `duration / 4`.  Refreshing on every chunk would churn the shared timer
/// wheel on every 16 KiB; refreshing only on a fully drained buffer lets a
/// slow-but-progressing transfer exceed the idle timeout and get killed.
/// This helper bounds both: progress is always eventually credited, and timer
/// resets stay rare (at most 4 per timeout period).
fn idle_reset_due(
    last: Option<tokio::time::Instant>,
    now: tokio::time::Instant,
    duration: Duration,
) -> bool {
    let interval = duration / 4;
    match last {
        None => true,
        Some(t) => now.saturating_duration_since(t) >= interval,
    }
}

/// Credit read/write progress to the shared idle timer when due.
fn refresh_idle_timer(
    timeout: &mut Option<&mut Pin<Box<tokio::time::Sleep>>>,
    duration: Option<Duration>,
    last: &mut Option<tokio::time::Instant>,
) {
    let (Some(timeout), Some(duration)) = (timeout.as_mut(), duration) else {
        return;
    };
    let now = tokio::time::Instant::now();
    if idle_reset_due(*last, now, duration) {
        timeout.as_mut().reset(now + duration);
        *last = Some(now);
    }
}

impl Default for CopyBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl CopyBuffer {
    #[allow(unused)]
    pub fn new() -> Self {
        let lease = BufferLease::acquire(2 * 1024)
            .expect("2 KiB copy buffer must always be allocatable");
        Self {
            read_done: false,
            need_flush: false,
            pos: 0,
            cap: 0,
            amt: 0,
            lease,
            bytes_since_yield: 0,
            last_idle_reset: None,
        }
    }

    pub fn new_with_capacity(size: usize) -> Result<Self, std::io::Error> {
        Ok(Self {
            read_done: false,
            need_flush: false,
            pos: 0,
            cap: 0,
            amt: 0,
            lease: BufferLease::acquire(size)?,
            bytes_since_yield: 0,
            last_idle_reset: None,
        })
    }

    pub fn amount_transferred(&self) -> u64 {
        self.amt
    }

    pub fn poll_copy<R, W>(
        &mut self,
        cx: &mut Context<'_>,
        mut reader: Pin<&mut R>,
        mut writer: Pin<&mut W>,
        mut idle_timeout: Option<&mut Pin<Box<tokio::time::Sleep>>>,
        idle_timeout_duration: Option<Duration>,
    ) -> Poll<io::Result<u64>>
    where
        R: AsyncRead + ?Sized,
        W: AsyncWrite + ?Sized,
    {
        loop {
            // If our buffer is empty, then we need to read some data to
            // continue.
            if self.pos == self.cap && !self.read_done {
                let me = &mut *self;
                let mut buf = ReadBuf::new(me.lease.as_mut_slice());

                match reader.as_mut().poll_read(cx, &mut buf) {
                    Poll::Ready(Ok(_)) => (),
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => {
                        // Try flushing when the reader has no progress to avoid
                        // deadlock when the reader
                        // depends on buffered writer.
                        if self.need_flush {
                            ready!(writer.as_mut().poll_flush(cx))?;
                            self.need_flush = false;
                        }

                        return Poll::Pending;
                    }
                }

                let n = buf.filled().len();
                if n == 0 {
                    self.read_done = true;
                } else {
                    self.pos = 0;
                    self.cap = n;
                    // Credit read progress as well: a slow writer (e.g. a
                    // congested upstream) still shows liveness on the read
                    // side, and the throttled helper keeps timer-wheel churn
                    // bounded to at most 4 resets per timeout period.
                    refresh_idle_timer(
                        &mut idle_timeout,
                        idle_timeout_duration,
                        &mut self.last_idle_reset,
                    );
                }
            }

            // If our buffer has some data, let's write it out!
            while self.pos < self.cap {
                // Always hand the whole remaining block to poll_write.  The
                // old code truncated this slice to whatever was left of the
                // 256 KiB yield budget, which split full 16 KiB buffers into
                // tiny writes (and therefore extra TLS records / syscalls)
                // right before a cooperative yield.  The yield check below
                // still runs after the block is accepted.
                let me = &mut *self;
                let i = ready!(
                    writer
                        .as_mut()
                        .poll_write(cx, &me.lease.as_mut_slice()[me.pos..me.cap])
                )?;
                if i == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero byte into writer",
                    )));
                } else {
                    self.pos += i;
                    self.amt += i as u64;
                    self.bytes_since_yield =
                        self.bytes_since_yield.saturating_add(i as u64);
                    self.need_flush = true;
                    // Credit write progress without churning the timer wheel:
                    // any write (even a partial one) proves the connection is
                    // alive, and the throttled reset keeps slow-but-draining
                    // transfers from being killed by the idle timeout.
                    refresh_idle_timer(
                        &mut idle_timeout,
                        idle_timeout_duration,
                        &mut self.last_idle_reset,
                    );
                }

                if self.bytes_since_yield >= YIELD_EVERY_BYTES {
                    break;
                }
            }

            // If pos larger than cap, this loop will never stop.
            // In particular, user's wrong poll_write implementation returning
            // incorrect written length may lead to thread blocking.
            debug_assert!(
                self.pos <= self.cap,
                "writer returned length larger than input slice"
            );

            // If we've written all the data and we've seen EOF, flush out the
            // data and finish the transfer.
            if self.pos == self.cap && self.read_done {
                ready!(writer.as_mut().poll_flush(cx))?;
                return Poll::Ready(Ok(self.amt));
            }

            // Cooperative yield: after transferring `YIELD_EVERY_BYTES` since
            // the last yield, flush any buffered writes and ask the runtime
            // to re-schedule us on the next poll loop. This prevents a single
            // CPU-bound cipher (e.g. Shadowsocks AES-GCM on a 78 BogoMIPS
            // ARMv7 dual-core router) from monopolising a worker thread and
            // starving short control tasks (DNS, API, SSH) that share the
            // same tokio runtime. See [`YIELD_EVERY_BYTES`] for the rationale
            // behind the threshold.
            if self.bytes_since_yield >= YIELD_EVERY_BYTES {
                self.bytes_since_yield = 0;
                if self.need_flush {
                    ready!(writer.as_mut().poll_flush(cx))?;
                    self.need_flush = false;
                }
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        }
    }
}

enum TransferState {
    Running(CopyBuffer),
    ShuttingDown(u64),
    Done,
}

struct CopyBidirectional<'a, A: ?Sized, B: ?Sized> {
    a: &'a mut A,
    b: &'a mut B,
    a_to_b: TransferState,
    b_to_a: TransferState,
    a_to_b_count: u64,
    b_to_a_count: u64,
    a_to_b_delay: Option<Pin<Box<tokio::time::Sleep>>>,
    b_to_a_delay: Option<Pin<Box<tokio::time::Sleep>>>,
    a_to_b_timeout_duration: Duration,
    b_to_a_timeout_duration: Duration,
    idle_timeout: Pin<Box<tokio::time::Sleep>>,
    idle_timeout_duration: Duration,
}

impl<A, B> Future for CopyBidirectional<'_, A, B>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    type Output = Result<(u64, u64), CopyBidirectionalError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // Unpack self into mut refs to each field to avoid borrow check issues.
        let CopyBidirectional {
            a,
            b,
            a_to_b,
            b_to_a,
            a_to_b_count,
            b_to_a_count,
            a_to_b_delay,
            b_to_a_delay,
            a_to_b_timeout_duration,
            b_to_a_timeout_duration,
            idle_timeout,
            idle_timeout_duration,
        } = &mut *self;

        let mut a = Pin::new(a);
        let mut b = Pin::new(b);

        // Check idle timeout - if expired, force both directions to shutdown
        if idle_timeout.as_mut().poll(cx).is_ready() {
            if !matches!(a_to_b, TransferState::Done) {
                let count = match a_to_b {
                    TransferState::Running(buf) => buf.amount_transferred(),
                    TransferState::ShuttingDown(count) => *count,
                    TransferState::Done => 0,
                };
                *a_to_b = TransferState::ShuttingDown(count);
            }
            if !matches!(b_to_a, TransferState::Done) {
                let count = match b_to_a {
                    TransferState::Running(buf) => buf.amount_transferred(),
                    TransferState::ShuttingDown(count) => *count,
                    TransferState::Done => 0,
                };
                *b_to_a = TransferState::ShuttingDown(count);
            }
        }

        loop {
            match a_to_b {
                TransferState::Running(buf) => {
                    let res = buf.poll_copy(
                        cx,
                        a.as_mut(),
                        b.as_mut(),
                        Some(idle_timeout),
                        Some(*idle_timeout_duration),
                    );
                    match res {
                        Poll::Ready(Ok(count)) => {
                            *a_to_b = TransferState::ShuttingDown(count);
                            continue;
                        }
                        Poll::Ready(Err(err)) => {
                            return Poll::Ready(Err(
                                CopyBidirectionalError::LeftClosed(err),
                            ));
                        }
                        Poll::Pending => {
                            if let Some(delay) = a_to_b_delay {
                                match delay.as_mut().poll(cx) {
                                    Poll::Ready(()) => {
                                        *a_to_b = TransferState::ShuttingDown(
                                            buf.amount_transferred(),
                                        );
                                        continue;
                                    }
                                    Poll::Pending => (),
                                }
                            }
                        }
                    }
                }
                TransferState::ShuttingDown(count) => {
                    let res = b.as_mut().poll_shutdown(cx);
                    match res {
                        Poll::Ready(Ok(())) => {
                            *a_to_b_count += *count;
                            *a_to_b = TransferState::Done;
                            b_to_a_delay.replace(Box::pin(tokio::time::sleep(
                                *b_to_a_timeout_duration,
                            )));
                            continue;
                        }
                        Poll::Ready(Err(err)) => {
                            return Poll::Ready(Err(
                                CopyBidirectionalError::LeftClosed(err),
                            ));
                        }
                        Poll::Pending => (),
                    }
                }
                TransferState::Done => (),
            }

            match b_to_a {
                TransferState::Running(buf) => {
                    let res = buf.poll_copy(
                        cx,
                        b.as_mut(),
                        a.as_mut(),
                        Some(idle_timeout),
                        Some(*idle_timeout_duration),
                    );
                    match res {
                        Poll::Ready(Ok(count)) => {
                            *b_to_a = TransferState::ShuttingDown(count);
                            continue;
                        }
                        Poll::Ready(Err(err)) => {
                            return Poll::Ready(Err(
                                CopyBidirectionalError::RightClosed(err),
                            ));
                        }
                        Poll::Pending => {
                            if let Some(delay) = b_to_a_delay {
                                match delay.as_mut().poll(cx) {
                                    Poll::Ready(()) => {
                                        *b_to_a = TransferState::ShuttingDown(
                                            buf.amount_transferred(),
                                        );
                                        continue;
                                    }
                                    Poll::Pending => (),
                                }
                            }
                        }
                    }
                }
                TransferState::ShuttingDown(count) => {
                    let res = a.as_mut().poll_shutdown(cx);
                    match res {
                        Poll::Ready(Ok(())) => {
                            *b_to_a_count += *count;
                            *b_to_a = TransferState::Done;
                            a_to_b_delay.replace(Box::pin(tokio::time::sleep(
                                *a_to_b_timeout_duration,
                            )));
                            continue;
                        }
                        Poll::Ready(Err(err)) => {
                            return Poll::Ready(Err(
                                CopyBidirectionalError::RightClosed(err),
                            ));
                        }
                        Poll::Pending => (),
                    }
                }
                TransferState::Done => (),
            }

            match (&a_to_b, &b_to_a) {
                (TransferState::Done, TransferState::Done) => break,
                _ => return Poll::Pending,
            }
        }

        Poll::Ready(Ok((*a_to_b_count, *b_to_a_count)))
    }
}

pub async fn copy_bidirectional(
    mut a: Box<dyn ProxyStream>,
    mut b: BoxedInstrumentedStream,
    size: usize,
    a_to_b_timeout_duration: Duration,
    b_to_a_timeout_duration: Duration,
) -> Result<(u64, u64), CopyBidirectionalError> {
    // zero copy is only available on linux
    #[cfg(all(target_os = "linux", feature = "zero_copy"))]
    {
        // for zero copy, we need to track the download and upload amount with
        // the assistance of the tracker it's somehow ugly, but i could
        // not figure out a better way
        let trackers = b.trackers();
        // for socks5 & http listener, a is a raw TcpStream
        let a_raw = a.underlying_socket();
        // for direct outbound handler **without further chains**, b is a
        // chained stream wrapper over tcpstream
        let b_raw = b.underlying_socket();
        match (a_raw, b_raw, trackers) {
            // zero copy is only available when both streams are raw TcpStream
            // and tracking is installed
            (Some(a), Some(b), Some((r_tracker, w_tracker))) => {
                tracing::trace!("using zero copy for bidirectional copy");
                zero_copy_bidirectional(
                    a,
                    b,
                    r_tracker,
                    w_tracker,
                    a_to_b_timeout_duration,
                    b_to_a_timeout_duration,
                )
                .await
            }
            _ => {
                copy_buf_bidirectional_with_timeout(
                    &mut a,
                    &mut b,
                    size,
                    a_to_b_timeout_duration,
                    b_to_a_timeout_duration,
                )
                .await
            }
        }
    }
    #[cfg(not(all(target_os = "linux", feature = "zero_copy")))]
    {
        copy_buf_bidirectional_with_timeout(
            &mut a,
            &mut b,
            size,
            a_to_b_timeout_duration,
            b_to_a_timeout_duration,
        )
        .await
    }
}

pub async fn copy_buf_bidirectional_with_timeout<A, B>(
    a: &mut A,
    b: &mut B,
    size: usize,
    a_to_b_timeout_duration: Duration,
    b_to_a_timeout_duration: Duration,
) -> Result<(u64, u64), CopyBidirectionalError>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let idle_timeout_duration = Duration::from_secs(60);
    CopyBidirectional {
        a,
        b,
        a_to_b: TransferState::Running(CopyBuffer::new_with_capacity(size)?),
        b_to_a: TransferState::Running(CopyBuffer::new_with_capacity(size)?),
        a_to_b_count: 0,
        b_to_a_count: 0,
        a_to_b_delay: None,
        b_to_a_delay: None,
        a_to_b_timeout_duration,
        b_to_a_timeout_duration,
        idle_timeout: Box::pin(tokio::time::sleep(idle_timeout_duration)),
        idle_timeout_duration,
    }
    .await
}

pub trait ReadExactBase {
    /// inner stream to be polled
    type I: AsyncRead + Unpin;
    /// prepare the inner stream, read buffer and read position
    fn decompose(&mut self) -> (&mut Self::I, &mut BytesMut, &mut usize);
}

pub trait ReadExt: ReadExactBase {
    fn poll_read_exact(
        &mut self,
        cx: &mut std::task::Context,
        size: usize,
    ) -> Poll<std::io::Result<()>>;
}

impl<T: ReadExactBase> ReadExt for T {
    fn poll_read_exact(
        &mut self,
        cx: &mut std::task::Context,
        size: usize,
    ) -> Poll<std::io::Result<()>> {
        let (raw, read_buf, read_pos) = self.decompose();
        read_buf.reserve(size);
        // # safety: read_buf has reserved `size`
        unsafe { read_buf.set_len(size) }
        loop {
            if *read_pos < size {
                // # safety: read_pos<size==read_buf.len(), and
                // read_buf[0..read_pos] is initialized
                let dst = unsafe {
                    &mut *((&mut read_buf[*read_pos..size]) as *mut _
                        as *mut [MaybeUninit<u8>])
                };
                let mut buf = ReadBuf::uninit(dst);
                let ptr = buf.filled().as_ptr();
                ready!(Pin::new(&mut *raw).poll_read(cx, &mut buf))?;
                assert_eq!(ptr, buf.filled().as_ptr());
                if buf.filled().is_empty() {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "unexpected eof",
                    )));
                }
                *read_pos += buf.filled().len();
            } else {
                assert!(*read_pos == size);
                *read_pos = 0;
                return Poll::Ready(Ok(()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::*;

    #[tokio::test]
    async fn test_copy_buf_bidirectional_small_buffer() {
        let (mut client_io, mut server_io) = duplex(64 * 1024);
        let (mut proxy_client, mut proxy_server) = duplex(64 * 1024);

        let copy_task = tokio::spawn(async move {
            copy_buf_bidirectional_with_timeout(
                &mut server_io,
                &mut proxy_client,
                2 * 1024,
                Duration::from_secs(5),
                Duration::from_secs(5),
            )
            .await
        });

        let client_msg = b"hello world";
        client_io.write_all(client_msg).await.unwrap();
        client_io.shutdown().await.unwrap();

        let mut buf = vec![0u8; client_msg.len()];
        proxy_server.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, client_msg);
        proxy_server.shutdown().await.unwrap();

        let (a_to_b, b_to_a) = copy_task.await.unwrap().unwrap();
        assert_eq!(a_to_b, client_msg.len() as u64);
        assert_eq!(b_to_a, 0);
    }

    #[tokio::test]
    async fn test_copy_buf_bidirectional_oversized_buffer() {
        // Test buffer larger than YIELD_EVERY_BYTES (256 KiB), e.g. 512 KiB
        let (mut client_io, mut server_io) = duplex(1024 * 1024);
        let (mut proxy_client, mut proxy_server) = duplex(1024 * 1024);

        let copy_task = tokio::spawn(async move {
            copy_buf_bidirectional_with_timeout(
                &mut server_io,
                &mut proxy_client,
                512 * 1024,
                Duration::from_secs(5),
                Duration::from_secs(5),
            )
            .await
        });

        let data = vec![42u8; 600 * 1024]; // 600 KiB > 256 KiB
        let data_clone = data.clone();

        let client_task = tokio::spawn(async move {
            client_io.write_all(&data_clone).await.unwrap();
            client_io.shutdown().await.unwrap();
        });

        let mut received = Vec::new();
        proxy_server.read_to_end(&mut received).await.unwrap();
        proxy_server.shutdown().await.unwrap();

        client_task.await.unwrap();
        let (a_to_b, b_to_a) = copy_task.await.unwrap().unwrap();
        assert_eq!(a_to_b, data.len() as u64);
        assert_eq!(b_to_a, 0);
        assert_eq!(received, data);
    }

    #[test]
    fn test_copy_buffer_pool_reuses_buffer() {
        // Use a size no other test uses so parallel tests cannot steal the
        // pooled allocation between drop and re-acquire.
        const SIZE: usize = 4093;
        let mut b1 = CopyBuffer::new_with_capacity(SIZE).unwrap();
        let p1 = b1.lease.as_mut_slice().as_ptr();
        assert_eq!(b1.lease.as_mut_slice().len(), SIZE);
        drop(b1);
        // Same size must come back from the pool at the same address.
        let mut b2 = CopyBuffer::new_with_capacity(SIZE).unwrap();
        assert_eq!(b2.lease.as_mut_slice().len(), SIZE);
        assert_eq!(b2.lease.as_mut_slice().as_ptr(), p1);
        drop(b2);
        // A smaller request may reuse a larger pooled buffer; the reported
        // slice length must still match the request.
        let mut b3 = CopyBuffer::new_with_capacity(1024).unwrap();
        assert_eq!(b3.lease.as_mut_slice().len(), 1024);
        drop(b3);
    }

    #[test]
    fn test_buffer_lease_larger_reuse_keeps_full_length() {
        const BIG: usize = 32 * 1024;
        const SMALL: usize = 16 * 1024;
        let mut big = BufferLease::acquire(BIG).unwrap();
        let ptr = big.as_mut_slice().as_ptr();
        drop(big);
        // Borrowing the big buffer for a smaller request must not shrink it
        // permanently.
        let mut small = BufferLease::acquire(SMALL).unwrap();
        assert_eq!(small.as_mut_slice().len(), SMALL);
        drop(small);
        let mut big2 = BufferLease::acquire(BIG).unwrap();
        assert_eq!(big2.as_mut_slice().len(), BIG);
        assert_eq!(
            big2.as_mut_slice().as_ptr(),
            ptr,
            "the same backing allocation should serve the larger request again"
        );
        drop(big2);
    }

    #[tokio::test]
    async fn test_idle_timer_resets_on_read_progress() {
        struct PendingWriter;
        impl AsyncWrite for PendingWriter {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Pending
            }
            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let mut buf = CopyBuffer::new_with_capacity(64).unwrap();
        let (mut rx, mut tx) = tokio::io::duplex(1024);
        tx.write_all(b"hello").await.unwrap();
        let mut timeout: Option<Pin<Box<tokio::time::Sleep>>> =
            Some(Box::pin(tokio::time::sleep(Duration::from_secs(30))));
        let waker = futures::task::noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut writer = PendingWriter;
        let res = buf.poll_copy(
            &mut cx,
            Pin::new(&mut rx),
            Pin::new(&mut writer),
            timeout.as_mut(),
            Some(Duration::from_secs(30)),
        );
        assert!(res.is_pending());
        assert!(
            buf.last_idle_reset.is_some(),
            "read progress must refresh the idle timer"
        );
    }

    #[test]
    fn test_idle_reset_due_is_throttled() {
        let base = tokio::time::Instant::now();
        let timeout = Duration::from_secs(8);
        // First progress always refreshes.
        assert!(idle_reset_due(None, base, timeout));
        // Less than duration/4 after the last refresh: skip.
        assert!(!idle_reset_due(
            Some(base),
            base + Duration::from_millis(500),
            timeout
        ));
        // At or after duration/4: refresh again.
        assert!(idle_reset_due(
            Some(base),
            base + Duration::from_secs(2),
            timeout
        ));
        // Clock going backwards (should not happen) is treated as not due.
        assert!(!idle_reset_due(
            Some(base),
            base - Duration::from_millis(1),
            timeout
        ));
    }
}
