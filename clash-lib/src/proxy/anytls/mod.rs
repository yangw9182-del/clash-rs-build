use erased_serde::Serialize as ErasedSerialize;
use std::{collections::HashMap, io, sync::Arc};

use async_trait::async_trait;
use bytes::{BufMut, BytesMut};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use tracing::{debug, warn};

use crate::{
    app::{
        dispatcher::{
            BoxedInstrumentedDatagram, BoxedInstrumentedStream,
            InstrumentedDatagram, InstrumentedStream, InstrumentedStreamWrapper,
        },
        dns::ThreadSafeDNSResolver,
    },
    impl_default_connector,
    proxy::transport::TransportLayer,
    session::Session,
};

use super::{
    AnyStream, ConnectorType, DialWithConnector, HandlerCommonOptions,
    OutboundHandler, OutboundType, PlainProxyAPIResponse,
    utils::{GLOBAL_DIRECT_CONNECTOR, RemoteConnector},
};
#[cfg(test)]
use super::ProxyStream;
#[cfg(test)]
use tokio::io::{AsyncRead, AsyncWrite};
mod datagram;
use datagram::OutboundDatagramAnytls;
pub mod inbound;
mod session;

// AnyTLS frame command bytes (see the anytls protocol spec).
// SYN/PSH/FIN carry stream data; SETTINGS/SERVER_SETTINGS/UPDATE_PADDING_SCHEME
// and the heartbeat frames are handled by the multiplexed session; WASTE is
// discarded.
const CMD_WASTE: u8 = 0;
const CMD_SYN: u8 = 1;
const CMD_PSH: u8 = 2;
const CMD_FIN: u8 = 3;
const CMD_SETTINGS: u8 = 4;
const CMD_ALERT: u8 = 5;
const CMD_UPDATE_PADDING_SCHEME: u8 = 6;
const CMD_SYNACK: u8 = 7;
const CMD_HEART_REQUEST: u8 = 8;
const CMD_HEART_RESPONSE: u8 = 9;
const CMD_SERVER_SETTINGS: u8 = 10;
/// Stream ID used by the single-stream fallback (`single_stream::AnyTlsStream`).
#[cfg(test)]
const STREAM_ID: u32 = 1;

/// Builds the 7-byte AnyTLS frame header:
/// `[cmd:1B][stream_id:4B][data_len:2B]` (big-endian).
pub(crate) fn encode_header(
    command: u8,
    stream_id: u32,
    data_len: u16,
) -> [u8; 7] {
    let sid = stream_id.to_be_bytes();
    let len = data_len.to_be_bytes();
    [command, sid[0], sid[1], sid[2], sid[3], len[0], len[1]]
}

/// Parses a 7-byte AnyTLS frame header into `(command, stream_id, data_len)`.
fn decode_header(header: &[u8; 7]) -> (u8, u32, u16) {
    let stream_id = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
    let data_len = u16::from_be_bytes([header[5], header[6]]);
    (header[0], stream_id, data_len)
}

/// Padding scheme advertised by this client: no padding on any packet.
///
/// The MD5 is pre-computed over the literal string "stop=0" (no trailing
/// newline), matching how anytls-go serialises a single-entry scheme.
const CLIENT_PADDING_SCHEME_MD5: &str = "47edb1f4ed8a99480bf416d178311f10";

/// Prefix of the SETTINGS frame payload (`v=2`) up to the `padding-md5=`
/// value. The MD5 follows as [`CLIENT_PADDING_SCHEME_MD5`]. Keeping both
/// as `&'static str` avoids a per-connection `format!` allocation.
const CLIENT_SETTINGS_PREFIX: &str = concat!(
    "v=2\nclient=clash-rs/",
    env!("CLASH_VERSION_OVERRIDE"),
    "\npadding-md5=",
);

/// Default duplex buffer size (16KB). Can be overridden via
/// `experimental.anytls-duplex-buffer-size` in config.
pub(crate) const DEFAULT_DUPLEX_BUFFER_SIZE: usize = 16 * 1024;
/// Maximum payload bytes in a single AnyTLS frame: one 16 KiB TLS plaintext
/// record (16384 bytes) minus the 7-byte frame header. Keeping header and
/// payload within a single record avoids splitting every frame across two
/// TLS records.
const MAX_FRAME_PAYLOAD: usize = 16 * 1024 - 7;
/// Default relay buffer size (16377 bytes: one 16 KiB TLS record minus the
/// 7-byte AnyTLS frame header). Can be overridden via
/// `experimental.anytls-relay-buffer-size` in config.
pub(crate) const DEFAULT_RELAY_BUFFER_SIZE: usize = MAX_FRAME_PAYLOAD;

/// Global buffer size configuration. Uses AtomicUsize so it can be
/// updated on config reload (unlike OnceLock which is set-once).
static DUPLEX_BUFFER_SIZE: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(DEFAULT_DUPLEX_BUFFER_SIZE);
static RELAY_BUFFER_SIZE_CONFIG: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(DEFAULT_RELAY_BUFFER_SIZE);

/// Set the global AnyTLS buffer sizes. Called during config loading.
/// Validates sizes: `duplex` must be > 0, and `relay` must be in
/// `1..=MAX_FRAME_PAYLOAD` (one frame must fit in a single TLS record;
/// inbound sessions allocate a relay buffer of this size per connection).
pub fn set_buffer_config(duplex: usize, relay: usize) {
    let duplex = if duplex > 0 {
        duplex
    } else {
        warn!(
            "invalid AnyTLS duplex buffer size: {}, using default {}",
            duplex, DEFAULT_DUPLEX_BUFFER_SIZE
        );
        DEFAULT_DUPLEX_BUFFER_SIZE
    };
    let relay = if (1..=MAX_FRAME_PAYLOAD).contains(&relay) {
        relay
    } else {
        warn!(
            "invalid AnyTLS relay buffer size: {} (valid 1..={}), using default {}",
            relay, MAX_FRAME_PAYLOAD, DEFAULT_RELAY_BUFFER_SIZE
        );
        DEFAULT_RELAY_BUFFER_SIZE
    };
    DUPLEX_BUFFER_SIZE.store(duplex, std::sync::atomic::Ordering::Release);
    RELAY_BUFFER_SIZE_CONFIG.store(relay, std::sync::atomic::Ordering::Release);
}

pub(crate) fn duplex_buffer_size() -> usize {
    DUPLEX_BUFFER_SIZE.load(std::sync::atomic::Ordering::Acquire)
}

pub(crate) fn relay_buffer_size() -> usize {
    RELAY_BUFFER_SIZE_CONFIG.load(std::sync::atomic::Ordering::Acquire)
}

#[cfg(test)]
mod single_stream {
    use super::*;
    use std::{
        mem::MaybeUninit,
        pin::Pin,
        task::{Context, Poll, ready},
    };
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf, ReadHalf, WriteHalf};

    /// Discard buffer used when skipping frames that are not delivered to the
    /// application (control frames, unknown commands, frames for other streams).
    const DISCARD_BUF_SIZE: usize = 512;

    #[derive(Clone, Copy)]
    enum ReadPhase {
        /// Reading the 7-byte frame header.
        Header,
        /// Skipping `remaining` bytes of a frame that is not delivered.
        Discard { remaining: usize },
        /// Delivering `remaining` bytes of a CMD_PSH payload.
        Payload { remaining: usize },
        /// A CMD_ALERT was received; return an error once already-delivered
        /// bytes of this call have been returned.
        Alert,
        /// Peer sent CMD_FIN or closed the connection.
        Eof,
    }

    /// Adapts the AnyTLS frame protocol directly onto the split TLS stream,
    /// without an intermediate duplex pipe or relay tasks.
    ///
    /// Both halves share one `tokio::io::split` mutex, so read and write polls
    /// performed sequentially from a single owner (e.g. `copy_bidirectional`)
    /// cannot deadlock: every poll either completes or releases the mutex.
    pub(super) struct AnyTlsStream {
        name: String,
        reader: ReadHalf<AnyStream>,
        writer: WriteHalf<AnyStream>,
        read_phase: ReadPhase,
        /// Header assembly buffer; `hdr[..hdr_len]` is valid.
        hdr: [u8; 7],
        hdr_len: usize,
        /// Largest payload placed in one outgoing PSH frame. Never above one TLS
        /// record minus the frame header.
        max_payload: usize,
        /// Outgoing frame staged for writing; `out[out_pos..]` is unsent.
        out: Vec<u8>,
        out_pos: usize,
        fin_queued: bool,
        shutdown_done: bool,
    }

    impl AnyTlsStream {
        pub(super) fn new(
            name: String,
            reader: ReadHalf<AnyStream>,
            writer: WriteHalf<AnyStream>,
        ) -> Self {
            Self {
                name,
                reader,
                writer,
                read_phase: ReadPhase::Header,
                hdr: [0u8; 7],
                hdr_len: 0,
                max_payload: relay_buffer_size().clamp(1, MAX_FRAME_PAYLOAD),
                out: Vec::new(),
                out_pos: 0,
                fin_queued: false,
                shutdown_done: false,
            }
        }

        /// Phase after a frame whose payload will not be delivered.
        fn skip_phase(len: usize) -> ReadPhase {
            if len == 0 {
                ReadPhase::Header
            } else {
                ReadPhase::Discard { remaining: len }
            }
        }

        /// Writes as much of `out` as possible, retaining any remainder in
        /// `out[out_pos..]` for the next poll.
        fn poll_drain_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let Self {
                writer,
                out,
                out_pos,
                ..
            } = self;
            while *out_pos < out.len() {
                let n = match Pin::new(&mut *writer).poll_write(cx, &out[*out_pos..]) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "anytls stream write zero",
                        )));
                    }
                    Poll::Ready(Ok(n)) => n,
                };
                *out_pos += n;
            }
            out.clear();
            *out_pos = 0;
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncRead for AnyTlsStream {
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
                if buf.remaining() == 0 {
                    return Poll::Ready(Ok(()));
                }
                match this.read_phase {
                    ReadPhase::Eof => return Poll::Ready(Ok(())),
                    ReadPhase::Alert => {
                        if buf.filled().len() > start {
                            return Poll::Ready(Ok(()));
                        }
                        this.read_phase = ReadPhase::Eof;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::ConnectionReset,
                            "anytls alert",
                        )));
                    }
                    ReadPhase::Discard { remaining } => {
                        let n = {
                            let take = remaining.min(DISCARD_BUF_SIZE);
                            let mut scratch =
                                [MaybeUninit::<u8>::uninit(); DISCARD_BUF_SIZE];
                            let mut rb = ReadBuf::uninit(&mut scratch[..take]);
                            match Pin::new(&mut this.reader).poll_read(cx, &mut rb) {
                                Poll::Pending => {
                                    return if buf.filled().len() > start {
                                        Poll::Ready(Ok(()))
                                    } else {
                                        Poll::Pending
                                    };
                                }
                                Poll::Ready(Err(err)) => {
                                    return Poll::Ready(Err(err));
                                }
                                Poll::Ready(Ok(())) => rb.filled().len(),
                            }
                        };
                        if n == 0 {
                            this.read_phase = ReadPhase::Eof;
                            return Poll::Ready(Ok(()));
                        }
                        this.read_phase = Self::skip_phase(remaining - n);
                    }
                    ReadPhase::Header => {
                        let n = {
                            let off = this.hdr_len;
                            let mut hb = ReadBuf::new(&mut this.hdr[off..]);
                            match Pin::new(&mut this.reader).poll_read(cx, &mut hb) {
                                Poll::Pending => {
                                    return if buf.filled().len() > start {
                                        Poll::Ready(Ok(()))
                                    } else {
                                        Poll::Pending
                                    };
                                }
                                Poll::Ready(Err(err)) => {
                                    return Poll::Ready(Err(err));
                                }
                                Poll::Ready(Ok(())) => hb.filled().len(),
                            }
                        };
                        if n == 0 {
                            this.read_phase = ReadPhase::Eof;
                            return Poll::Ready(Ok(()));
                        }
                        this.hdr_len += n;
                        if this.hdr_len < this.hdr.len() {
                            continue;
                        }
                        let hdr = this.hdr;
                        this.hdr_len = 0;
                        let (cmd, stream_id, len) = decode_header(&hdr);
                        let len = len as usize;
                        if stream_id != STREAM_ID {
                            this.read_phase = Self::skip_phase(len);
                            continue;
                        }
                        match cmd {
                            CMD_PSH => {
                                this.read_phase = if len == 0 {
                                    ReadPhase::Header
                                } else {
                                    ReadPhase::Payload { remaining: len }
                                };
                            }
                            CMD_FIN => {
                                this.read_phase = ReadPhase::Eof;
                                return Poll::Ready(Ok(()));
                            }
                            CMD_ALERT => {
                                warn!("anytls {} alert ({} bytes)", this.name, len);
                                this.read_phase = ReadPhase::Alert;
                            }
                            // v2 control/padding-scheme frames WASTE(0),
                            // SYN(1), SETTINGS(4), UPDATE_PADDING_SCHEME(6),
                            // SERVER_SETTINGS(10) and unknown commands: read and
                            // discard the payload; we use a fixed no-padding
                            // scheme.
                            _ => {
                                this.read_phase = Self::skip_phase(len);
                            }
                        }
                    }
                    ReadPhase::Payload { remaining } => {
                        let take = buf.remaining().min(remaining);
                        let delivered = buf.filled().len() > start;
                        // Read straight into the caller's buffer (no bounce
                        // buffer, no pre-zeroing).
                        let n = {
                            let mut sub = buf.take(take);
                            match Pin::new(&mut this.reader).poll_read(cx, &mut sub) {
                                Poll::Pending => {
                                    return if delivered {
                                        Poll::Ready(Ok(()))
                                    } else {
                                        Poll::Pending
                                    };
                                }
                                Poll::Ready(Err(err)) => {
                                    return Poll::Ready(Err(err));
                                }
                                Poll::Ready(Ok(())) => sub.filled().len(),
                            }
                        };
                        if n == 0 {
                            this.read_phase = ReadPhase::Eof;
                            return Poll::Ready(Ok(()));
                        }
                        // SAFETY: `sub` reported `n` bytes as filled, so the
                        // underlying reader initialized the first `n` bytes of
                        // `buf`'s unfilled region.
                        unsafe { buf.assume_init(n) };
                        buf.advance(n);
                        let left = remaining - n;
                        this.read_phase = if left == 0 {
                            ReadPhase::Header
                        } else {
                            ReadPhase::Payload { remaining: left }
                        };
                    }
                }
            }
        }
    }

    impl AsyncWrite for AnyTlsStream {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let this = self.get_mut();
            if this.fin_queued || this.shutdown_done {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "anytls stream is shut down",
                )));
            }
            ready!(this.poll_drain_out(cx))?;
            let take = buf.len().min(this.max_payload);
            let header = encode_header(CMD_PSH, STREAM_ID, take as u16);
            this.out.clear();
            this.out.reserve(7 + take);
            this.out.extend_from_slice(&header);
            this.out.extend_from_slice(&buf[..take]);
            this.out_pos = 0;
            match this.poll_drain_out(cx) {
                Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                Poll::Pending | Poll::Ready(Ok(())) => Poll::Ready(Ok(take)),
            }
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            ready!(this.poll_drain_out(cx))?;
            Pin::new(&mut this.writer).poll_flush(cx)
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            if this.shutdown_done {
                return Poll::Ready(Ok(()));
            }
            ready!(this.poll_drain_out(cx))?;
            if !this.fin_queued {
                this.fin_queued = true;
                this.out.clear();
                this.out
                    .extend_from_slice(&encode_header(CMD_FIN, STREAM_ID, 0));
                this.out_pos = 0;
            }
            ready!(this.poll_drain_out(cx))?;
            // Flush the FIN frame, but keep the TLS session open for reading: the
            // peer may still send data until it sends its own CMD_FIN/EOF. Do not
            // call poll_shutdown on the underlying TLS writer here: that would
            // send close_notify and could make the server tear down the connection
            // before our read direction has finished.
            ready!(Pin::new(&mut this.writer).poll_flush(cx))?;
            this.shutdown_done = true;
            Poll::Ready(Ok(()))
        }
    }

    impl ProxyStream for AnyTlsStream {}
}

pub struct HandlerOptions {
    pub name: String,
    pub common_opts: HandlerCommonOptions,
    pub server: String,
    pub port: u16,
    pub password: String,
    pub udp: bool,
    pub tls: Option<TransportLayer>,
    pub transport: Option<TransportLayer>,
    /// Idle-session pool tuning (seconds); None uses anytls-go defaults.
    pub idle_session_check_interval: Option<u64>,
    pub idle_session_timeout: Option<u64>,
    /// Minimum idle sessions kept alive by the pool (0 keeps none extra).
    pub min_idle_session: Option<u64>,
}

pub struct Handler {
    opts: HandlerOptions,
    /// SHA-256 of `opts.password`, precomputed once at construction.
    password_sha256: [u8; 32],

    connector: tokio::sync::RwLock<Option<Arc<dyn RemoteConnector>>>,
    /// Shared pool of reusable AnyTLS sessions for this handler.
    pool: Arc<session::SessionPool>,
}

impl_default_connector!(Handler);

impl std::fmt::Debug for Handler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnyTLS")
            .field("name", &self.opts.name)
            .finish()
    }
}

impl Handler {
    const UDP_OVER_TCP_V2_MAGIC_ADDR: &str = "sp.v2.udp-over-tcp.arpa";

    pub fn new(opts: HandlerOptions) -> Self {
        let password_sha256: [u8; 32] =
            Sha256::digest(opts.password.as_bytes()).into();
        let pool = session::SessionPool::new(
            opts.idle_session_check_interval,
            opts.idle_session_timeout,
            opts.min_idle_session,
        );
        Self {
            opts,
            password_sha256,
            connector: Default::default(),
            pool,
        }
    }

    /// Wraps a raw dialed TCP stream in the configured TLS / transport layers
    /// (without the AnyTLS handshake).
    async fn wrap_transport(&self, s: AnyStream) -> io::Result<AnyStream> {
        // TLS and transport (WebSocket/gRPC/...) handshakes have no built-in
        // deadline on a black-holed peer; bound each stage so a single stuck
        // handshake cannot pin a connection task forever.
        let s = if let Some(tls_client) = self.opts.tls.as_ref() {
            tokio::time::timeout(
                session::SESSION_SEND_TIMEOUT,
                tls_client.wrap(s),
            )
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "anytls tls wrap timed out",
                )
            })??
        } else {
            s
        };

        if let Some(transport) = self.opts.transport.as_ref() {
            tokio::time::timeout(
                session::SESSION_SEND_TIMEOUT,
                transport.wrap(s),
            )
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "anytls transport wrap timed out",
                )
            })?
        } else {
            Ok(s)
        }
    }

    #[cfg(test)]
    async fn inner_proxy_stream(
        &self,
        s: AnyStream,
        sess: &Session,
    ) -> io::Result<AnyStream> {
        let s = self.wrap_transport(s).await?;
        self.open_anytls_stream(s, sess).await
    }

    /// Opens a multiplexed stream, reusing the newest healthy idle TLS
    /// session when available, otherwise dialing a fresh session.
    async fn open_pooled_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<AnyStream> {
        while let Some(idle) = self.pool.take_idle() {
            match idle.open_stream(sess).await {
                Ok(stream) => return Ok(Box::new(stream)),
                Err(err) => {
                    // `open_stream` closes the session on send failure, but
                    // close defensively here too: an idle session that just
                    // failed must never be retried or returned to the pool.
                    idle.close_from_pool();
                    debug!(
                        "anytls {}: idle session unusable: {}",
                        self.opts.name, err
                    );
                }
            }
        }
        let raw = connector
            .connect_stream(
                resolver,
                self.opts.server.as_str(),
                self.opts.port,
                sess.iface.as_ref(),
                sess.so_mark,
            )
            .await?;
        let wrapped = self.wrap_transport(raw).await?;
        let stream = session::MuxSession::start(
            self.opts.name.clone(),
            Arc::clone(&self.pool),
            wrapped,
            &self.password_sha256,
            sess,
        )
        .await?;
        Ok(Box::new(stream))
    }

    #[cfg(test)]
    async fn open_anytls_stream(
        &self,
        mut stream: AnyStream,
        sess: &Session,
    ) -> io::Result<AnyStream> {
        // Build the ENTIRE handshake in one buffer so it is sent as a single
        // TLS application-data record.  sing-box reads the first record as a
        // complete auth packet; splitting the write across multiple records
        // causes it to get EOF while reading the padding-length field.
        //
        // The password hash and SETTINGS payload are fixed for the lifetime
        // of the handler, so nothing is hashed or `format!`ed here. The
        // SOCKS5 address is at most 1+1+255+2 bytes; encode it on the stack
        // first so the handshake buffer can be allocated at its exact size.
        const ADDR_BUF_LEN: usize = 260;
        let mut addr_buf = [0u8; ADDR_BUF_LEN];
        let mut addr_slice = &mut addr_buf[..];
        sess.destination.write_buf(&mut addr_slice);
        let addr_len = ADDR_BUF_LEN - addr_slice.len();
        let addr = &addr_buf[..addr_len];

        let settings_len =
            CLIENT_SETTINGS_PREFIX.len() + CLIENT_PADDING_SCHEME_MD5.len();
        let mut handshake = BytesMut::with_capacity(
            32 + 2 + (7 + settings_len) + 7 + (7 + addr_len),
        );
        // sha256(password) – 32 B
        handshake.put_slice(&self.password_sha256);
        handshake.put_u16(0); // padding0 length = 0 (no padding)
        handshake.put_slice(&encode_header(
            CMD_SETTINGS,
            0,
            settings_len as u16,
        ));
        handshake.put_slice(CLIENT_SETTINGS_PREFIX.as_bytes());
        handshake.put_slice(CLIENT_PADDING_SCHEME_MD5.as_bytes());
        handshake.put_slice(&encode_header(CMD_SYN, STREAM_ID, 0));
        handshake.put_slice(&encode_header(
            CMD_PSH,
            STREAM_ID,
            addr_len as u16,
        ));
        handshake.put_slice(addr);

        stream.write_all(&handshake).await?;
        stream.flush().await?;

        let (remote_read, remote_write) = tokio::io::split(stream);
        let app_stream: AnyStream = Box::new(single_stream::AnyTlsStream::new(
            self.opts.name.clone(),
            remote_read,
            remote_write,
        ));
        Ok(app_stream)
    }

    #[cfg(test)]
    async fn write_frame(
        writer: &mut (impl AsyncWrite + Unpin),
        command: u8,
        stream_id: u32,
        data: &[u8],
    ) -> io::Result<()> {
        if data.len() > u16::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "anytls frame payload exceeds 65535 bytes",
            ));
        }
        let header = encode_header(command, stream_id, data.len() as u16);
        writer.write_all(&header).await?;
        if !data.is_empty() {
            writer.write_all(data).await?;
        }
        Ok(())
    }

    #[cfg(test)]
    async fn read_frame(
        reader: &mut (impl AsyncRead + Unpin),
    ) -> io::Result<(u8, u32, Vec<u8>)> {
        use tokio::io::AsyncReadExt;
        let mut header = [0u8; 7];
        reader.read_exact(&mut header).await?;
        let (command, stream_id, data_len) = decode_header(&header);
        let data_len = data_len as usize;
        let mut data = vec![0u8; data_len];
        if data_len > 0 {
            reader.read_exact(&mut data).await?;
        }
        Ok((command, stream_id, data))
    }

    fn encode_uot_connect_request(dst_addr: &crate::session::SocksAddr) -> BytesMut {
        let mut request = BytesMut::new();
        request.put_u8(1); // isConnect = true (UoT v2 connect mode)
        dst_addr.write_buf(&mut request);
        request
    }
}

#[async_trait]
impl OutboundHandler for Handler {
    fn name(&self) -> &str {
        &self.opts.name
    }

    fn server_name(&self) -> Option<&str> {
        Some(&self.opts.server)
    }

    fn proto(&self) -> OutboundType {
        OutboundType::Anytls
    }

    async fn support_udp(&self) -> bool {
        self.opts.udp
    }

    async fn connect_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<BoxedInstrumentedStream> {
        let dialer = self.connector.read().await;

        if let Some(dialer) = dialer.as_ref() {
            debug!("{:?} is connecting via {:?}", self, dialer);
        }

        self.connect_stream_with_connector(
            sess,
            resolver,
            dialer
                .as_ref()
                .unwrap_or(&GLOBAL_DIRECT_CONNECTOR.clone())
                .as_ref(),
        )
        .await
    }

    async fn connect_datagram(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<BoxedInstrumentedDatagram> {
        let dialer = self.connector.read().await;

        if let Some(dialer) = dialer.as_ref() {
            debug!("{:?} is connecting via {:?}", self, dialer);
        }

        self.connect_datagram_with_connector(
            sess,
            resolver,
            dialer
                .as_ref()
                .unwrap_or(&GLOBAL_DIRECT_CONNECTOR.clone())
                .as_ref(),
        )
        .await
    }

    async fn support_connector(&self) -> ConnectorType {
        ConnectorType::All
    }

    async fn connect_stream_with_connector(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<BoxedInstrumentedStream> {
        let s = self.open_pooled_stream(sess, resolver, connector).await?;
        let chained = InstrumentedStreamWrapper::new(s);
        chained.append_to_chain(self.name()).await;
        Ok(Box::new(chained))
    }

    async fn connect_datagram_with_connector(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<BoxedInstrumentedDatagram> {
        // AnyTLS UDP follows udp-over-tcp v2:
        // 1) open stream to sp.v2.udp-over-tcp.arpa
        // 2) send connect request (isConnect + real udp destination)
        // 3) exchange length-prefixed udp payloads.
        let mut proxy_sess = sess.clone();
        proxy_sess.destination = crate::session::SocksAddr::try_from((
            Self::UDP_OVER_TCP_V2_MAGIC_ADDR.to_owned(),
            0,
        ))?;

        let mut stream = self
            .open_pooled_stream(&proxy_sess, resolver, connector)
            .await?;
        let request = Self::encode_uot_connect_request(&sess.destination);
        stream.write_all(&request).await?;
        stream.flush().await?;

        let datagram = OutboundDatagramAnytls::new(stream, sess.destination.clone());
        let chained =
            crate::app::dispatcher::InstrumentedDatagramWrapper::new(datagram);
        chained.append_to_chain(self.name()).await;
        Ok(Box::new(chained))
    }

    fn try_as_plain_handler(&self) -> Option<&dyn PlainProxyAPIResponse> {
        Some(self as _)
    }
}

#[async_trait]
impl PlainProxyAPIResponse for Handler {
    async fn as_map(&self) -> HashMap<String, Box<dyn ErasedSerialize + Send>> {
        let mut m = HashMap::new();
        m.insert("server".to_owned(), Box::new(self.opts.server.clone()) as _);
        m.insert("port".to_owned(), Box::new(self.opts.port) as _);
        m.insert(
            "password".to_owned(),
            Box::new(self.opts.password.clone()) as _,
        );
        if self.opts.tls.is_some() {
            m.insert("tls".to_owned(), Box::new(true) as _);
        }
        m
    }
}

#[cfg(test)]
mod tests {
    use bytes::BytesMut;
    use futures::{SinkExt, StreamExt};
    use sha2::{Digest, Sha256};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::*;
    use crate::{
        proxy::datagram::UdpPacket,
        session::{Session, SocksAddr},
    };

    #[cfg(docker_test)]
    use std::io::Write;

    #[cfg(docker_test)]
    use crate::{
        proxy::{
            transport::{self, TransportLayer},
            utils::test_utils::{
                Suite,
                config_helper::test_config_base_dir,
                consts::{IMAGE_SINGBOX, LOCAL_ADDR},
                docker_runner::{
                    DockerTestRunner, DockerTestRunnerBuilder, alloc_docker_port,
                },
                run_test_suites_and_cleanup,
            },
        },
        tests::initialize,
    };

    #[cfg(docker_test)]
    const ANYTLS_SERVER_CONFIG: &str = r#"{
    "log": {
        "level": "info"
    },
    "inbounds": [
        {
            "type": "anytls",
            "tag": "anytls-in",
            "listen": "0.0.0.0",
            "listen_port": 10002,
            "users": [
                {
                    "name": "user",
                    "password": "example"
                }
            ],
            "padding_scheme": ["stop=0"],
            "tls": {
                "enabled": true,
                "certificate_path": "/etc/ssl/v2ray/fullchain.pem",
                "key_path": "/etc/ssl/v2ray/privkey.pem"
            }
        }
    ],
    "outbounds": [
        {
            "type": "direct",
            "tag": "direct"
        }
    ]
}"#;

    fn make_handler(udp: bool, with_tls: bool) -> Handler {
        use crate::proxy::transport::{TlsClient, TransportLayer};
        Handler::new(HandlerOptions {
            name: "test".to_owned(),
            common_opts: Default::default(),
            server: "127.0.0.1".to_owned(),
            port: 10002,
            password: "secret".to_owned(),
            udp,
            tls: if with_tls {
                Some(TransportLayer::Tls(
                    TlsClient::new(
                        true,
                        "example.org".to_owned(),
                        None,
                        None,
                        None,
                        None,
                    )
                    .expect("failed to create TLS client"),
                ))
            } else {
                None
            },
            transport: None,
            idle_session_check_interval: None,
            idle_session_timeout: None,
            min_idle_session: None,
        })
    }

    async fn read_frame_raw(
        r: &mut (impl AsyncReadExt + Unpin),
    ) -> (u8, u32, Vec<u8>) {
        let cmd = r.read_u8().await.unwrap();
        let sid = r.read_u32().await.unwrap();
        let len = r.read_u16().await.unwrap() as usize;
        let mut data = vec![0u8; len];
        if len > 0 {
            r.read_exact(&mut data).await.unwrap();
        }
        (cmd, sid, data)
    }

    #[test]
    fn test_encode_uot_connect_request() {
        let dst = SocksAddr::try_from(("1.1.1.1".to_owned(), 53)).unwrap();
        let req = Handler::encode_uot_connect_request(&dst);

        assert_eq!(req[0], 1);
        let parsed = SocksAddr::try_from(&req[1..]).unwrap();
        assert_eq!(parsed, dst);
    }

    #[test]
    fn test_encode_uot_connect_request_domain() {
        let dst = SocksAddr::try_from(("example.com".to_owned(), 80)).unwrap();
        let req = Handler::encode_uot_connect_request(&dst);

        assert_eq!(req[0], 1);
        let parsed = SocksAddr::try_from(&req[1..]).unwrap();
        assert_eq!(parsed, dst);
    }

    #[tokio::test]
    async fn test_handler_proto() {
        let h = make_handler(false, false);
        assert!(matches!(h.proto(), OutboundType::Anytls));
        assert_eq!(h.name(), "test");
    }

    #[tokio::test]
    async fn test_handler_support_udp_true() {
        let h = make_handler(true, false);
        assert!(h.support_udp().await);
    }

    #[tokio::test]
    async fn test_handler_support_udp_false() {
        let h = make_handler(false, false);
        assert!(!h.support_udp().await);
    }

    #[tokio::test]
    async fn test_as_map_required_fields() {
        let h = make_handler(false, false);
        let map = h.as_map().await;
        assert!(map.contains_key("server"));
        assert!(map.contains_key("port"));
        assert!(map.contains_key("password"));
        assert!(!map.contains_key("tls"), "tls absent when None");
    }

    #[tokio::test]
    async fn test_as_map_optional_flags() {
        let h = make_handler(true, true);
        let map = h.as_map().await;
        assert!(map.contains_key("tls"), "tls present when Some");
    }

    // ---- write_frame / read_frame tests ----

    #[tokio::test]
    async fn test_write_read_frame_roundtrip() {
        let (mut a, mut b) = duplex(4096);
        Handler::write_frame(&mut a, CMD_PSH, STREAM_ID, b"hello")
            .await
            .unwrap();
        let (cmd, sid, data) = Handler::read_frame(&mut b).await.unwrap();
        assert_eq!(cmd, CMD_PSH);
        assert_eq!(sid, STREAM_ID);
        assert_eq!(data, b"hello");
    }

    #[tokio::test]
    async fn test_write_frame_empty_payload() {
        let (mut a, mut b) = duplex(4096);
        Handler::write_frame(&mut a, CMD_SYN, STREAM_ID, &[])
            .await
            .unwrap();
        let (cmd, sid, data) = Handler::read_frame(&mut b).await.unwrap();
        assert_eq!(cmd, CMD_SYN);
        assert_eq!(sid, STREAM_ID);
        assert!(data.is_empty());
    }

    #[tokio::test]
    async fn test_write_frame_rejects_oversized_payload() {
        let (mut a, _b) = duplex(4096);
        let oversized = vec![0u8; u16::MAX as usize + 1];
        let err = Handler::write_frame(&mut a, CMD_PSH, STREAM_ID, &oversized)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    // ---- open_anytls_stream tests ----

    #[tokio::test]
    async fn test_open_anytls_stream_sends_handshake() {
        let h = make_handler(false, false);
        let dst = SocksAddr::try_from(("1.2.3.4".to_owned(), 80)).unwrap();
        let sess = Session {
            destination: dst.clone(),
            ..Default::default()
        };
        let (client, mut server) = duplex(65536);

        let _app = h.open_anytls_stream(Box::new(client), &sess).await.unwrap();

        // Password SHA256 hash
        let mut hash_buf = [0u8; 32];
        server.read_exact(&mut hash_buf).await.unwrap();
        assert_eq!(&hash_buf, Sha256::digest(b"secret").as_slice());

        // Reserved u16(0)
        assert_eq!(server.read_u16().await.unwrap(), 0);

        // SETTINGS frame (stream_id = 0) — v2 protocol with padding-md5
        let (cmd, sid, data) = read_frame_raw(&mut server).await;
        assert_eq!(cmd, CMD_SETTINGS);
        assert_eq!(sid, 0);
        let settings_str = String::from_utf8(data).unwrap();
        assert!(settings_str.starts_with("v=2"), "settings must use v=2");
        assert!(
            settings_str.contains("padding-md5="),
            "settings must include padding-md5"
        );
        assert!(
            settings_str.contains(CLIENT_PADDING_SCHEME_MD5),
            "padding-md5 must match our scheme"
        );

        // SYN frame
        let (cmd, sid, data) = read_frame_raw(&mut server).await;
        assert_eq!(cmd, CMD_SYN);
        assert_eq!(sid, STREAM_ID);
        assert!(data.is_empty());

        // PSH frame carries the destination address
        let (cmd, sid, data) = read_frame_raw(&mut server).await;
        assert_eq!(cmd, CMD_PSH);
        assert_eq!(sid, STREAM_ID);
        let mut expected = BytesMut::new();
        dst.write_buf(&mut expected);
        assert_eq!(data, expected.to_vec());
    }

    #[tokio::test]
    async fn test_open_anytls_stream_relays_data() {
        let h = make_handler(false, false);
        let sess = Session {
            destination: SocksAddr::try_from(("1.2.3.4".to_owned(), 80)).unwrap(),
            ..Default::default()
        };
        let (client, mut server) = duplex(65536);

        let mut app = h.open_anytls_stream(Box::new(client), &sess).await.unwrap();

        // Drain the initial handshake bytes from server side.
        let mut hash_buf = [0u8; 32];
        server.read_exact(&mut hash_buf).await.unwrap();
        server.read_u16().await.unwrap();
        read_frame_raw(&mut server).await; // SETTINGS
        read_frame_raw(&mut server).await; // SYN
        read_frame_raw(&mut server).await; // PSH (dest)

        // Send a PSH frame from server → client; verify app stream receives it.
        let payload = b"response data";
        Handler::write_frame(&mut server, CMD_PSH, STREAM_ID, payload)
            .await
            .unwrap();

        let mut recv_buf = vec![0u8; payload.len()];
        app.read_exact(&mut recv_buf).await.unwrap();
        assert_eq!(recv_buf, payload);
    }

    #[tokio::test]
    async fn test_open_anytls_stream_handles_control_and_fin() {
        let h = make_handler(false, false);
        let sess = Session {
            destination: SocksAddr::try_from(("1.2.3.4".to_owned(), 80)).unwrap(),
            ..Default::default()
        };
        let (client, mut server) = duplex(65536);
        let mut app = h.open_anytls_stream(Box::new(client), &sess).await.unwrap();

        // Drain handshake.
        let mut hash_buf = [0u8; 32];
        server.read_exact(&mut hash_buf).await.unwrap();
        server.read_u16().await.unwrap();
        read_frame_raw(&mut server).await;
        read_frame_raw(&mut server).await;
        read_frame_raw(&mut server).await;

        // Ignored frame on another stream id, then SETTINGS and SERVER_SETTINGS
        // control frames, then PSH data split over two frames, then FIN.
        Handler::write_frame(&mut server, CMD_PSH, 7, b"wrong stream")
            .await
            .unwrap();
        Handler::write_frame(&mut server, CMD_SETTINGS, 0, b"v=2")
            .await
            .unwrap();
        Handler::write_frame(&mut server, 10, 0, &[1, 2, 3, 4])
            .await
            .unwrap();
        Handler::write_frame(&mut server, CMD_PSH, STREAM_ID, b"hello ")
            .await
            .unwrap();
        Handler::write_frame(&mut server, CMD_PSH, STREAM_ID, b"world")
            .await
            .unwrap();
        Handler::write_frame(&mut server, CMD_FIN, STREAM_ID, &[])
            .await
            .unwrap();

        let mut recv = Vec::new();
        app.read_to_end(&mut recv).await.unwrap();
        assert_eq!(recv, b"hello world");

        // Stream stays at EOF on further reads.
        let mut extra = [0u8; 8];
        assert_eq!(app.read(&mut extra).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn test_open_anytls_stream_shutdown_sends_fin() {
        let h = make_handler(false, false);
        let sess = Session {
            destination: SocksAddr::try_from(("1.2.3.4".to_owned(), 80)).unwrap(),
            ..Default::default()
        };
        let (client, mut server) = duplex(65536);
        let mut app = h.open_anytls_stream(Box::new(client), &sess).await.unwrap();

        let mut hash_buf = [0u8; 32];
        server.read_exact(&mut hash_buf).await.unwrap();
        server.read_u16().await.unwrap();
        read_frame_raw(&mut server).await;
        read_frame_raw(&mut server).await;
        read_frame_raw(&mut server).await;

        app.write_all(b"payload").await.unwrap();
        app.flush().await.unwrap();
        app.shutdown().await.unwrap();

        let (cmd, sid, data) = read_frame_raw(&mut server).await;
        assert_eq!(cmd, CMD_PSH);
        assert_eq!(sid, STREAM_ID);
        assert_eq!(data, b"payload");

        let (cmd, sid, data) = read_frame_raw(&mut server).await;
        assert_eq!(cmd, CMD_FIN);
        assert_eq!(sid, STREAM_ID);
        assert!(data.is_empty());
    }

    #[tokio::test]
    async fn test_open_anytls_stream_splits_large_writes() {
        let h = make_handler(false, false);
        let sess = Session {
            destination: SocksAddr::try_from(("1.2.3.4".to_owned(), 80)).unwrap(),
            ..Default::default()
        };
        let (client, mut server) = duplex(256 * 1024);
        let mut app = h.open_anytls_stream(Box::new(client), &sess).await.unwrap();

        let mut hash_buf = [0u8; 32];
        server.read_exact(&mut hash_buf).await.unwrap();
        server.read_u16().await.unwrap();
        read_frame_raw(&mut server).await;
        read_frame_raw(&mut server).await;
        read_frame_raw(&mut server).await;

        // One write larger than a single frame must be split into frames whose
        // header + payload fits one 16 KiB TLS record.
        let payload: Vec<u8> = (0..MAX_FRAME_PAYLOAD * 2 + 100)
            .map(|i| (i % 251) as u8)
            .collect();
        let writer = async {
            app.write_all(&payload).await.unwrap();
            app.flush().await.unwrap();
            app
        };
        let reader = async {
            let mut received = Vec::with_capacity(payload.len());
            while received.len() < payload.len() {
                let (cmd, sid, data) = read_frame_raw(&mut server).await;
                assert_eq!(cmd, CMD_PSH);
                assert_eq!(sid, STREAM_ID);
                assert!(
                    data.len() <= MAX_FRAME_PAYLOAD,
                    "frame payload {} exceeds one TLS record",
                    data.len()
                );
                received.extend_from_slice(&data);
            }
            received
        };
        let (_app, received) = tokio::join!(writer, reader);
        assert_eq!(received, payload);
    }

    #[tokio::test]
    async fn test_open_anytls_stream_alert_errors() {
        let h = make_handler(false, false);
        let sess = Session {
            destination: SocksAddr::try_from(("1.2.3.4".to_owned(), 80)).unwrap(),
            ..Default::default()
        };
        let (client, mut server) = duplex(65536);
        let mut app = h.open_anytls_stream(Box::new(client), &sess).await.unwrap();

        let mut hash_buf = [0u8; 32];
        server.read_exact(&mut hash_buf).await.unwrap();
        server.read_u16().await.unwrap();
        read_frame_raw(&mut server).await;
        read_frame_raw(&mut server).await;
        read_frame_raw(&mut server).await;

        Handler::write_frame(&mut server, CMD_ALERT, STREAM_ID, b"boom")
            .await
            .unwrap();
        let mut recv = [0u8; 8];
        let err = app.read(&mut recv).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
    }

    #[tokio::test]
    async fn test_open_anytls_stream_fragmented_header() {
        let h = make_handler(false, false);
        let sess = Session {
            destination: SocksAddr::try_from(("1.2.3.4".to_owned(), 80)).unwrap(),
            ..Default::default()
        };
        let (client, mut server) = duplex(65536);
        let mut app = h.open_anytls_stream(Box::new(client), &sess).await.unwrap();

        let mut hash_buf = [0u8; 32];
        server.read_exact(&mut hash_buf).await.unwrap();
        server.read_u16().await.unwrap();
        read_frame_raw(&mut server).await;
        read_frame_raw(&mut server).await;
        read_frame_raw(&mut server).await;

        let header = encode_header(CMD_PSH, STREAM_ID, 6);
        server.write_all(&header[..3]).await.unwrap();
        server.flush().await.unwrap();
        let writer = async {
            server.write_all(&header[3..]).await.unwrap();
            server.write_all(b"abcdef").await.unwrap();
            server.flush().await.unwrap();
        };
        let reader = async {
            let mut recv = [0u8; 6];
            app.read_exact(&mut recv).await.unwrap();
            recv
        };
        let (_, recv) = tokio::join!(writer, reader);
        assert_eq!(&recv, b"abcdef");
    }

    #[tokio::test]
    async fn test_inner_proxy_stream_sends_handshake() {
        // Tests inner_proxy_stream with no TLS and no transport — exercises
        // the full code path through inner_proxy_stream → open_anytls_stream.
        let h = make_handler(false, false);
        let dst = SocksAddr::try_from(("1.2.3.4".to_owned(), 80)).unwrap();
        let sess = Session {
            destination: dst,
            ..Default::default()
        };
        let (client, mut server) = duplex(65536);

        let _app = h.inner_proxy_stream(Box::new(client), &sess).await.unwrap();

        // Verify the password hash is the first thing written.
        let mut hash_buf = [0u8; 32];
        server.read_exact(&mut hash_buf).await.unwrap();
        assert_eq!(&hash_buf, Sha256::digest(b"secret").as_slice());
    }

    // ---- datagram framing tests ----

    #[tokio::test]
    async fn test_datagram_write_length_prefix() {
        let target = SocksAddr::try_from(("1.1.1.1".to_owned(), 53)).unwrap();
        let (client, mut server) = duplex(4096);
        let mut dg = datagram::OutboundDatagramAnytls::new(Box::new(client), target);

        let payload = b"hello world";
        dg.send(UdpPacket {
            data: payload.to_vec(),
            src_addr: SocksAddr::any_ipv4(),
            dst_addr: SocksAddr::any_ipv4(),
            inbound_user: None,
        })
        .await
        .unwrap();

        // The wire format is: 2-byte big-endian length followed by payload.
        let mut raw = vec![0u8; 2 + payload.len()];
        server.read_exact(&mut raw).await.unwrap();
        assert_eq!(u16::from_be_bytes([raw[0], raw[1]]) as usize, payload.len());
        assert_eq!(&raw[2..], payload);
    }

    #[tokio::test]
    async fn test_datagram_roundtrip() {
        let target = SocksAddr::try_from(("1.1.1.1".to_owned(), 53)).unwrap();
        let payload = b"roundtrip payload";

        // Build a raw response (length-prefixed) that the server "sends back".
        let mut wire = Vec::new();
        wire.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        wire.extend_from_slice(payload);

        let (client, mut server) = duplex(4096);
        let mut dg =
            datagram::OutboundDatagramAnytls::new(Box::new(client), target.clone());

        server.write_all(&wire).await.unwrap();

        let pkt = dg.next().await.expect("should receive a packet");
        assert_eq!(pkt.data, payload);
        assert_eq!(pkt.src_addr, target);
    }

    #[tokio::test]
    async fn test_datagram_oversized_packet_rejected() {
        let target = SocksAddr::try_from(("1.1.1.1".to_owned(), 53)).unwrap();
        let (client, _server) = duplex(4096);
        let mut dg = datagram::OutboundDatagramAnytls::new(Box::new(client), target);

        let oversized = vec![0u8; u16::MAX as usize + 1];
        let result = dg
            .send(UdpPacket {
                data: oversized,
                src_addr: SocksAddr::any_ipv4(),
                dst_addr: SocksAddr::any_ipv4(),
                inbound_user: None,
            })
            .await;
        assert!(
            result.is_err(),
            "sending oversized packet should return an error"
        );
    }

    // ---- multiplexed session tests ----

    async fn drain_handshake(server: &mut (impl AsyncReadExt + Unpin)) {
        let mut hash_buf = [0u8; 32];
        server.read_exact(&mut hash_buf).await.unwrap();
        assert_eq!(&hash_buf, Sha256::digest(b"secret").as_slice());
        assert_eq!(server.read_u16().await.unwrap(), 0);
        let (cmd, sid, _) = read_frame_raw(server).await;
        assert_eq!(cmd, CMD_SETTINGS);
        assert_eq!(sid, 0);
    }

    fn mk_sess(dst: (&str, u16)) -> Session {
        Session {
            destination: SocksAddr::try_from((dst.0.to_owned(), dst.1)).unwrap(),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn test_mux_reuses_idle_session_for_new_stream() {
        let h = make_handler(false, false);
        let sess1 = mk_sess(("1.2.3.4", 80));
        let sess2 = mk_sess(("5.6.7.8", 443));
        let (client, mut server) = duplex(65536);
        let mut s1 = session::MuxSession::start(
            "test".to_owned(),
            Arc::clone(&h.pool),
            Box::new(client),
            &h.password_sha256,
            &sess1,
        )
        .await
        .unwrap();
        drain_handshake(&mut server).await;
        let (cmd, sid, data) = read_frame_raw(&mut server).await;
        assert_eq!((cmd, sid), (CMD_SYN, 1));
        assert!(data.is_empty());
        let (cmd, sid, data) = read_frame_raw(&mut server).await;
        assert_eq!((cmd, sid), (CMD_PSH, 1));
        let mut expected = BytesMut::new();
        sess1.destination.write_buf(&mut expected);
        assert_eq!(data, expected.to_vec());

        // server -> client data + FIN ends stream 1 and returns session to idle pool
        Handler::write_frame(&mut server, CMD_PSH, 1, b"one").await.unwrap();
        Handler::write_frame(&mut server, CMD_FIN, 1, &[]).await.unwrap();
        let mut recv = Vec::new();
        s1.read_to_end(&mut recv).await.unwrap();
        assert_eq!(recv, b"one");
        drop(s1);
        // drop sends a FIN for sid 1; consume it
        loop {
            let (cmd, sid, _) = read_frame_raw(&mut server).await;
            if cmd == CMD_FIN && sid == 1 {
                break;
            }
        }
        let idle = h.pool.take_idle().expect("session should be idle");
        let mut s2 = idle.open_stream(&sess2).await.unwrap();
        let (cmd, sid, data) = read_frame_raw(&mut server).await;
        assert_eq!((cmd, sid), (CMD_SYN, 2));
        assert!(data.is_empty());
        let (cmd, sid, data) = read_frame_raw(&mut server).await;
        assert_eq!((cmd, sid), (CMD_PSH, 2));
        let mut expected = BytesMut::new();
        sess2.destination.write_buf(&mut expected);
        assert_eq!(data, expected.to_vec());

        s2.write_all(b"two").await.unwrap();
        s2.flush().await.unwrap();
        let (cmd, sid, data) = read_frame_raw(&mut server).await;
        assert_eq!((cmd, sid), (CMD_PSH, 2));
        assert_eq!(data, b"two");
        Handler::write_frame(&mut server, CMD_PSH, 2, b"resp")
            .await
            .unwrap();
        let mut buf = [0u8; 4];
        s2.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"resp");
    }

    /// A remote FIN only ends the inbound half: the local write half may still
    /// be uploading, so the session must stay active until the local stream is
    /// dropped, and only then return to the idle pool.
    #[tokio::test]
    async fn test_mux_remote_fin_keeps_session_active_until_local_drop() {
        let h = make_handler(false, false);
        let sess = mk_sess(("1.2.3.4", 80));
        let (client, mut server) = duplex(65536);
        let mut s1 = session::MuxSession::start(
            "test".to_owned(),
            Arc::clone(&h.pool),
            Box::new(client),
            &h.password_sha256,
            &sess,
        )
        .await
        .unwrap();
        drain_handshake(&mut server).await;
        read_frame_raw(&mut server).await; // SYN 1
        read_frame_raw(&mut server).await; // PSH 1 dest

        // Server sends data then half-closes (FIN).
        Handler::write_frame(&mut server, CMD_PSH, 1, b"one")
            .await
            .unwrap();
        Handler::write_frame(&mut server, CMD_FIN, 1, &[]).await.unwrap();

        let mut recv = Vec::new();
        s1.read_to_end(&mut recv).await.unwrap();
        assert_eq!(recv, b"one");

        // Local half is still open: the session must not be idle yet.
        assert!(
            h.pool.take_idle().is_none(),
            "remote FIN must not release the active slot while the local stream lives"
        );

        // Local upload still works after the remote FIN.
        s1.write_all(b"tail").await.unwrap();
        s1.flush().await.unwrap();
        let (cmd, sid, data) = read_frame_raw(&mut server).await;
        assert_eq!((cmd, sid), (CMD_PSH, 1));
        assert_eq!(data, b"tail");

        drop(s1);
        // Drop enqueues a FIN for sid 1; consume it.
        loop {
            let (cmd, sid, _) = read_frame_raw(&mut server).await;
            if cmd == CMD_FIN && sid == 1 {
                break;
            }
        }
        assert!(
            h.pool.take_idle().is_some(),
            "dropping the local stream should return the session to the pool"
        );
    }

    #[tokio::test]
    async fn test_mux_heartbeat_and_synack_error() {
        let h = make_handler(false, false);
        let sess = mk_sess(("1.2.3.4", 80));
        let (client, mut server) = duplex(65536);
        let mut s1 = session::MuxSession::start(
            "test".to_owned(),
            Arc::clone(&h.pool),
            Box::new(client),
            &h.password_sha256,
            &sess,
        )
        .await
        .unwrap();
        drain_handshake(&mut server).await;
        read_frame_raw(&mut server).await; // SYN 1
        read_frame_raw(&mut server).await; // PSH 1 dest

        // Heartbeat request must be answered with a HeartResponse on the same sid.
        Handler::write_frame(&mut server, CMD_HEART_REQUEST, 0, &[])
            .await
            .unwrap();
        let (cmd, sid, data) = read_frame_raw(&mut server).await;
        assert_eq!((cmd, sid), (CMD_HEART_RESPONSE, 0));
        assert!(data.is_empty());

        // Non-empty SYNACK closes that stream with an error.
        Handler::write_frame(&mut server, CMD_SYNACK, 1, b"denied")
            .await
            .unwrap();
        let mut buf = [0u8; 4];
        let err = s1.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
        drop(s1);
        // Drop after a failed stream still emits a FIN for sid 1.
        loop {
            let (cmd, sid, _) = read_frame_raw(&mut server).await;
            if cmd == CMD_FIN && sid == 1 {
                break;
            }
        }
    }

    #[tokio::test]
    async fn test_mux_shutdown_sends_fin_keeps_session_idle() {
        let h = make_handler(false, false);
        let sess1 = mk_sess(("1.2.3.4", 80));
        let sess2 = mk_sess(("5.6.7.8", 443));
        let (client, mut server) = duplex(65536);
        let mut s1 = session::MuxSession::start(
            "test".to_owned(),
            Arc::clone(&h.pool),
            Box::new(client),
            &h.password_sha256,
            &sess1,
        )
        .await
        .unwrap();
        drain_handshake(&mut server).await;
        read_frame_raw(&mut server).await;
        read_frame_raw(&mut server).await;

        s1.write_all(b"payload").await.unwrap();
        s1.flush().await.unwrap();
        s1.shutdown().await.unwrap();
        let (cmd, sid, data) = read_frame_raw(&mut server).await;
        assert_eq!((cmd, sid), (CMD_PSH, 1));
        assert_eq!(data, b"payload");
        let (cmd, sid, data) = read_frame_raw(&mut server).await;
        assert_eq!((cmd, sid), (CMD_FIN, 1));
        assert!(data.is_empty());

        // Remote FIN completes stream 1; the TLS session stays usable.
        Handler::write_frame(&mut server, CMD_FIN, 1, &[]).await.unwrap();
        let mut extra = [0u8; 4];
        assert_eq!(s1.read(&mut extra).await.unwrap(), 0);
        drop(s1);
        let idle = h.pool.take_idle().expect("session should be idle");
        let mut s2 = idle.open_stream(&sess2).await.unwrap();
        let (cmd, sid, _) = read_frame_raw(&mut server).await;
        assert_eq!((cmd, sid), (CMD_SYN, 2));
        let (cmd, sid, _) = read_frame_raw(&mut server).await;
        assert_eq!((cmd, sid), (CMD_PSH, 2));
        Handler::write_frame(&mut server, CMD_PSH, 2, b"ok")
            .await
            .unwrap();
        s2.read_exact(&mut extra[..2]).await.unwrap();
        assert_eq!(&extra[..2], b"ok");
    }

    // ---- docker integration tests ----

    #[cfg(docker_test)]
    async fn get_runner(host_port: u16) -> anyhow::Result<DockerTestRunner> {
        let test_config_dir = test_config_base_dir();
        let cert = test_config_dir.join("certs/example.org.pem");
        let key = test_config_dir.join("certs/example.org-key.pem");

        let mut tmp = tempfile::NamedTempFile::new()?;
        tmp.write_all(ANYTLS_SERVER_CONFIG.as_bytes())?;

        let result = DockerTestRunnerBuilder::new()
            .image(IMAGE_SINGBOX)
            .cmd(&["run", "-c", "/etc/sing-box/config.json"])
            .mounts(&[
                (tmp.path().to_str().unwrap(), "/etc/sing-box/config.json"),
                (cert.to_str().unwrap(), "/etc/ssl/v2ray/fullchain.pem"),
                (key.to_str().unwrap(), "/etc/ssl/v2ray/privkey.pem"),
            ])
            .host_port(host_port, 10002)
            .build()
            .await;
        drop(tmp);
        result
    }

    #[cfg(docker_test)]
    #[tokio::test]
    async fn test_anytls() -> anyhow::Result<()> {
        initialize();
        let host_port = alloc_docker_port();

        let tls = transport::TlsClient::new(
            true,
            "example.org".to_owned(),
            Some(vec!["http/1.1".to_owned(), "h2".to_owned()]),
            None,
            None,
            None,
        )
        .expect("failed to create TLS client");

        let runner = get_runner(host_port).await?;

        let opts = HandlerOptions {
            name: "test-anytls".to_owned(),
            common_opts: Default::default(),
            server: runner.container_ip().unwrap_or(LOCAL_ADDR.to_owned()),
            port: 10002,
            password: "example".to_owned(),
            udp: true,
            tls: Some(TransportLayer::Tls(tls)),
            transport: None,
            idle_session_check_interval: None,
            idle_session_timeout: None,
            min_idle_session: None,
        };
        let handler = Arc::new(Handler::new(opts));
        handler
            .register_connector(GLOBAL_DIRECT_CONNECTOR.clone())
            .await;
        run_test_suites_and_cleanup(handler, runner, Suite::all()).await
    }
}
