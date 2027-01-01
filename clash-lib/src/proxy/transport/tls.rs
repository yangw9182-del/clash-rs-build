use async_trait::async_trait;
use futures::ready;
use serde::Serialize;
use std::{
    fmt, io,
    pin::Pin,
    sync::{Arc, atomic::AtomicBool},
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::{
    Transport, VisionOptions,
    splice_tls::{RecordChunkIo, SplicableTlsStream},
};
use crate::{
    common::{
        errors::map_io_error,
        tls::{
            DefaultTlsVerifier, build_tls_client_config, shared_proxy_client_config,
        },
    },
    proxy::AnyStream,
};

/// Bytes read before enabling read-ahead buffering on a TLS transport.
/// Short requests and idle keep-alives stay at zero extra allocation, while
/// bulk downloads upgrade to a 24 KiB buffer so rustls's `read_tls` reads
/// pull full 16 KiB TLS records in a single syscall.
const READ_AHEAD_UPGRADE_BYTES: usize = 32 * 1024;
const READ_AHEAD_CAPACITY: usize = 24 * 1024;

/// Read-side lazy read-ahead buffer with zero-overhead write passthrough.
pub(super) struct LazyReadAhead<S> {
    inner: S,
    buf: Box<[u8]>,
    pos: usize,
    cap: usize,
    bytes_read: usize,
}

impl<S> LazyReadAhead<S> {
    pub(super) fn new(inner: S) -> Self {
        Self {
            inner,
            buf: Box::default(),
            pos: 0,
            cap: 0,
            bytes_read: 0,
        }
    }
}

impl<S: fmt::Debug> fmt::Debug for LazyReadAhead<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LazyReadAhead")
            .field("inner", &self.inner)
            .finish()
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for LazyReadAhead<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        if this.pos < this.cap {
            let n = (this.cap - this.pos).min(out.remaining());
            out.put_slice(&this.buf[this.pos..this.pos + n]);
            this.pos += n;
            return Poll::Ready(Ok(()));
        }

        if this.buf.is_empty() {
            if this.bytes_read < READ_AHEAD_UPGRADE_BYTES
                || out.remaining() >= READ_AHEAD_CAPACITY
            {
                let before = out.filled().len();
                ready!(Pin::new(&mut this.inner).poll_read(cx, out))?;
                let read = out.filled().len() - before;
                this.bytes_read = this.bytes_read.saturating_add(read);
                return Poll::Ready(Ok(()));
            }
            this.buf = vec![0u8; READ_AHEAD_CAPACITY].into_boxed_slice();
        }

        if out.remaining() >= this.buf.len() {
            return Pin::new(&mut this.inner).poll_read(cx, out);
        }

        let mut rb = ReadBuf::new(&mut this.buf);
        ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
        let n = rb.filled().len();
        if n == 0 {
            return Poll::Ready(Ok(()));
        }
        let take = n.min(out.remaining());
        out.put_slice(&this.buf[..take]);
        this.pos = take;
        this.cap = n;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for LazyReadAhead<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

impl<S: crate::proxy::ProxyStream> crate::proxy::ProxyStream for LazyReadAhead<S> {}

#[derive(Serialize, Clone, Default)]
pub struct TLSOptions {
    pub skip_cert_verify: bool,
    pub sni: String,
    pub alpn: Option<Vec<String>>,
    /// File path or inline PEM client certificate for mTLS.
    /// Must be set together with `tls_key`.
    pub tls_cert: Option<String>,
    /// File path or inline PEM client private key for mTLS.
    /// Must be set together with `tls_cert`.
    pub tls_key: Option<String>,
}

impl TryFrom<TLSOptions> for Client {
    type Error = io::Error;

    fn try_from(opt: TLSOptions) -> Result<Self, Self::Error> {
        Client::new(
            opt.skip_cert_verify,
            opt.sni,
            opt.alpn,
            None,
            opt.tls_cert.as_deref(),
            opt.tls_key.as_deref(),
        )
    }
}

pub struct Client {
    pub sni: String,
    pub expected_alpn: Option<String>,
    /// Cached connector built once at construction time.
    /// Sharing this across connections enables TLS session resumption
    /// (both TLS 1.2 session IDs/tickets and TLS 1.3 PSK resumption),
    /// which saves a full round-trip on every subsequent connection to the
    /// same proxy server.
    connector: tokio_rustls::TlsConnector,
}

impl Client {
    /// Create a new TLS client.
    ///
    /// When `tls_cert` and `tls_key` are both `Some`, mutual TLS (mTLS) is
    /// enabled: the client will present the given certificate to the server.
    /// Both must be either `None` (no client auth) or `Some` (mTLS); mixing
    /// them returns an error.
    pub fn new(
        skip_cert_verify: bool,
        sni: String,
        alpn: Option<Vec<String>>,
        expected_alpn: Option<String>,
        tls_cert: Option<&str>,
        tls_key: Option<&str>,
    ) -> io::Result<Self> {
        let alpn: Vec<Vec<u8>> = alpn
            .unwrap_or_default()
            .into_iter()
            .map(String::into_bytes)
            .collect();

        let tls_config = if tls_cert.is_none()
            && tls_key.is_none()
            && std::env::var_os("SSLKEYLOGFILE").is_none()
        {
            shared_proxy_client_config(skip_cert_verify, None, alpn)?
        } else {
            let verifier =
                Arc::new(DefaultTlsVerifier::new(None, skip_cert_verify));
            let mut tls_config =
                build_tls_client_config(verifier, tls_cert, tls_key)?;

            if !alpn.is_empty() {
                tls_config.alpn_protocols = alpn;
            }

            if std::env::var_os("SSLKEYLOGFILE").is_some() {
                tls_config.key_log = Arc::new(rustls::KeyLogFile::new());
            }
            Arc::new(tls_config)
        };

        let connector = tokio_rustls::TlsConnector::from(tls_config);

        Ok(Self {
            sni,
            expected_alpn,
            connector,
        })
    }
}

#[async_trait]
impl Transport for Client {
    async fn proxy_stream(&self, stream: AnyStream) -> io::Result<AnyStream> {
        let stream: AnyStream = Box::new(LazyReadAhead::new(stream));
        Ok(Box::new(self.connect_checked(stream).await?))
    }

    /// Same handshake, but splice-capable for `xtls-rprx-vision`: an Xray
    /// server leaves the outer TLS layer for its downlink exactly as it does
    /// behind Reality, so the stream is handed out with a `VisionOptions`
    /// read flag (see `reality::Client::proxy_stream_spliced`).
    async fn proxy_stream_spliced(
        &self,
        stream: AnyStream,
    ) -> io::Result<(AnyStream, Option<VisionOptions>)> {
        let read_flag = Arc::new(AtomicBool::new(false));
        let chunked: AnyStream =
            Box::new(RecordChunkIo::new(stream, Arc::clone(&read_flag)));
        let tls_stream = self.connect_checked(chunked).await?;
        let splicable = SplicableTlsStream::new(tls_stream, Arc::clone(&read_flag));
        let opts = VisionOptions { read_flag };
        Ok((Box::new(splicable), Some(opts)))
    }
}

impl Client {
    async fn connect_checked(
        &self,
        stream: AnyStream,
    ) -> io::Result<tokio_rustls::client::TlsStream<AnyStream>> {
        let dns_name =
            rustls::pki_types::ServerName::try_from(self.sni.as_str().to_owned())
                .map_err(map_io_error)?;

        self.connector
            .connect(dns_name, stream)
            .await
            .and_then(|x| {
                if let Some(expected_alpn) = self.expected_alpn.as_ref()
                    && x.get_ref().1.alpn_protocol()
                        != Some(expected_alpn.as_bytes())
                {
                    return Err(io::Error::other(format!(
                        "unexpected alpn protocol: {:?}, expected: {:?}",
                        x.get_ref().1.alpn_protocol(),
                        expected_alpn
                    )));
                }

                Ok(x)
            })
    }
}

impl<S: crate::proxy::ProxyStream> crate::proxy::ProxyStream
    for tokio_rustls::client::TlsStream<S>
{
}
impl<S: crate::proxy::ProxyStream> crate::proxy::ProxyStream
    for tokio_rustls::server::TlsStream<S>
{
}
