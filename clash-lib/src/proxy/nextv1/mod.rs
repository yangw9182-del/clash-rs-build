//! Next-V1 / Next-V2 outbound proxy.
//!
//! Next-V1 runs over TLS with ALPN `next-v1`, client certificates (mTLS),
//! and a custom ChaCha20-Poly1305 record layer (see `protocol.rs`).
//! Next-V2 is the multi-endpoint shell used by M78: it shares the same wire
//! protocol and simply tries a list of endpoints in priority order.

use std::{future::Future, io, net::IpAddr, sync::Arc};

use async_trait::async_trait;
use rustls::{
    DigitallySignedStruct, RootCertStore, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    pki_types::{CertificateDer, ServerName as PkiServerName, UnixTime},
};
use tracing::debug;

use crate::{
    app::{
        dispatcher::{
            BoxedInstrumentedDatagram, BoxedInstrumentedStream,
            InstrumentedDatagram, InstrumentedDatagramWrapper, InstrumentedStream,
            InstrumentedStreamWrapper,
        },
        dns::ThreadSafeDNSResolver,
        net::{OutboundInterface, SocketMark},
    },
    impl_default_connector,
    session::Session,
};

use super::{
    AnyStream, ConnectorType, DialWithConnector, HandlerCommonOptions,
    OutboundHandler, OutboundType,
    utils::{GLOBAL_DIRECT_CONNECTOR, RemoteConnector},
};

pub mod datagram;
mod protocol;
mod stream;

use datagram::{AssociationDialer, DatagramParams, OutboundDatagramNextV1};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub server: String,
    pub port: u16,
    pub priority: u32,
}

#[derive(Clone)]
pub struct TlsParams {
    pub password: String,
    pub padding_min: u16,
    pub padding_max: u16,
    pub udp: bool,
    pub is_v2: bool,
    /// Sorted by ascending priority.
    pub endpoints: Arc<Vec<Endpoint>>,
    pub tls_connector: Arc<tokio_rustls::TlsConnector>,
    pub last_good: Arc<tokio::sync::RwLock<Option<usize>>>,
    /// Optional DNS name used only for certificate verification. It is never
    /// sent as SNI (`enable_sni` is off in the TLS config).
    pub verify_name: Option<String>,
}

impl std::fmt::Debug for TlsParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsParams")
            .field("padding_min", &self.padding_min)
            .field("padding_max", &self.padding_max)
            .field("udp", &self.udp)
            .field("is_v2", &self.is_v2)
            .field("endpoints", &self.endpoints.len())
            .finish_non_exhaustive()
    }
}

pub struct HandlerOptions {
    pub name: String,
    pub common_opts: HandlerCommonOptions,
    pub tls: TlsParams,
}

pub struct Handler {
    opts: HandlerOptions,
    connector: tokio::sync::RwLock<Option<Arc<dyn RemoteConnector>>>,
}

impl_default_connector!(Handler);

impl std::fmt::Debug for Handler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NextV1")
            .field("name", &self.opts.name)
            .finish()
    }
}

impl Handler {
    pub fn new(opts: HandlerOptions) -> Self {
        Self {
            opts,
            connector: Default::default(),
        }
    }
}

async fn dial_tls_once(
    params: &TlsParams,
    connector: &dyn RemoteConnector,
    resolver: ThreadSafeDNSResolver,
    ep: &Endpoint,
    iface: Option<&OutboundInterface>,
    mark: Option<SocketMark>,
) -> io::Result<AnyStream> {
    let raw = connector
        .connect_stream(resolver.clone(), ep.server.as_str(), ep.port, iface, mark)
        .await?;

    // Next-V1 endpoints require a TLS ClientHello WITHOUT SNI; the server_name
    // is only a placeholder for rustls (SNI is disabled in the ClientConfig,
    // and the verifier ignores the hostname). Use the literal IP when the
    // endpoint is an IP, otherwise the resolver's view of it; if the resolver
    // lookup fails fall back to an unspecified address, since the actual TCP
    // destination was already resolved by the connector and no SNI is sent.
    let ip = match ep.server.parse::<IpAddr>() {
        Ok(ip) => ip,
        Err(_) => match resolver.resolve(ep.server.as_str(), false).await {
            Ok(Some(ip)) => ip,
            _ => IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
        },
    };
    let server_name: PkiServerName<'static> = match params.verify_name.as_deref() {
        Some(name) => PkiServerName::try_from(name.to_owned()).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid next-v1 servername: {e}"),
            )
        })?,
        None => PkiServerName::IpAddress(ip.into()),
    };

    let tls = params
        .tls_connector
        .connect(server_name, raw)
        .await
        .map_err(|e| {
            io::Error::other(format!("next-v1 TLS handshake failed: {e}"))
        })?;

    if tls.get_ref().1.alpn_protocol() != Some(protocol::ALPN) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "next-v1 server did not negotiate ALPN next-v1",
        ));
    }
    Ok(Box::new(tls) as AnyStream)
}

/// Tries every configured endpoint in priority order (starting from the last
/// known-good one) and runs `open` on each freshly established TLS stream.
/// Endpoint-level failures — including a server-side rejection of the OPEN
/// frame — move on to the next endpoint.
async fn connect_any<F, Fut, T>(
    params: &TlsParams,
    connector: &dyn RemoteConnector,
    resolver: ThreadSafeDNSResolver,
    iface: Option<&OutboundInterface>,
    mark: Option<SocketMark>,
    open: F,
) -> io::Result<T>
where
    F: Fn(AnyStream) -> Fut,
    Fut: Future<Output = io::Result<T>>,
{
    let n = params.endpoints.len();
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "no next-v1 endpoints configured",
        ));
    }
    let preferred = *params.last_good.read().await;
    let mut order = Vec::with_capacity(n);
    if let Some(i) = preferred
        && i < n
    {
        order.push(i);
    }
    for i in 0..n {
        if Some(i) != preferred {
            order.push(i);
        }
    }

    let mut last_err: Option<io::Error> = None;
    for i in order {
        let ep = &params.endpoints[i];
        match dial_tls_once(params, connector, resolver.clone(), ep, iface, mark)
            .await
        {
            Ok(tls) => match open(tls).await {
                Ok(v) => {
                    *params.last_good.write().await = Some(i);
                    return Ok(v);
                }
                Err(err) => {
                    debug!("next-v1 endpoint #{} open failed: {}", i, err);
                    last_err = Some(err);
                }
            },
            Err(err) => {
                debug!("next-v1 endpoint #{} failed: {}", i, err);
                last_err = Some(err);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| {
        io::Error::new(io::ErrorKind::NotConnected, "all next-v1 endpoints failed")
    }))
}

#[async_trait]
impl OutboundHandler for Handler {
    fn name(&self) -> &str {
        &self.opts.name
    }

    fn server_name(&self) -> Option<&str> {
        // Only the primary endpoint is reported; extra Next-V2 endpoints are
        // dialed directly by address, so `proxy-server-nameserver` users may
        // need to list the remaining hosts themselves.
        self.opts.tls.endpoints.first().map(|e| e.server.as_str())
    }

    fn proto(&self) -> OutboundType {
        if self.opts.tls.is_v2 {
            OutboundType::NextV2
        } else {
            OutboundType::NextV1
        }
    }

    async fn support_udp(&self) -> bool {
        self.opts.tls.udp
    }

    async fn connect_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<BoxedInstrumentedStream> {
        sess.record_proxy_attempt(self);
        // Clone the dialer and release the read guard before awaiting so a
        // concurrent `register_connector` writer can never deadlock us.
        let dialer: Arc<dyn RemoteConnector> = self
            .connector
            .read()
            .await
            .clone()
            .unwrap_or_else(|| GLOBAL_DIRECT_CONNECTOR.clone());
        self.connect_stream_with_connector(sess, resolver, dialer.as_ref())
            .await
    }

    async fn connect_datagram(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<BoxedInstrumentedDatagram> {
        sess.record_proxy_attempt(self);
        let dialer: Arc<dyn RemoteConnector> = self
            .connector
            .read()
            .await
            .clone()
            .unwrap_or_else(|| GLOBAL_DIRECT_CONNECTOR.clone());
        self.connect_datagram_with_connector(sess, resolver, dialer.as_ref())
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
        sess.record_proxy_attempt(self);
        let name: Arc<str> = Arc::from(self.opts.name.as_str());
        let destination = sess.destination.clone();
        let password = self.opts.tls.password.clone();
        let pad_min = self.opts.tls.padding_min;
        let pad_max = self.opts.tls.padding_max;
        let s = connect_any(
            &self.opts.tls,
            connector,
            resolver,
            sess.iface.as_ref(),
            sess.so_mark,
            |tls| {
                let name = name.clone();
                let destination = destination.clone();
                let password = password.clone();
                async move {
                    stream::open_stream(
                        tls,
                        &password,
                        pad_min,
                        pad_max,
                        &destination,
                        name,
                    )
                    .await
                }
            },
        )
        .await?;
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
        sess.record_proxy_attempt(self);
        // The UDP association manager dials lazily in background tasks, so it
        // needs an owned connector. Prefer the connector chain handed to us by
        // the caller (e.g. relay/dialer-proxy chains); only fall back to the
        // registered dialer or direct when the caller's connector cannot be
        // cloned into an owned handle.
        let connector: Arc<dyn RemoteConnector> = match connector.try_clone_arc() {
            Some(c) => c,
            None => self
                .connector
                .read()
                .await
                .clone()
                .unwrap_or_else(|| GLOBAL_DIRECT_CONNECTOR.clone()),
        };

        let params = self.opts.tls.clone();
        let resolver_for_dial = resolver.clone();
        let iface = sess.iface.clone();
        let mark = sess.so_mark;
        let dialer: AssociationDialer = Arc::new(move |_dst| {
            let connector = connector.clone();
            let resolver = resolver_for_dial.clone();
            let params = params.clone();
            let iface = iface.clone();
            Box::pin(async move {
                connect_any(
                    &params,
                    connector.as_ref(),
                    resolver,
                    iface.as_ref(),
                    mark,
                    |tls| async move { Ok(tls) },
                )
                .await
            })
        });

        let datagram = OutboundDatagramNextV1::new(DatagramParams {
            password: self.opts.tls.password.clone(),
            padding_min: self.opts.tls.padding_min,
            padding_max: self.opts.tls.padding_max,
            name: Arc::from(self.opts.name.as_str()),
            dialer,
        });
        let chained = InstrumentedDatagramWrapper::new(datagram);
        chained.append_to_chain(self.name()).await;
        Ok(Box::new(chained))
    }
}

/// Parses an inline PEM CA bundle into DER certificates.
pub(crate) fn parse_ca_pem(pem: &str) -> io::Result<Vec<CertificateDer<'static>>> {
    let mut reader = std::io::BufReader::new(pem.as_bytes());
    let certs: Vec<_> =
        rustls_pemfile::certs(&mut reader).collect::<Result<Vec<_>, _>>()?;
    if certs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "next-v1 ca PEM contains no certificates",
        ));
    }
    Ok(certs)
}

/// Verifier used when the node provides a private `ca` bundle. The bundle is
/// added to the system trust anchors and the chain/signature is still fully
/// verified; only the hostname check is skipped, because Next-V2 endpoints are
/// dialed by IP without SNI and their certificates carry no matching SAN.
#[derive(Debug)]
pub(crate) struct CaServerVerifier {
    pki: Arc<WebPkiServerVerifier>,
}

impl CaServerVerifier {
    pub(crate) fn new(ca: &str) -> io::Result<Arc<dyn ServerCertVerifier>> {
        let pem = crate::common::tls::read_pem(ca)?;
        let certs = parse_ca_pem(&pem)?;
        let mut roots: RootCertStore =
            (**crate::common::tls::GLOBAL_ROOT_STORE).clone();
        for cert in certs {
            roots.add(cert).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid next-v1 ca certificate: {e}"),
                )
            })?;
        }
        let pki = WebPkiServerVerifier::builder(Arc::new(roots))
            .build()
            .map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("failed to build next-v1 certificate verifier: {e}"),
                )
            })?;
        Ok(Arc::new(Self { pki }))
    }
}

fn is_hostname_mismatch(err: &rustls::Error) -> bool {
    matches!(
        err,
        rustls::Error::UnsupportedNameType
            | rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidForName
                    | rustls::CertificateError::NotValidForNameContext { .. }
            )
    )
}

impl ServerCertVerifier for CaServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &PkiServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        match self.pki.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ) {
            Ok(v) => Ok(v),
            Err(err) if is_hostname_mismatch(&err) => {
                Ok(ServerCertVerified::assertion())
            }
            Err(err) => Err(err),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.pki.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.pki.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.pki.supported_verify_schemes()
    }
}
