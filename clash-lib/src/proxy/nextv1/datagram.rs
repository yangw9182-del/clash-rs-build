//! UDP association multiplexing for Next-V1.
//!
//! Each destination gets its own TLS association (hello command 2 + OPEN
//! destination, then DATA records carrying raw UDP payloads). The
//! dispatcher reuses one datagram handle per local UDP flow, so packets for
//! many destinations can arrive on the same sink; this module routes them to
//! the matching association and produces replies as `UdpPacket`s.
//!
//! Dialing an association involves a TCP connect + TLS handshake + hello/ACK
//! round trip, so it is never awaited inside the manager loop: the manager
//! spawns a dial task and buffers packets for that destination until the
//! association reports success.

use std::{
    collections::HashMap,
    future::Future,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context as TaskContext, Poll},
};

use futures::{Sink, Stream};
use tokio::{io::AsyncWriteExt, sync::mpsc};
use tracing::{debug, warn};

use crate::{
    proxy::datagram::{UdpPacket, sink_closed},
    session::SocksAddr,
};

use super::{
    protocol::{
        self, CMD_ACK, CMD_DATA, CMD_EOS, CMD_ERROR, HELLO_CMD_UDP_ASSOCIATION,
        MAX_DATA_LEN,
    },
    stream::handshake,
};

/// Future returned by the association dialer.
pub type DialFuture =
    Pin<Box<dyn Future<Output = io::Result<crate::proxy::AnyStream>> + Send>>;

/// Resolves one destination into a TLS connection to a Next-V1 endpoint.
pub type AssociationDialer = Arc<dyn Fn(SocksAddr) -> DialFuture + Send + Sync>;

#[derive(Clone)]
pub struct DatagramParams {
    pub password: String,
    pub padding_min: u16,
    pub padding_max: u16,
    pub name: Arc<str>,
    pub dialer: AssociationDialer,
}

type SendQueue = mpsc::UnboundedSender<Vec<u8>>;

struct Assoc {
    id: u64,
    tx: SendQueue,
}

/// Maximum number of packets buffered per destination while its association
/// is being dialed. Further packets are dropped (UDP semantics).
const MAX_PENDING_PER_DST: usize = 32;

enum DialResult {
    Opened {
        id: u64,
        dst: SocksAddr,
        tx: SendQueue,
    },
    Failed {
        id: u64,
        dst: SocksAddr,
    },
}

struct AssocDead {
    id: u64,
    dst: SocksAddr,
}

/// Handle returned to the dispatcher. `Sink` queues `(dst, data)` tuples for
/// the manager task; `Stream` yields replies from all associations.
pub struct OutboundDatagramNextV1 {
    tx: Option<mpsc::UnboundedSender<(SocksAddr, Vec<u8>)>>,
    rx: mpsc::UnboundedReceiver<UdpPacket>,
}

impl OutboundDatagramNextV1 {
    pub fn new(params: DatagramParams) -> Self {
        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<(SocksAddr, Vec<u8>)>();
        let (in_tx, in_rx) = mpsc::unbounded_channel::<UdpPacket>();
        let (result_tx, mut result_rx) = mpsc::unbounded_channel::<DialResult>();
        let (dead_tx, mut dead_rx) = mpsc::unbounded_channel::<AssocDead>();

        tokio::spawn(async move {
            let mut assocs: HashMap<SocksAddr, Assoc> = HashMap::new();
            // Destinations currently being dialed: dst -> association id.
            let mut dialing: HashMap<SocksAddr, u64> = HashMap::new();
            let mut pending: HashMap<SocksAddr, Vec<Vec<u8>>> = HashMap::new();
            let mut next_id: u64 = 0;

            loop {
                tokio::select! {
                    biased;
                    maybe = out_rx.recv() => {
                        let Some((dst, data)) = maybe else { break };
                        if data.len() > MAX_DATA_LEN {
                            warn!(
                                "next-v1 {} dropping oversized UDP datagram ({} bytes)",
                                params.name,
                                data.len()
                            );
                            continue;
                        }
                        if let Some(assoc) = assocs.get(&dst) {
                            if assoc.tx.send(data).is_err() {
                                assocs.remove(&dst);
                            }
                            continue;
                        }
                        if !dialing.contains_key(&dst) {
                            let id = next_id;
                            next_id = next_id.wrapping_add(1);
                            dialing.insert(dst.clone(), id);
                            let params = params.clone();
                            let dst_spawn = dst.clone();
                            let in_tx = in_tx.clone();
                            let dead_tx = dead_tx.clone();
                            let result_tx = result_tx.clone();
                            tokio::spawn(async move {
                                let res = open_association(
                                    &params,
                                    dst_spawn.clone(),
                                    id,
                                    in_tx,
                                    dead_tx,
                                )
                                .await;
                                match res {
                                    Ok(tx) => {
                                        let _ = result_tx.send(DialResult::Opened {
                                            id,
                                            dst: dst_spawn,
                                            tx,
                                        });
                                    }
                                    Err(err) => {
                                        warn!(
                                            "next-v1 {} failed to open UDP association: {}",
                                            params.name, err
                                        );
                                        let _ = result_tx.send(DialResult::Failed {
                                            id,
                                            dst: dst_spawn,
                                        });
                                    }
                                }
                            });
                        }
                        // Buffer while the association is being dialed.
                        let buf = pending.entry(dst).or_default();
                        if buf.len() < MAX_PENDING_PER_DST {
                            buf.push(data);
                        }
                    }
                    Some(res) = result_rx.recv() => {
                        match res {
                            DialResult::Opened { id, dst, tx } => {
                                if dialing.get(&dst) == Some(&id) {
                                    dialing.remove(&dst);
                                    assocs.insert(dst.clone(), Assoc { id, tx: tx.clone() });
                                    if let Some(buf) = pending.remove(&dst) {
                                        for pkt in buf {
                                            if tx.send(pkt).is_err() {
                                                assocs.remove(&dst);
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                            DialResult::Failed { id, dst } => {
                                if dialing.get(&dst) == Some(&id) {
                                    dialing.remove(&dst);
                                    pending.remove(&dst);
                                }
                            }
                        }
                    }
                    Some(dead) = dead_rx.recv() => {
                        let is_current = assocs
                            .get(&dead.dst)
                            .is_some_and(|a| a.id == dead.id);
                        if is_current {
                            // Dropping the SendQueue makes the writer task see a
                            // closed channel and emit EOS to the server.
                            assocs.remove(&dead.dst);
                        }
                    }
                }
            }
            // Wake association writer tasks so they emit EOS and finish.
            assocs.clear();
            drop(in_tx);
        });

        Self {
            tx: Some(out_tx),
            rx: in_rx,
        }
    }
}

async fn open_association(
    params: &DatagramParams,
    dst: SocksAddr,
    id: u64,
    in_tx: mpsc::UnboundedSender<UdpPacket>,
    dead_tx: mpsc::UnboundedSender<AssocDead>,
) -> io::Result<SendQueue> {
    let mut tls = (params.dialer)(dst.clone()).await?;
    let hs = handshake(&mut tls, &params.password, HELLO_CMD_UDP_ASSOCIATION, &dst)
        .await?;
    match hs.recv.cmd {
        CMD_ACK => {}
        CMD_ERROR => {
            let msg = String::from_utf8_lossy(&hs.recv.payload);
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("next-v1 server rejected UDP association: {msg}"),
            ));
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "unexpected next-v1 reply to UDP association: cmd={other:#x}"
                ),
            ));
        }
    }

    let super::stream::HandshakeResult { c2s, s2c, .. } = hs;
    let (mut remote_read, mut remote_write) = tokio::io::split(tls);
    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();

    let name = params.name.clone();
    let pad_min = params.padding_min;
    let pad_max = params.padding_max;
    tokio::spawn(async move {
        let mut cipher = c2s;
        let mut out = Vec::with_capacity(MAX_DATA_LEN + 4096);
        let mut failed = false;
        'outer: while let Some(data) = rx.recv().await {
            out.clear();
            if data.len() <= MAX_DATA_LEN
                && let Err(err) =
                    cipher.encode_append(&mut out, CMD_DATA, &data, pad_min, pad_max)
            {
                debug!("next-v1 {} UDP encode failed: {}", name, err);
                break;
            }
            // Coalesce any datagrams already queued, then flush once per batch
            // instead of once per packet.
            while let Ok(next) = rx.try_recv() {
                if next.len() <= MAX_DATA_LEN
                    && let Err(err) = cipher.encode_append(
                        &mut out, CMD_DATA, &next, pad_min, pad_max,
                    )
                {
                    debug!("next-v1 {} UDP encode failed: {}", name, err);
                    failed = true;
                    break 'outer;
                }
                if out.len() >= 64 * 1024 {
                    break;
                }
            }
            if !out.is_empty()
                && let Err(err) = remote_write.write_all(&out).await
            {
                debug!("next-v1 {} UDP write failed: {}", name, err);
                failed = true;
                break;
            }
            if !out.is_empty() {
                let _ = remote_write.flush().await;
            }
        }
        // Local side closed: send EOS best effort.
        if !failed {
            out.clear();
            if cipher
                .encode_append(&mut out, CMD_EOS, &[], pad_min, pad_max)
                .is_ok()
            {
                let _ = remote_write.write_all(&out).await;
                let _ = remote_write.flush().await;
            }
        }
        let _ = remote_write.shutdown().await;
    });

    let name = params.name.clone();
    let dst_reader = dst.clone();
    let dst_dead = dst;
    tokio::spawn(async move {
        let mut cipher = s2c;
        loop {
            let rec = match cipher.read_record(&mut remote_read).await {
                Ok(r) => r,
                Err(err) => {
                    debug!("next-v1 {} UDP read failed: {}", name, err);
                    break;
                }
            };
            match rec.cmd {
                CMD_DATA => {
                    let pkt = UdpPacket {
                        data: rec.payload,
                        src_addr: dst_reader.clone(),
                        dst_addr: dst_reader.clone(),
                        inbound_user: None,
                    };
                    if in_tx.send(pkt).is_err() {
                        break;
                    }
                }
                CMD_EOS => break,
                CMD_ERROR => {
                    let msg = String::from_utf8_lossy(&rec.payload);
                    warn!("next-v1 {} UDP server error: {}", name, msg);
                    break;
                }
                other => {
                    debug!(
                        "next-v1 {} ignores non-DATA association record: cmd={other:#x}",
                        name
                    );
                }
            }
        }
        let _ = dead_tx.send(AssocDead { id, dst: dst_dead });
    });

    Ok(tx)
}

impl Sink<UdpPacket> for OutboundDatagramNextV1 {
    type Error = io::Error;

    fn poll_ready(
        self: Pin<&mut Self>,
        _cx: &mut TaskContext<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn start_send(self: Pin<&mut Self>, item: UdpPacket) -> Result<(), Self::Error> {
        let this = self.get_mut();
        if item.data.len() > MAX_DATA_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "next-v1 UDP datagram exceeds {MAX_DATA_LEN} bytes: {}",
                    item.data.len()
                ),
            ));
        }
        match this.tx.as_ref() {
            Some(tx) => tx.send((item.dst_addr.clone(), item.data)).map_err(|_| {
                sink_closed(io::ErrorKind::BrokenPipe, "next-v1 UDP manager closed")
            }),
            None => Err(sink_closed(
                io::ErrorKind::BrokenPipe,
                "next-v1 UDP sink closed",
            )),
        }
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        _cx: &mut TaskContext<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(
        self: Pin<&mut Self>,
        _cx: &mut TaskContext<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        let this = self.get_mut();
        this.tx.take();
        Poll::Ready(Ok(()))
    }
}

impl Stream for OutboundDatagramNextV1 {
    type Item = UdpPacket;

    fn poll_next(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        this.rx.poll_recv(cx)
    }
}

#[allow(dead_code)]
fn _assert_protocol_types() {
    let _ = std::any::type_name::<protocol::Record>();
}
