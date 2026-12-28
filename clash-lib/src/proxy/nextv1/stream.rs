//! Stream-oriented Next-V1 connection handling.
//!
//! A Next-V1 TCP stream is a single TLS connection whose record stream is
//! opened with a hello + OPEN frame and then relays DATA records until EOS.

use std::{
    io,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::session::SocksAddr;

use super::protocol::{
    self, CMD_ACK, CMD_DATA, CMD_EOS, CMD_ERROR, CMD_OPEN, HELLO_CMD_TCP_OPEN,
    MAX_DATA_LEN, RecordCipher, validate_padding,
};

/// Result of the initial Next-V1 handshake: the two record ciphers positioned
/// right after the OPEN / ACK exchange.
pub struct HandshakeResult {
    pub c2s: RecordCipher,
    pub s2c: RecordCipher,
    pub recv: protocol::Record,
}

/// Checks the server's reply to an OPEN / UDP association request.
pub fn check_reply(recv: &protocol::Record, what: &str) -> io::Result<()> {
    match recv.cmd {
        CMD_ACK => Ok(()),
        CMD_ERROR => {
            let msg = String::from_utf8_lossy(&recv.payload);
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("next-v1 server rejected {what}: {msg}"),
            ))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected next-v1 reply to {what}: cmd={other:#x}"),
        )),
    }
}

/// Performs the client side of the Next-V1 handshake on an already
/// established (TLS) stream.
///
/// `hello` and the first `OPEN` frame are coalesced into a single write,
/// because the server closes the connection if the hello arrives alone.
pub async fn handshake<S>(
    stream: &mut S,
    password: &str,
    hello_cmd: u8,
    destination: &SocksAddr,
) -> io::Result<HandshakeResult>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let nonce: [u8; 16] = rand::random();
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let hello = protocol::build_hello(password, hello_cmd, &nonce, now_secs)?;
    let keys = protocol::derive_keys(password, &nonce);

    let dst = protocol::encode_destination(destination)?;
    let mut c2s = RecordCipher::new(&keys.c2s_key, protocol::TAG_C2S);
    // OPEN is the very first record, counter 0 in the client->server direction.
    let open_frame = c2s.encode(CMD_OPEN, &dst, 0, 0)?;

    let mut first = Vec::with_capacity(protocol::HELLO_LEN + open_frame.len());
    first.extend_from_slice(&hello);
    first.extend_from_slice(&open_frame);
    stream.write_all(&first).await?;
    stream.flush().await?;

    let mut s2c = RecordCipher::new(&keys.s2c_key, protocol::TAG_S2C);
    let recv = s2c.read_record(stream).await?;

    Ok(HandshakeResult { c2s, s2c, recv })
}

/// Opens a Next-V1 TCP stream over an already established TLS stream and
/// relays application data through a bounded duplex pipe.
///
/// The returned duplex stream is a `ProxyStream`; two background tasks pump
/// between it and the TLS record layer. Both tasks share a single
/// cancellation token: whichever side ends or fails cancels the other, so no
/// task or TLS connection is left behind.
pub async fn open_stream(
    mut tls: crate::proxy::AnyStream,
    password: &str,
    padding_min: u16,
    padding_max: u16,
    destination: &SocksAddr,
    name: Arc<str>,
) -> io::Result<crate::proxy::AnyStream> {
    validate_padding(padding_min, padding_max)?;
    // Reject an unencodable destination (e.g. port 0 or an over-long domain)
    // before paying for the TLS/TCP round trip.
    let dst = protocol::encode_destination(destination)?;
    if dst.len() > protocol::MAX_OPEN_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "next-v1 destination encoding is {} bytes (max {})",
                dst.len(),
                protocol::MAX_OPEN_LEN
            ),
        ));
    }

    let hs = handshake(&mut tls, password, HELLO_CMD_TCP_OPEN, destination).await?;
    check_reply(&hs.recv, "OPEN")?;

    let HandshakeResult { c2s, s2c, .. } = hs;

    let (mut remote_read, mut remote_write) = tokio::io::split(tls);
    let (app_stream, relay_stream) = tokio::io::duplex(64 * 1024);
    let (mut relay_read, mut relay_write) = tokio::io::split(relay_stream);

    let cancel = CancellationToken::new();
    let cancel_w = cancel.clone();
    let cancel_r = cancel;

    let name_w = name.clone();
    tokio::spawn(async move {
        // Read up to MAX_DATA_LEN per iteration: one record per 32 KiB instead
        // of per 4 KiB, so far fewer schedule points and TLS writes per MB.
        let mut buf = vec![0u8; MAX_DATA_LEN];
        // Batched outgoing frames: one `write_all` per read, no per-record Vec.
        let mut out = Vec::with_capacity(MAX_DATA_LEN + 4096);
        let mut cipher = c2s;
        loop {
            tokio::select! {
                biased;
                _ = cancel_w.cancelled() => break,
                result = relay_read.read(&mut buf) => {
                    let n = match result {
                        Ok(n) => n,
                        Err(err) => {
                            debug!("next-v1 {} relay read error: {}", name_w, err);
                            break;
                        }
                    };
                    if n == 0 {
                        // Local side closed: send EOS and stop writing.
                        out.clear();
                        if cipher
                            .encode_append(
                                &mut out, CMD_EOS, &[], padding_min, padding_max,
                            )
                            .is_ok()
                            && remote_write.write_all(&out).await.is_err()
                        {
                            debug!("next-v1 {} send EOS failed", name_w);
                        }
                        let _ = remote_write.flush().await;
                        break;
                    }
                    out.clear();
                    let mut off = 0usize;
                    let mut failed = false;
                    while off < n {
                        let end = (off + MAX_DATA_LEN).min(n);
                        if let Err(err) = cipher.encode_append(
                            &mut out,
                            CMD_DATA,
                            &buf[off..end],
                            padding_min,
                            padding_max,
                        ) {
                            debug!("next-v1 {} encode DATA failed: {}", name_w, err);
                            failed = true;
                            break;
                        }
                        off = end;
                    }
                    if failed {
                        break;
                    }
                    if let Err(err) = remote_write.write_all(&out).await {
                        debug!("next-v1 {} send DATA failed: {}", name_w, err);
                        break;
                    }
                }
            }
        }
        let _ = remote_write.shutdown().await;
        cancel_w.cancel();
    });

    let name_r = name;
    tokio::spawn(async move {
        let mut cipher = s2c;
        loop {
            tokio::select! {
                biased;
                _ = cancel_r.cancelled() => break,
                result = cipher.read_record(&mut remote_read) => {
                    let rec = match result {
                        Ok(rec) => rec,
                        Err(err) => {
                            debug!("next-v1 {} read record failed: {}", name_r, err);
                            break;
                        }
                    };
                    match rec.cmd {
                        CMD_DATA => {
                            if !rec.payload.is_empty()
                                && let Err(err) = relay_write.write_all(&rec.payload).await
                            {
                                debug!("next-v1 {} relay write failed: {}", name_r, err);
                                break;
                            }
                        }
                        CMD_EOS => {
                            let _ = relay_write.shutdown().await;
                            break;
                        }
                        CMD_ERROR => {
                            let msg = String::from_utf8_lossy(&rec.payload);
                            warn!("next-v1 {} server error: {}", name_r, msg);
                            let _ = relay_write.shutdown().await;
                            break;
                        }
                        other => {
                            debug!(
                                "next-v1 {} ignores record in stream: cmd={other:#x}",
                                name_r
                            );
                        }
                    }
                }
            }
        }
        let _ = relay_write.shutdown().await;
        cancel_r.cancel();
    });

    Ok(Box::new(app_stream))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn padding_validated_before_handshake() {
        let res = open_stream(
            Box::new(tokio::io::duplex(64).0),
            "pw",
            10,
            5,
            &SocksAddr::Domain("example.com".into(), 80),
            Arc::from("t"),
        )
        .await;
        let err = match res {
            Ok(_) => panic!("expected invalid padding error"),
            Err(err) => err,
        };
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn reply_checks() {
        let ack = protocol::Record {
            cmd: CMD_ACK,
            payload: Vec::new(),
        };
        assert!(check_reply(&ack, "OPEN").is_ok());
        let err = protocol::Record {
            cmd: CMD_ERROR,
            payload: b"nope".to_vec(),
        };
        let e = check_reply(&err, "OPEN").unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        assert!(e.to_string().contains("next-v1 server rejected OPEN: nope"));
        let other = protocol::Record {
            cmd: CMD_DATA,
            payload: Vec::new(),
        };
        assert_eq!(
            check_reply(&other, "OPEN").unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
