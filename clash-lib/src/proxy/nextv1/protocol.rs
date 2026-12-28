//! Next-V1 wire protocol: key derivation, handshake, destination
//! encoding and the ChaCha20-Poly1305 record layer.
//!
//! All values here are derived from the mihomo `transport/nextv1` server
//! implementation and verified against real endpoints.

use std::{io, net::IpAddr};

use hmac::{Hmac, KeyInit as _, Mac};
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::session::SocksAddr;

type HmacSha256 = Hmac<Sha256>;

pub const HELLO_MAGIC: &[u8; 4] = b"NXV1";
pub const HELLO_VERSION: u8 = 1;
pub const HELLO_LEN: usize = 64;

pub const ALPN: &[u8] = b"next-v1";

/// Handshake command byte.
pub const HELLO_CMD_TCP_OPEN: u8 = 1;
pub const HELLO_CMD_UDP_ASSOCIATION: u8 = 2;

/// Record command bytes.
pub const CMD_OPEN: u8 = 1;
pub const CMD_ACK: u8 = 2;
pub const CMD_DATA: u8 = 3;
pub const CMD_EOS: u8 = 4;
pub const CMD_ERROR: u8 = 0x7f;

pub const TAG_C2S: [u8; 4] = *b"NXC1";
pub const TAG_S2C: [u8; 4] = *b"NXS1";

pub const MAX_DATA_LEN: usize = 0x8000;
pub const MAX_ERROR_LEN: usize = 0x100;
pub const MAX_OPEN_LEN: usize = 0x100;
pub const MAX_PADDING: u16 = 0x400;
pub const AEAD_TAG_LEN: usize = 16;
pub const RECORD_HEADER_LEN: usize = 2;
pub const RECORD_META_LEN: usize = 6;
pub const MAX_RECORD_TOTAL: usize = u16::MAX as usize;

const USER_KEY_LABEL: &[u8] = b"Next-V1/user-key\0";
const AUTH_INFO: &[u8] = b"Next-V1/auth";
const C2S_INFO: &[u8] = b"Next-V1/c2s";
const S2C_INFO: &[u8] = b"Next-V1/s2c";

pub type Key32 = [u8; 32];

#[derive(Debug, Clone, Copy)]
pub struct Keys {
    pub auth_key: Key32,
    pub c2s_key: Key32,
    pub s2c_key: Key32,
}

#[derive(Debug, Clone)]
pub struct Record {
    pub cmd: u8,
    pub payload: Vec<u8>,
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Key32 {
    let mut mac =
        HmacSha256::new_from_slice(key).expect("hmac accepts any key length");
    mac.update(data);
    let out = mac.finalize().into_bytes();
    let mut res = [0u8; 32];
    res.copy_from_slice(&out[..32]);
    res
}

fn sha256(data: &[u8]) -> Key32 {
    let out = Sha256::digest(data);
    let mut res = [0u8; 32];
    res.copy_from_slice(&out[..32]);
    res
}

/// HKDF-SHA256 (RFC 5869) producing a single 32-byte block.
/// `salt = None` uses 32 zero bytes, matching Go's `hkdf.New` with nil salt.
pub fn hkdf_sha256_32(secret: &[u8], salt: Option<&[u8]>, info: &[u8]) -> Key32 {
    let zero_salt = [0u8; 32];
    let salt = salt.unwrap_or(&zero_salt);
    let prk = hmac_sha256(salt, secret);
    let mut msg = Vec::with_capacity(info.len() + 1);
    msg.extend_from_slice(info);
    msg.push(1);
    hmac_sha256(&prk, &msg)
}

/// Trim the characters the Next-V1 server strips from the password.
pub fn normalize_password(password: &str) -> &[u8] {
    password
        .trim_matches(|c| matches!(c, ' ' | '\t' | '\r' | '\n' | '\x0b' | '\x0c'))
        .as_bytes()
}

/// Derives the handshake auth key and the two record keys from the
/// password and the 16-byte client nonce.
pub fn derive_keys(password: &str, nonce: &[u8; 16]) -> Keys {
    let pw = normalize_password(password);
    let mut user_key_input = Vec::with_capacity(USER_KEY_LABEL.len() + pw.len());
    user_key_input.extend_from_slice(USER_KEY_LABEL);
    user_key_input.extend_from_slice(pw);
    let user_key = sha256(&user_key_input);

    Keys {
        auth_key: hkdf_sha256_32(&user_key, None, AUTH_INFO),
        c2s_key: hkdf_sha256_32(&user_key, Some(nonce), C2S_INFO),
        s2c_key: hkdf_sha256_32(&user_key, Some(nonce), S2C_INFO),
    }
}

/// Builds the 64-byte hello.
///
/// Layout: `"NXV1" | ver=1 | cmd | 0x0000 | BE64(unix secs) | nonce(16) |
/// SHA256(pw)[..16] | HMAC-SHA256(auth_key, hello[..48])[..16]`.
pub fn build_hello(
    password: &str,
    cmd: u8,
    nonce: &[u8; 16],
    now_secs: u64,
) -> io::Result<[u8; HELLO_LEN]> {
    if cmd != HELLO_CMD_TCP_OPEN && cmd != HELLO_CMD_UDP_ASSOCIATION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid next-v1 hello command: {cmd:#x}"),
        ));
    }
    let keys = derive_keys(password, nonce);
    let pw = normalize_password(password);
    let h1 = sha256(pw);

    let mut hello = [0u8; HELLO_LEN];
    hello[0..4].copy_from_slice(HELLO_MAGIC);
    hello[4] = HELLO_VERSION;
    hello[5] = cmd;
    // hello[6..8] reserved, zero
    hello[8..16].copy_from_slice(&now_secs.to_be_bytes());
    hello[16..32].copy_from_slice(nonce);
    hello[32..48].copy_from_slice(&h1[..16]);
    let mac = hmac_sha256(&keys.auth_key, &hello[..48]);
    hello[48..64].copy_from_slice(&mac[..16]);
    Ok(hello)
}

/// Encodes a SOCKS-style destination into the Next-V1 address format:
/// `type(1) | addr | port(u16be)` with type 1 = IPv4, 2 = domain,
/// 3 = IPv6.
pub fn encode_destination(dst: &SocksAddr) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(1 + 16 + 2);
    match dst {
        SocksAddr::Ip(sa) => encode_ip_port(&mut out, sa.ip(), sa.port())?,
        SocksAddr::Domain(host, port) => {
            let host = host.trim_end_matches('.');
            if *port == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "next-v1 destination port must not be zero",
                ));
            }
            if let Ok(ip) = host.parse::<IpAddr>() {
                encode_ip_port(&mut out, ip, *port)?;
            } else {
                if host.is_empty() || host.len() > u8::MAX as usize {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "invalid next-v1 destination domain length",
                    ));
                }
                out.push(2);
                out.push(host.len() as u8);
                out.extend_from_slice(host.as_bytes());
                out.extend_from_slice(&port.to_be_bytes());
            }
        }
    }
    Ok(out)
}

fn encode_ip_port(out: &mut Vec<u8>, ip: IpAddr, port: u16) -> io::Result<()> {
    if port == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "next-v1 destination port must not be zero",
        ));
    }
    match ip {
        IpAddr::V4(v4) => {
            out.push(1);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(3);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(())
}

/// Decodes a Next-V1 destination (used by tests and diagnostics).
#[allow(dead_code)]
pub fn decode_destination(mut buf: &[u8]) -> io::Result<(IpAddr, u16)> {
    let ip = match buf.first().copied() {
        Some(1) if buf.len() >= 7 => {
            let ip = IpAddr::from([buf[1], buf[2], buf[3], buf[4]]);
            buf = &buf[5..];
            ip
        }
        Some(3) if buf.len() >= 19 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[1..17]);
            let ip = IpAddr::from(octets);
            buf = &buf[17..];
            ip
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid next-v1 destination",
            ));
        }
    };
    let port = u16::from_be_bytes([buf[0], buf[1]]);
    Ok((ip, port))
}

pub(super) fn validate_padding(pad_min: u16, pad_max: u16) -> io::Result<()> {
    if pad_min > pad_max || pad_max > MAX_PADDING {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "invalid next-v1 padding range: min={pad_min} max={pad_max} (max {MAX_PADDING})"
            ),
        ));
    }
    Ok(())
}

fn random_padding_len(pad_min: u16, pad_max: u16) -> u16 {
    if pad_max <= pad_min {
        return pad_min;
    }
    let span = (pad_max - pad_min) as u32 + 1;
    let r = rand::random::<u16>() as u32;
    (pad_min as u32 + r % span) as u16
}

fn cmd_payload_limit(cmd: u8) -> io::Result<usize> {
    match cmd {
        CMD_DATA => Ok(MAX_DATA_LEN),
        CMD_ERROR => Ok(MAX_ERROR_LEN),
        CMD_OPEN => Ok(MAX_OPEN_LEN),
        CMD_ACK | CMD_EOS => Ok(0),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid next-v1 command: {cmd:#x}"),
        )),
    }
}

/// One direction of the encrypted record stream. Each direction owns its own
/// key, 4-byte domain-separation tag, and monotonically increasing counter.
pub struct RecordCipher {
    /// ChaCha20-Poly1305 from `ring` (ARMv7 NEON asm on 32-bit ARM).
    key: LessSafeKey,
    tag: [u8; 4],
    counter: u64,
    /// Reusable receive buffer so `read_record` does not allocate per record.
    recv_buf: Vec<u8>,
}

impl std::fmt::Debug for RecordCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecordCipher")
            .field("counter", &self.counter)
            .finish_non_exhaustive()
    }
}

impl RecordCipher {
    pub fn new(key: &Key32, tag: [u8; 4]) -> Self {
        let unbound = UnboundKey::new(&CHACHA20_POLY1305, key)
            .expect("chacha20poly1305 accepts 32-byte keys");
        Self {
            key: LessSafeKey::new(unbound),
            tag,
            counter: 0,
            recv_buf: Vec::new(),
        }
    }

    fn nonce(&self, counter: u64) -> Nonce {
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&self.tag);
        nonce[4..].copy_from_slice(&counter.to_be_bytes());
        Nonce::assume_unique_for_key(nonce)
    }

    /// Appends one encrypted record (frame) to `out`, and advances the write
    /// counter. `out` is appended to, so a batch of records can be built in a
    /// single buffer and flushed with one `write_all`.
    pub fn encode_append(
        &mut self,
        out: &mut Vec<u8>,
        cmd: u8,
        payload: &[u8],
        pad_min: u16,
        pad_max: u16,
    ) -> io::Result<()> {
        validate_padding(pad_min, pad_max)?;
        let limit = cmd_payload_limit(cmd)?;
        if payload.len() > limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "next-v1 payload too large for cmd {cmd:#x}: {} > {limit}",
                    payload.len()
                ),
            ));
        }
        let pad_len = random_padding_len(pad_min, pad_max);
        let total = RECORD_META_LEN
            .checked_add(payload.len())
            .and_then(|v| v.checked_add(pad_len as usize))
            .and_then(|v| v.checked_add(AEAD_TAG_LEN))
            .filter(|v| *v <= MAX_RECORD_TOTAL)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "next-v1 record exceeds 65535 bytes",
                )
            })?;

        let hdr = (total as u16).to_be_bytes();
        let start = out.len();
        out.reserve(total + RECORD_HEADER_LEN);
        out.extend_from_slice(&hdr);
        out.push(cmd);
        out.push(0); // flags
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        out.extend_from_slice(&pad_len.to_be_bytes());
        out.extend_from_slice(payload);
        if pad_len > 0 {
            let pad_start = out.len();
            out.resize(pad_start + pad_len as usize, 0);
            rand::fill(&mut out[pad_start..]);
        }

        // Encrypt the plaintext body (out[start+2..]) in place, then append
        // the authentication tag. No per-record allocation or copy.
        let nonce = self.nonce(self.counter);
        let tag = self
            .key
            .seal_in_place_separate_tag(
                nonce,
                Aad::from(hdr),
                &mut out[start + RECORD_HEADER_LEN..],
            )
            .map_err(|_| io::Error::other("next-v1 record encryption failed"))?;
        out.extend_from_slice(tag.as_ref());
        debug_assert_eq!(out.len() - start, total + RECORD_HEADER_LEN);
        self.counter = self.counter.wrapping_add(1);
        Ok(())
    }

    /// Encrypts one record and advances the write counter.
    pub fn encode(
        &mut self,
        cmd: u8,
        payload: &[u8],
        pad_min: u16,
        pad_max: u16,
    ) -> io::Result<Vec<u8>> {
        let mut frame = Vec::new();
        self.encode_append(&mut frame, cmd, payload, pad_min, pad_max)?;
        Ok(frame)
    }

    /// Opens an in-place buffer (`hdr || ciphertext || tag`) and advances the
    /// read counter. Returns the validated record and the plaintext length.
    fn open_frame_in_place(
        &mut self,
        frame: &mut [u8],
    ) -> io::Result<(u8, usize, usize)> {
        if frame.len() < RECORD_HEADER_LEN + RECORD_META_LEN + AEAD_TAG_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "next-v1 record too short",
            ));
        }
        let hdr = [frame[0], frame[1]];
        let total = u16::from_be_bytes(hdr) as usize;
        if total != frame.len() - RECORD_HEADER_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid next-v1 ciphertext length: {total}"),
            ));
        }
        if total < RECORD_META_LEN + AEAD_TAG_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid next-v1 ciphertext length: {total}"),
            ));
        }
        let nonce = self.nonce(self.counter);
        let pt = self
            .key
            .open_in_place(
                nonce,
                Aad::from(hdr),
                &mut frame[RECORD_HEADER_LEN..],
            )
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "next-v1 record authentication failed",
                )
            })?;
        let pt_len = pt.len();
        if pt_len < RECORD_META_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "next-v1 record plaintext too short",
            ));
        }
        let cmd = pt[0];
        let flags = pt[1];
        let plen = u16::from_be_bytes([pt[2], pt[3]]) as usize;
        let pad_len = u16::from_be_bytes([pt[4], pt[5]]) as usize;
        if flags != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid next-v1 record flags: {flags:#x}"),
            ));
        }
        let limit = cmd_payload_limit(cmd)?;
        if plen > limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "next-v1 payload exceeds limit for cmd {cmd:#x}: {plen} > {limit}"
                ),
            ));
        }
        if pad_len > MAX_PADDING as usize
            || RECORD_META_LEN + plen + pad_len != pt_len
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid next-v1 record payload/padding length",
            ));
        }
        self.counter = self.counter.wrapping_add(1);
        Ok((cmd, plen, pt_len))
    }

    /// Decrypts one complete frame (`u16be total || ciphertext`) and
    /// advances the read counter.
    #[cfg(test)]
    fn decode_frame(&mut self, frame: &[u8]) -> io::Result<Record> {
        let mut copy = frame.to_vec();
        let (cmd, plen, _) = self.open_frame_in_place(&mut copy)?;
        let payload =
            copy[RECORD_HEADER_LEN + RECORD_META_LEN..RECORD_HEADER_LEN + RECORD_META_LEN + plen]
                .to_vec();
        Ok(Record { cmd, payload })
    }

    /// Reads and decrypts the next record from `reader`.
    pub async fn read_record<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> io::Result<Record> {
        let mut hdr = [0u8; RECORD_HEADER_LEN];
        reader.read_exact(&mut hdr).await?;
        let total = u16::from_be_bytes(hdr) as usize;
        if total < RECORD_META_LEN + AEAD_TAG_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid next-v1 ciphertext length: {total}"),
            ));
        }
        // Reuse the per-cipher receive buffer instead of allocating per record.
        let need = total + RECORD_HEADER_LEN;
        let mut buf = std::mem::take(&mut self.recv_buf);
        buf.clear();
        buf.resize(need, 0);
        buf[..RECORD_HEADER_LEN].copy_from_slice(&hdr);
        let res = reader.read_exact(&mut buf[RECORD_HEADER_LEN..]).await;
        if let Err(err) = res {
            self.recv_buf = buf;
            return Err(err);
        }
        let out = self.open_frame_in_place(&mut buf);
        let (cmd, plen, _) = match out {
            Ok(v) => v,
            Err(err) => {
                self.recv_buf = buf;
                return Err(err);
            }
        };
        let payload =
            buf[RECORD_HEADER_LEN + RECORD_META_LEN..RECORD_HEADER_LEN + RECORD_META_LEN + plen]
                .to_vec();
        self.recv_buf = buf;
        Ok(Record { cmd, payload })
    }
}

/// Convenience wrapper for a `SocksAddr` -> (host display, port).
#[allow(dead_code)]
pub(crate) fn socks_addr_parts(dst: &SocksAddr) -> (String, u16) {
    match dst {
        SocksAddr::Ip(addr) => (addr.ip().to_string(), addr.port()),
        SocksAddr::Domain(host, port) => (host.clone(), *port),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hkdf_is_deterministic_and_salt_sensitive() {
        let a = hkdf_sha256_32(b"secret", None, b"info");
        let b = hkdf_sha256_32(b"secret", Some(&[0u8; 32]), b"info");
        assert_eq!(a, b);
        let c = hkdf_sha256_32(b"secret", Some(&[1u8; 16]), b"info");
        assert_ne!(a, c);
        let d = hkdf_sha256_32(b"secret", None, b"other");
        assert_ne!(a, d);
    }

    #[test]
    fn keys_depend_on_nonce_and_trimmed_password() {
        let nonce = [7u8; 16];
        let k1 = derive_keys(" pw \n", &nonce);
        let k2 = derive_keys("pw", &nonce);
        assert_eq!(k1.c2s_key, k2.c2s_key);
        assert_eq!(k1.auth_key, k2.auth_key);
        let k3 = derive_keys("pw", &[8u8; 16]);
        assert_ne!(k1.c2s_key, k3.c2s_key);
        assert_eq!(k1.auth_key, k3.auth_key);
        assert_ne!(k1.c2s_key, k1.s2c_key);
    }

    #[test]
    fn hello_layout_and_mac() {
        let nonce = [9u8; 16];
        let hello = build_hello("secret", HELLO_CMD_TCP_OPEN, &nonce, 1234).unwrap();
        assert_eq!(&hello[0..4], b"NXV1");
        assert_eq!(hello[4], 1);
        assert_eq!(hello[5], 1);
        assert_eq!(&hello[6..8], &[0, 0]);
        assert_eq!(u64::from_be_bytes(hello[8..16].try_into().unwrap()), 1234);
        assert_eq!(&hello[16..32], &nonce);
        let keys = derive_keys("secret", &nonce);
        let expect_mac = hmac_sha256(&keys.auth_key, &hello[..48]);
        assert_eq!(&hello[48..64], &expect_mac[..16]);
        let h1 = sha256(b"secret");
        assert_eq!(&hello[32..48], &h1[..16]);
        assert!(build_hello("secret", 9, &nonce, 0).is_err());
    }

    #[test]
    fn destination_encoding_variants() {
        let v4 = encode_destination(&SocksAddr::Ip("1.2.3.4:443".parse().unwrap()))
            .unwrap();
        assert_eq!(v4, vec![1, 1, 2, 3, 4, 0x01, 0xbb]);
        let (ip, port) = decode_destination(&v4).unwrap();
        assert_eq!(ip, "1.2.3.4".parse::<IpAddr>().unwrap());
        assert_eq!(port, 443);

        let v6 =
            encode_destination(&SocksAddr::Ip("[2001:db8::1]:53".parse().unwrap()))
                .unwrap();
        assert_eq!(v6[0], 3);
        assert_eq!(v6.len(), 19);

        let dom = encode_destination(&SocksAddr::Domain("example.com".into(), 80))
            .unwrap();
        assert_eq!(dom[0], 2);
        assert_eq!(dom[1], 11);
        assert_eq!(&dom[2..13], b"example.com");
        assert_eq!(&dom[13..15], &80u16.to_be_bytes());

        // Domain that is actually an IP literal is encoded as an IP.
        let lit =
            encode_destination(&SocksAddr::Domain("10.0.0.1".into(), 8080)).unwrap();
        assert_eq!(lit[0], 1);
        assert_eq!(lit.len(), 7);

        assert!(
            encode_destination(&SocksAddr::Domain("example.com".into(), 0)).is_err()
        );
        assert!(
            encode_destination(&SocksAddr::Ip("1.2.3.4:0".parse().unwrap()))
                .is_err()
        );
    }

    #[test]
    fn record_roundtrip_and_counter() {
        let key = [0x42u8; 32];
        let mut enc = RecordCipher::new(&key, TAG_C2S);
        let mut dec = RecordCipher::new(&key, TAG_C2S);
        for i in 0..5u8 {
            let payload = vec![i; 100 + i as usize * 37];
            let frame = enc.encode(CMD_DATA, &payload, 0, 64).unwrap();
            let total = u16::from_be_bytes([frame[0], frame[1]]) as usize;
            assert_eq!(total + 2, frame.len());
            let rec = dec.decode_frame(&frame).unwrap();
            assert_eq!(rec.cmd, CMD_DATA);
            assert_eq!(rec.payload, payload);
        }
        // Wrong key or tag must fail.
        let mut bad = RecordCipher::new(&key, TAG_S2C);
        let frame = enc.encode(CMD_DATA, b"hello", 0, 0).unwrap();
        assert!(bad.decode_frame(&frame).is_err());
    }

    #[test]
    fn record_limits_rejected() {
        let key = [1u8; 32];
        let mut enc = RecordCipher::new(&key, TAG_C2S);
        assert!(
            enc.encode(CMD_DATA, &vec![0u8; MAX_DATA_LEN + 1], 0, 0)
                .is_err()
        );
        assert!(
            enc.encode(CMD_ERROR, &vec![0u8; MAX_ERROR_LEN + 1], 0, 0)
                .is_err()
        );
        assert!(enc.encode(CMD_DATA, b"x", 10, 5).is_err());
        assert!(enc.encode(CMD_DATA, b"x", 0, MAX_PADDING + 1).is_err());
        assert!(enc.encode(5, b"x", 0, 0).is_err());
        assert!(enc.encode(CMD_ACK, b"x", 0, 0).is_err());
    }

    #[tokio::test]
    async fn read_record_stream_matches_encode() {
        let key = [0x11u8; 32];
        let mut enc = RecordCipher::new(&key, TAG_C2S);
        let mut dec = RecordCipher::new(&key, TAG_C2S);
        let f1 = enc.encode(CMD_ACK, &[], 0, 0).unwrap();
        let f2 = enc.encode(CMD_DATA, b"payload", 0, 16).unwrap();
        let f3 = enc.encode(CMD_EOS, &[], 0, 0).unwrap();
        let mut stream: &[u8] = &[f1, f2, f3].concat();
        let r1 = dec.read_record(&mut stream).await.unwrap();
        assert_eq!(r1.cmd, CMD_ACK);
        assert!(r1.payload.is_empty());
        let r2 = dec.read_record(&mut stream).await.unwrap();
        assert_eq!(r2.cmd, CMD_DATA);
        assert_eq!(r2.payload, b"payload");
        let r3 = dec.read_record(&mut stream).await.unwrap();
        assert_eq!(r3.cmd, CMD_EOS);
    }
}
