//! Shaping the `ClientHello` to resemble another TLS implementation.
//!
//! rustls sends the `ClientHello` rustls needs, and that hello is recognisably
//! rustls: a censor or a CDN can tell it apart from a browser by the set of
//! extensions alone, before a single byte of application data is exchanged.
//! For a plain HTTPS client that is nobody's problem. For a client whose whole
//! job is to be indistinguishable from a browser - anything built on Reality,
//! ShadowTLS or similar - it is the problem.
//!
//! This module carries the parts of that job which belong in the TLS stack,
//! and only those: GREASE (RFC 8701), and room for extensions rustls has no
//! reason to model. Which extensions a given browser sends, in what order,
//! with what bodies, is not knowledge rustls should hold - that lives in the
//! caller, expressed through [`RawExtension`].

use alloc::vec;
use alloc::vec::Vec;

use crate::crypto::SecureRandom;
use crate::msgs::base::PayloadU16;
use crate::msgs::enums::{HpkeAead, HpkeKdf};
use crate::msgs::handshake::{
    EncryptedClientHello, EncryptedClientHelloOuter, HpkeSymmetricCipherSuite, RawExtension,
};
use crate::{Error, SignatureScheme};

/// The sixteen values RFC 8701 reserves for GREASE.
///
/// They are spread across the codepoint space on purpose: a peer that special
/// cases one of them, or that chokes on an unknown value, is caught early
/// rather than years later when a real extension takes that number.
pub(crate) const GREASE_VALUES: [u16; 16] = [
    0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a, 0x8a8a, 0x9a9a, 0xaaaa, 0xbaba,
    0xcaca, 0xdada, 0xeaea, 0xfafa,
];

/// The ALPS extension, which needs an answer if the server accepts it.
pub(crate) const APPLICATION_SETTINGS: u16 = 0x44cd;

/// How the `ClientHello` should look on the wire.
///
/// The default sends what rustls has always sent. Every field below moves the
/// hello towards resembling something else, and none of them change what is
/// negotiated: GREASE values are ignored by any correct peer, and verbatim
/// extensions are the caller's business.
#[derive(Clone, Debug, Default)]
pub struct ClientHelloProfile {
    /// Advertise GREASE values (RFC 8701).
    ///
    /// When set, a reserved value is added to the cipher suite list, the
    /// supported groups list, the key share list, the signature algorithms list
    /// and the supported versions list, and two more appear as extensions of their own - one first in the
    /// extension list, one last, or before the pre-shared key offer if there is
    /// one. That is what browsers built on BoringSSL do, down to the bodies of
    /// the two: the first empty, the second a single zero byte.
    pub grease: bool,

    /// Send a GREASE `encrypted_client_hello` extension like BoringSSL's.
    ///
    /// Unlike [`EchMode::Grease`][crate::client::EchMode::Grease], this needs
    /// no HPKE provider and does not turn off TLS 1.2. It has no effect if the
    /// config has an ECH mode.
    pub grease_ech: bool,

    /// Extensions to send besides the ones rustls generates.
    ///
    /// They are shuffled together with those, as browsers do. Their types must
    /// not be ones that rustls generates itself.
    pub extensions: Vec<RawExtension>,

    /// The cipher suite list to put on the wire, in this order.
    ///
    /// By default rustls advertises the suites its provider holds, which is
    /// also the set it can negotiate. Those two are the same thing right up
    /// until the hello has to resemble an implementation that supports suites
    /// rustls does not - and every browser does, static RSA key exchange being
    /// the obvious case. The suite count and their order both feed the common
    /// fingerprints, so leaving them at what rustls happens to support gives
    /// the game away on its own.
    ///
    /// # This is a loaded gun
    ///
    /// Suites listed here are advertised and nothing more. If the peer selects
    /// one that the provider cannot actually do, the handshake fails - late,
    /// after the server has already committed to it. Two consequences:
    ///
    /// - keep every suite the provider supports in the list, or connections
    ///   will fail against perfectly ordinary servers;
    /// - only advertise suites rustls lacks where the peer cannot pick them,
    ///   which in practice means a peer pinned to TLS 1.3.
    ///
    /// Nothing else in the hello is derived from this field: the versions and
    /// key shares offered are still rustls own.
    pub cipher_suites: Option<Vec<u16>>,

    /// The signature algorithms to put on the wire, in this order.
    ///
    /// By default these are the ones the certificate verifier supports. For
    /// Reality that includes Ed25519, which browsers do not offer. Its servers
    /// use it without being offered it.
    pub signature_schemes: Option<Vec<SignatureScheme>>,
}

/// GREASE values chosen for one connection.
///
/// Picked once and kept, because a `HelloRetryRequest` makes us send a second
/// hello which has to agree with the first.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Grease {
    pub(crate) cipher_suite: u16,
    pub(crate) named_group: u16,
    pub(crate) version: u16,
    pub(crate) signature_scheme: u16,
    pub(crate) first_extension: u16,
    pub(crate) last_extension: u16,
}

impl Grease {
    /// The single byte browsers put in the GREASE key share.
    ///
    /// The content is meaningless by definition; the length is not, so it is
    /// fixed here rather than left to chance.
    pub(crate) const KEY_SHARE_PAYLOAD: [u8; 1] = [0x00];

    /// The body of the trailing GREASE extension.
    ///
    /// The leading one is empty and this one is a single zero byte. There is
    /// no reason for the asymmetry beyond BoringSSL doing it that way, and
    /// that is reason enough: matching it is the entire point.
    pub(crate) const LAST_EXTENSION_PAYLOAD: [u8; 1] = [0x00];

    pub(crate) fn new(random: &'static dyn SecureRandom) -> Result<Self, Error> {
        let mut seed = [0u8; 6];
        random.fill(&mut seed)?;

        let pick = |byte: u8| GREASE_VALUES[usize::from(byte & 0x0f)];

        // The two extension placeholders must differ: two extensions of the
        // same type in one hello is a protocol error, and a peer rejecting it
        // would be right to.
        let first_extension = pick(seed[3]);
        let mut last_extension = pick(seed[4]);
        if last_extension == first_extension {
            last_extension = GREASE_VALUES[usize::from(seed[4].wrapping_add(1) & 0x0f)];
        }

        Ok(Self {
            cipher_suite: pick(seed[0]),
            named_group: pick(seed[1]),
            version: pick(seed[2]),
            signature_scheme: pick(seed[5]),
            first_extension,
            last_extension,
        })
    }
}

/// The GREASE ECH extension that BoringSSL sends: a random key and payload. The
/// payload is as long as a typical encrypted inner hello.
pub(crate) fn grease_ech(random: &'static dyn SecureRandom) -> Result<EncryptedClientHello, Error> {
    let mut seed = [0u8; 2];
    random.fill(&mut seed)?;
    let [config_id, size] = seed;
    let mut enc = [0u8; 32];
    random.fill(&mut enc)?;
    let mut payload = vec![0; 32 * (4 + usize::from(size % 4)) + 16];
    random.fill(&mut payload)?;

    Ok(EncryptedClientHello::Outer(EncryptedClientHelloOuter {
        cipher_suite: HpkeSymmetricCipherSuite {
            kdf_id: HpkeKdf::HKDF_SHA256,
            aead_id: HpkeAead::AES_128_GCM,
        },
        config_id,
        enc: PayloadU16::new(enc.to_vec()),
        payload: PayloadU16::new(payload),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grease_values_are_the_reserved_ones() {
        // Every value is 0xNaNa, which is what makes them recognisable.
        for value in GREASE_VALUES {
            let [high, low] = value.to_be_bytes();
            assert_eq!(high, low);
            assert_eq!(low & 0x0f, 0x0a);
        }
    }
}
