//! Static keys for agents and PoPs (X25519, used by the Noise handshake).
//!
//! - [`PublicKey`]: 32 bytes; the same bytes as a tunnel's agent key in the PoPs' config
//!   and the PoP keys in the signed PoP list. Text form is standard base64
//!   with padding (44 characters), matching `Buffer.toString("base64")` and
//!   the config snapshot.
//! - [`StaticSecret`]: the private half. Zeroized on drop, never printed by
//!   `Debug`, and only exported as base64 through a zeroizing string.
//! - [`Fingerprint`]: a short display form of a public key for humans to
//!   compare (`overlobby key`, the dashboard's claim screen): the first 8 bytes
//!   of SHA-256 over the 32 raw key bytes, as four dash-separated groups of
//!   four lowercase hex digits, e.g. `3f2a-9c01-77d4-e0b8`. In TypeScript:
//!   `createHash("sha256").update(key).digest("hex").slice(0, 16)`, grouped.

use crate::rand::{RandomError, SecureRandom};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use core::fmt;
use core::str::FromStr;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

/// Length of an X25519 key.
pub const KEY_LEN: usize = 32;

/// A key could not be parsed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyError {
    /// Not valid standard base64.
    Base64,
    /// Wrong number of bytes.
    Length,
    /// Not a valid key for its algorithm.
    Invalid,
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Base64 => "key is not valid base64",
            Self::Length => "key has the wrong length",
            Self::Invalid => "key is not valid",
        })
    }
}

impl std::error::Error for KeyError {}

/// Decodes standard base64 into exactly `N` bytes, zeroizing scratch space.
pub(crate) fn decode_fixed<const N: usize>(s: &str) -> Result<Zeroizing<[u8; N]>, KeyError> {
    let s = s.trim();
    let mut buf = Zeroizing::new([0u8; 96]);
    if s.len() > 128 {
        return Err(KeyError::Length);
    }
    let n = STANDARD
        .decode_slice(s.as_bytes(), &mut buf[..])
        .map_err(|e| match e {
            base64::DecodeSliceError::OutputSliceTooSmall => KeyError::Length,
            base64::DecodeSliceError::DecodeError(_) => KeyError::Base64,
        })?;
    if n != N {
        return Err(KeyError::Length);
    }
    let mut out = Zeroizing::new([0u8; N]);
    out.copy_from_slice(&buf[..N]);
    Ok(out)
}

/// An X25519 static public key.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PublicKey([u8; KEY_LEN]);

impl PublicKey {
    /// Wraps raw key bytes.
    pub const fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// The raw key bytes.
    pub const fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    /// Standard base64 with padding.
    pub fn to_base64(&self) -> String {
        STANDARD.encode(self.0)
    }

    /// Parses standard base64 (surrounding whitespace ignored).
    pub fn from_base64(s: &str) -> Result<Self, KeyError> {
        Ok(Self(*decode_fixed::<KEY_LEN>(s)?))
    }

    /// Short display fingerprint (see the module docs).
    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint::of(&self.0)
    }
}

impl From<[u8; KEY_LEN]> for PublicKey {
    fn from(b: [u8; KEY_LEN]) -> Self {
        Self(b)
    }
}

impl From<PublicKey> for [u8; KEY_LEN] {
    fn from(k: PublicKey) -> Self {
        k.0
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_base64())
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({})", self.to_base64())
    }
}

impl FromStr for PublicKey {
    type Err = KeyError;
    fn from_str(s: &str) -> Result<Self, KeyError> {
        Self::from_base64(s)
    }
}

/// A short fingerprint of a public key for humans (see the module docs).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Fingerprint([u8; 8]);

impl Fingerprint {
    /// Fingerprint of raw public key bytes (any algorithm).
    pub fn of(public_key: &[u8]) -> Self {
        let digest = Sha256::digest(public_key);
        let mut out = [0u8; 8];
        if let Some(src) = digest.get(..8) {
            out.copy_from_slice(src);
        }
        Self(out)
    }

    /// The 8 fingerprint bytes.
    pub const fn as_bytes(&self) -> &[u8; 8] {
        &self.0
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, pair) in self.0.chunks(2).enumerate() {
            if i > 0 {
                f.write_str("-")?;
            }
            for b in pair {
                write!(f, "{b:02x}")?;
            }
        }
        Ok(())
    }
}

/// An X25519 static private key. Zeroized on drop; `Debug` is redacted.
#[derive(Clone)]
pub struct StaticSecret([u8; KEY_LEN]);

impl StaticSecret {
    /// Generates a key from the random source.
    pub fn generate(rng: &mut dyn SecureRandom) -> Result<Self, RandomError> {
        let mut k = Self([0u8; KEY_LEN]);
        rng.fill(&mut k.0)?;
        Ok(k)
    }

    /// Wraps raw private key bytes (any 32 bytes are valid; X25519 clamps).
    pub fn from_bytes(mut bytes: [u8; KEY_LEN]) -> Self {
        let k = Self(bytes);
        bytes.zeroize();
        k
    }

    /// The raw private key bytes. Handle with care.
    pub fn expose_secret(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    /// Base64 form for a key file, in a string zeroized on drop.
    pub fn to_base64(&self) -> Zeroizing<String> {
        Zeroizing::new(STANDARD.encode(self.0))
    }

    /// Parses the base64 form written by [`StaticSecret::to_base64`].
    pub fn from_base64(s: &str) -> Result<Self, KeyError> {
        Ok(Self(*decode_fixed::<KEY_LEN>(s)?))
    }

    /// The matching public key.
    pub fn public_key(&self) -> PublicKey {
        PublicKey(x25519_public(&self.0))
    }
}

impl Drop for StaticSecret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for StaticSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StaticSecret(<redacted>)")
    }
}

/// A static keypair for an agent or a PoP.
#[derive(Clone)]
pub struct StaticKeypair {
    secret: StaticSecret,
    public: PublicKey,
}

impl StaticKeypair {
    /// Generates a keypair.
    pub fn generate(rng: &mut dyn SecureRandom) -> Result<Self, RandomError> {
        Ok(Self::from_secret(StaticSecret::generate(rng)?))
    }

    /// Builds the keypair for an existing secret.
    pub fn from_secret(secret: StaticSecret) -> Self {
        let public = secret.public_key();
        Self { secret, public }
    }

    /// The private half.
    pub fn secret(&self) -> &StaticSecret {
        &self.secret
    }

    /// The public half.
    pub fn public(&self) -> PublicKey {
        self.public
    }
}

impl fmt::Debug for StaticKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StaticKeypair")
            .field("public", &self.public)
            .field("secret", &"<redacted>")
            .finish()
    }
}

/// X25519 public key for a private key, through the same implementation
/// the Noise handshake uses (snow's default resolver, curve25519-dalek).
fn x25519_public(secret: &[u8; KEY_LEN]) -> [u8; KEY_LEN] {
    use snow::params::DHChoice;
    use snow::resolvers::{CryptoResolver, DefaultResolver};
    let mut out = [0u8; KEY_LEN];
    if let Some(mut dh) = DefaultResolver.resolve_dh(&DHChoice::Curve25519) {
        dh.set(secret);
        if let Some(src) = dh.pubkey().get(..KEY_LEN) {
            out.copy_from_slice(src);
        }
        // Overwrite the copy of the secret inside the DH object.
        dh.set(&[0u8; KEY_LEN]);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc7748_public_key() {
        // RFC 7748 section 6.1, Alice.
        let sk = hex32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let pk = hex32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        assert_eq!(StaticSecret::from_bytes(sk).public_key().as_bytes(), &pk);
    }

    fn hex32(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    #[test]
    fn base64_and_fingerprint() {
        let pk = PublicKey::from_bytes([0u8; 32]);
        assert_eq!(
            pk.to_base64(),
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        );
        assert_eq!(pk.to_base64().len(), 44);
        assert_eq!(PublicKey::from_base64(&format!(" {pk}\n")), Ok(pk));
        assert_eq!(PublicKey::from_base64("AAAA"), Err(KeyError::Length));
        assert_eq!(PublicKey::from_base64("!!!!"), Err(KeyError::Base64));
        assert_eq!(
            PublicKey::from_base64(&"A".repeat(200)),
            Err(KeyError::Length)
        );
        // SHA-256 of 32 zero bytes starts 66687aadf862bd77.
        assert_eq!(pk.fingerprint().to_string(), "6668-7aad-f862-bd77");
    }

    #[test]
    fn secrets_are_redacted() {
        let sk = StaticSecret::from_bytes([7u8; 32]);
        assert_eq!(format!("{sk:?}"), "StaticSecret(<redacted>)");
        let kp = StaticKeypair::from_secret(sk.clone());
        let dbg = format!("{kp:?}");
        assert!(!dbg.contains(&*sk.to_base64()));
        assert!(dbg.contains("redacted"));
        let back = StaticSecret::from_base64(&sk.to_base64()).unwrap();
        assert_eq!(back.expose_secret(), sk.expose_secret());
    }
}
