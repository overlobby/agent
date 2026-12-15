//! A short secret for one agent: only the holder of the private key can read
//! it. Our website's API sends the pairing code this way, so nobody can pair
//! a computer by knowing its public key.
//!
//! It is one message of the Noise one-way pattern
//! `Noise_N_25519_ChaChaPoly_BLAKE2s`: the sender's one-use public key
//! (32 bytes), then the encrypted text with its tag (16 bytes). The prologue
//! is [`PROLOGUE`]. It does not say who sent it; the agent got it over HTTPS.

use crate::handshake::{fill_slot, Slot, SlotResolver};
use crate::keys::{PublicKey, StaticSecret};
use crate::rand::SecureRandom;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use core::fmt;
use zeroize::Zeroizing;

/// The Noise pattern of a sealed text.
pub const PATTERN: &str = "Noise_N_25519_ChaChaPoly_BLAKE2s";
/// Ties a sealed text to this use.
pub const PROLOGUE: &[u8] = b"overlobby pairing code v1";
/// Longest text that can be sealed.
pub const MAX_TEXT: usize = 256;
/// What sealing adds: the one-use key and the tag.
pub const OVERHEAD: usize = 32 + 16;

/// Not sealed for this key, damaged, or too long.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealedError;

impl fmt::Display for SealedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the text is not sealed for this key")
    }
}

impl std::error::Error for SealedError {}

fn builder<'a>(random: Slot) -> Result<snow::Builder<'a>, SealedError> {
    let params = PATTERN.parse().map_err(|_| SealedError)?;
    snow::Builder::with_resolver(params, Box::new(SlotResolver(random))).prologue(PROLOGUE).map_err(|_| SealedError)
}

/// Seals `text` so that only the holder of `to`'s private key can read it.
pub fn seal(to: &PublicKey, text: &[u8], rng: &mut dyn SecureRandom) -> Result<Vec<u8>, SealedError> {
    if text.len() > MAX_TEXT {
        return Err(SealedError);
    }
    let random = Slot::default();
    fill_slot(&random, rng).map_err(|_| SealedError)?;
    let mut hs = builder(random)?.remote_public_key(to.as_bytes()).and_then(|b| b.build_initiator()).map_err(|_| SealedError)?;
    let mut out = vec![0u8; text.len() + OVERHEAD];
    let n = hs.write_message(text, &mut out).map_err(|_| SealedError)?;
    out.truncate(n);
    Ok(out)
}

/// Reads a text sealed for this key.
pub fn open(key: &StaticSecret, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, SealedError> {
    if sealed.len() < OVERHEAD || sealed.len() > MAX_TEXT + OVERHEAD {
        return Err(SealedError);
    }
    let mut hs = builder(Slot::default())?.local_private_key(key.expose_secret()).and_then(|b| b.build_responder()).map_err(|_| SealedError)?;
    let mut out = Zeroizing::new(vec![0u8; sealed.len()]);
    let n = hs.read_message(sealed, &mut out).map_err(|_| SealedError)?;
    out.truncate(n);
    Ok(out)
}

/// [`seal`], as base64.
pub fn seal_base64(to: &PublicKey, text: &[u8], rng: &mut dyn SecureRandom) -> Result<String, SealedError> {
    Ok(STANDARD.encode(seal(to, text, rng)?))
}

/// [`open`] for base64, as the API sends it.
pub fn open_base64(key: &StaticSecret, sealed: &str) -> Result<Zeroizing<Vec<u8>>, SealedError> {
    if sealed.len() > (MAX_TEXT + OVERHEAD).div_ceil(3) * 4 {
        return Err(SealedError);
    }
    open(key, &STANDARD.decode(sealed).map_err(|_| SealedError)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rand::OsRandom;

    #[test]
    fn only_the_key_holder_reads_it() {
        let key = StaticSecret::from_bytes([7; 32]);
        let sealed = seal(&key.public_key(), b"WDJB-MJHT-KQRS", &mut OsRandom).unwrap();
        assert_eq!(sealed.len(), 14 + OVERHEAD);
        assert_eq!(&open(&key, &sealed).unwrap()[..], b"WDJB-MJHT-KQRS");
        assert_eq!(open(&StaticSecret::from_bytes([8; 32]), &sealed), Err(SealedError));
        assert_ne!(sealed, seal(&key.public_key(), b"WDJB-MJHT-KQRS", &mut OsRandom).unwrap(), "a new one-use key each time");
    }

    #[test]
    fn damaged_short_and_long_are_refused() {
        let key = StaticSecret::from_bytes([7; 32]);
        let sealed = seal(&key.public_key(), b"x", &mut OsRandom).unwrap();
        for i in 0..sealed.len() {
            let mut bad = sealed.clone();
            bad[i] ^= 1;
            assert!(open(&key, &bad).is_err(), "byte {i}");
            assert!(open(&key, &sealed[..i]).is_err(), "length {i}");
        }
        assert!(open(&key, &[0; MAX_TEXT + OVERHEAD + 1]).is_err());
        assert!(seal(&key.public_key(), &[0; MAX_TEXT + 1], &mut OsRandom).is_err());
    }
}
