//! Injected randomness.
//!
//! Nothing in this crate draws randomness on its own. Functions that need
//! it (key generation, handshakes, session ids) take a
//! `&mut dyn SecureRandom`, so tests can run deterministically and the agent
//! and edge choose their source. [`OsRandom`] is the operating system's
//! CSPRNG and is what production code should pass.

use core::fmt;

/// The random source failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RandomError;

impl fmt::Display for RandomError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("random source failed")
    }
}

impl std::error::Error for RandomError {}

/// A cryptographically secure random source.
///
/// Implementations must be suitable for key generation. A deterministic
/// implementation is fine in tests and nowhere else.
pub trait SecureRandom {
    /// Fills `dest` entirely with random bytes.
    fn fill(&mut self, dest: &mut [u8]) -> Result<(), RandomError>;
}

impl<R: SecureRandom + ?Sized> SecureRandom for &mut R {
    fn fill(&mut self, dest: &mut [u8]) -> Result<(), RandomError> {
        (**self).fill(dest)
    }
}

/// The operating system's CSPRNG (via `getrandom`).
#[derive(Clone, Copy, Debug, Default)]
pub struct OsRandom;

impl SecureRandom for OsRandom {
    fn fill(&mut self, dest: &mut [u8]) -> Result<(), RandomError> {
        getrandom::fill(dest).map_err(|_| RandomError)
    }
}

pub(crate) fn array<const N: usize>(rng: &mut dyn SecureRandom) -> Result<[u8; N], RandomError> {
    let mut out = [0u8; N];
    rng.fill(&mut out)?;
    Ok(out)
}
