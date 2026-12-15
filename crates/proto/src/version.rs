//! Sets of envelope versions, as carried in handshake message 1 (what the
//! agent supports), handshake message 2 refusals and the version `Error`
//! (what the PoP supports).
//!
//! Wire form: a `u32` bitmap, big-endian, where bit `n` set means envelope
//! version `n` is supported. Version 0 is never valid, so bit 0 is always
//! clear. Versions above 31 cannot be expressed; by then a new bitmap field
//! can be added as a TLV.

use crate::VERSION;

/// A set of envelope versions (bit `n` = version `n`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VersionSet(u32);

impl VersionSet {
    /// The empty set.
    pub const EMPTY: Self = Self(0);

    /// The versions this crate implements: just [`VERSION`].
    pub const SUPPORTED: Self = Self(1 << VERSION);

    /// Builds a set from its wire bitmap. Bit 0 (version 0) is cleared.
    #[inline(always)]
    pub const fn from_bits(bits: u32) -> Self {
        Self(bits & !1)
    }

    /// The wire bitmap.
    #[inline(always)]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// A set holding one version. Version 0 or above 31 gives the empty set.
    #[inline(always)]
    pub const fn single(version: u8) -> Self {
        if version == 0 || version > 31 {
            Self::EMPTY
        } else {
            Self(1u32.wrapping_shl(version as u32))
        }
    }

    /// Adds a version (ignored if 0 or above 31).
    #[must_use]
    #[inline(always)]
    pub const fn with(self, version: u8) -> Self {
        Self(self.0 | Self::single(version).0)
    }

    /// Whether `version` is in the set.
    #[inline(always)]
    pub const fn contains(self, version: u8) -> bool {
        Self::single(version).0 != 0 && self.0 & Self::single(version).0 != 0
    }

    /// Whether the set is empty.
    #[inline(always)]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The highest version in the set.
    #[inline(always)]
    pub const fn highest(self) -> Option<u8> {
        if self.0 == 0 {
            None
        } else {
            // leading_zeros is at most 30 here because bit 0 is clear.
            Some((31 - self.0.leading_zeros()) as u8)
        }
    }

    /// The highest version in both sets: what a PoP picks in message 2.
    #[inline(always)]
    pub const fn highest_common(self, other: Self) -> Option<u8> {
        Self(self.0 & other.0).highest()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negotiation() {
        let agent = VersionSet::EMPTY.with(1).with(2);
        let pop = VersionSet::SUPPORTED;
        assert_eq!(agent.highest_common(pop), Some(1));
        assert_eq!(agent.highest(), Some(2));
        assert_eq!(VersionSet::single(3).highest_common(pop), None);
        assert!(!VersionSet::from_bits(1).contains(0));
        assert!(VersionSet::from_bits(1).is_empty());
        assert_eq!(VersionSet::single(32), VersionSet::EMPTY);
        assert!(VersionSet::from_bits(u32::MAX).contains(31));
        assert_eq!(VersionSet::from_bits(u32::MAX).highest(), Some(31));
    }
}
