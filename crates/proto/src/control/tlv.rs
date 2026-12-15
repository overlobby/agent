//! TLV encoding for extensible fields: `tag` u8, `len` u16 big-endian,
//! `value`. Unknown tags are skipped by every decoder, which is how fields
//! are added without a version bump.

use crate::wire::{Reader, Writer};
use crate::{DecodeError, EncodeError};

/// Bytes of TLV overhead per field.
pub const TLV_OVERHEAD: usize = 3;

/// Iterator over the TLVs in a byte string. Yields an error (once, then
/// stops) if a TLV runs past the end.
#[derive(Clone, Debug)]
pub struct TlvIter<'a> {
    r: Reader<'a>,
    failed: bool,
}

impl<'a> TlvIter<'a> {
    /// Iterates the TLVs in `bytes`.
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self {
            r: Reader::new(bytes),
            failed: false,
        }
    }
}

impl<'a> Iterator for TlvIter<'a> {
    type Item = Result<(u8, &'a [u8]), DecodeError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.r.remaining() == 0 {
            return None;
        }
        let item = (|| {
            let tag = self.r.u8()?;
            let len = self.r.u16()? as usize;
            Ok((tag, self.r.bytes(len)?))
        })();
        if item.is_err() {
            self.failed = true;
        }
        Some(item)
    }
}

/// Tracks which tags (0..=255) have been seen, to reject duplicates.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct SeenTags([u64; 4]);

impl SeenTags {
    /// Records `tag`; errors if it was already seen.
    pub(crate) fn see(&mut self, tag: u8) -> Result<(), DecodeError> {
        let word = self
            .0
            .get_mut((tag >> 6) as usize)
            .ok_or(DecodeError::Invalid("tag"))?;
        let bit = 1u64 << (tag & 63);
        if *word & bit != 0 {
            return Err(DecodeError::DuplicateField(tag));
        }
        *word |= bit;
        Ok(())
    }
}

pub(crate) fn put(w: &mut Writer<'_>, tag: u8, value: &[u8]) -> Result<(), EncodeError> {
    let len = u16::try_from(value.len()).map_err(|_| EncodeError::TooLong)?;
    w.u8(tag)?;
    w.u16(len)?;
    w.put(value)
}

pub(crate) fn fixed<const N: usize>(value: &[u8]) -> Result<[u8; N], DecodeError> {
    let mut r = Reader::new(value);
    let out = r
        .array::<N>()
        .map_err(|_| DecodeError::Invalid("TLV value too short"))?;
    Ok(out)
}

#[cfg(feature = "std")]
pub(crate) fn u8_of(v: &[u8]) -> Result<u8, DecodeError> {
    Ok(u8::from_be_bytes(fixed(v)?))
}
pub(crate) fn u16_of(v: &[u8]) -> Result<u16, DecodeError> {
    Ok(u16::from_be_bytes(fixed(v)?))
}
pub(crate) fn u32_of(v: &[u8]) -> Result<u32, DecodeError> {
    Ok(u32::from_be_bytes(fixed(v)?))
}
#[cfg(feature = "std")]
pub(crate) fn u64_of(v: &[u8]) -> Result<u64, DecodeError> {
    Ok(u64::from_be_bytes(fixed(v)?))
}
pub(crate) fn str_of(v: &[u8]) -> Result<&str, DecodeError> {
    core::str::from_utf8(v).map_err(|_| DecodeError::Utf8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iterates_and_stops_on_error() {
        let bytes = [1, 0, 1, 9, 2, 0, 0, 3, 0, 5, 1];
        let mut it = TlvIter::new(&bytes);
        assert_eq!(it.next(), Some(Ok((1, &[9][..]))));
        assert_eq!(it.next(), Some(Ok((2, &[][..]))));
        assert_eq!(it.next(), Some(Err(DecodeError::Truncated)));
        assert_eq!(it.next(), None);
    }

    #[test]
    fn duplicates() {
        let mut s = SeenTags::default();
        assert!(s.see(255).is_ok());
        assert!(s.see(0).is_ok());
        assert_eq!(s.see(255), Err(DecodeError::DuplicateField(255)));
    }
}
