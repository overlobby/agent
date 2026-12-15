//! Bounds-checked big-endian readers and writers used by every codec, and
//! the shared decode and encode errors. Nothing here can panic: every access
//! goes through `get`/`get_mut` with checked arithmetic.

use core::fmt;

/// Why a message from the network could not be decoded.
///
/// Decoders are total: any byte string produces either a value or one of
/// these, never a panic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecodeError {
    /// The input ended before a required field.
    Truncated,
    /// A control message type this crate does not know.
    UnknownType(u8),
    /// A format or record version this crate does not implement.
    UnsupportedFormat(u8),
    /// A text field was not valid UTF-8.
    Utf8,
    /// A TLV field that may appear once appeared twice.
    DuplicateField(u8),
    /// A required TLV field was absent.
    MissingField(u8),
    /// A field had a value the protocol does not allow.
    Invalid(&'static str),
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("message truncated"),
            Self::UnknownType(t) => write!(f, "unknown message type {t:#04x}"),
            Self::UnsupportedFormat(v) => write!(f, "unsupported format version {v}"),
            Self::Utf8 => f.write_str("text field is not valid UTF-8"),
            Self::DuplicateField(t) => write!(f, "duplicate field tag {t}"),
            Self::MissingField(t) => write!(f, "missing required field tag {t}"),
            Self::Invalid(what) => write!(f, "invalid field: {what}"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for DecodeError {}

/// Why a message could not be encoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EncodeError {
    /// The output buffer is too small; `needed` is the full encoded length.
    BufferTooSmall {
        /// Bytes the encoding needs in total.
        needed: usize,
    },
    /// A field or list is longer than its length prefix can express, or the
    /// whole message would exceed [`crate::MAX_DATAGRAM_LEN`].
    TooLong,
    /// A field has a value the protocol does not allow.
    Invalid(&'static str),
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferTooSmall { needed } => {
                write!(f, "output buffer too small, {needed} bytes needed")
            }
            Self::TooLong => f.write_str("field or message too long"),
            Self::Invalid(what) => write!(f, "invalid field: {what}"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for EncodeError {}

/// Cursor over input bytes.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    #[inline(always)]
    pub(crate) const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    #[inline(always)]
    pub(crate) fn bytes(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        let end = self.pos.checked_add(n).ok_or(DecodeError::Truncated)?;
        let out = self.buf.get(self.pos..end).ok_or(DecodeError::Truncated)?;
        self.pos = end;
        Ok(out)
    }

    #[inline(always)]
    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.bytes(N)?);
        Ok(out)
    }

    #[inline(always)]
    pub(crate) fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.array::<1>()?[0])
    }

    #[inline(always)]
    pub(crate) fn u16(&mut self) -> Result<u16, DecodeError> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    #[inline(always)]
    pub(crate) fn u32(&mut self) -> Result<u32, DecodeError> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    #[inline(always)]
    pub(crate) fn u64(&mut self) -> Result<u64, DecodeError> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    /// Everything not yet read.
    #[inline(always)]
    pub(crate) fn rest(&mut self) -> &'a [u8] {
        let out = self.buf.get(self.pos..).unwrap_or(&[]);
        self.pos = self.buf.len();
        out
    }

    #[inline(always)]
    pub(crate) fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }
}

/// Cursor over an output buffer.
#[derive(Debug)]
pub(crate) struct Writer<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> Writer<'a> {
    #[inline(always)]
    pub(crate) fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    #[inline(always)]
    pub(crate) fn pos(&self) -> usize {
        self.pos
    }

    #[inline(always)]
    pub(crate) fn put(&mut self, src: &[u8]) -> Result<(), EncodeError> {
        let end = self
            .pos
            .checked_add(src.len())
            .ok_or(EncodeError::TooLong)?;
        let dst = self
            .buf
            .get_mut(self.pos..end)
            .ok_or(EncodeError::BufferTooSmall { needed: end })?;
        dst.copy_from_slice(src);
        self.pos = end;
        Ok(())
    }

    #[inline(always)]
    pub(crate) fn zeros(&mut self, n: usize) -> Result<(), EncodeError> {
        let end = self.pos.checked_add(n).ok_or(EncodeError::TooLong)?;
        let dst = self
            .buf
            .get_mut(self.pos..end)
            .ok_or(EncodeError::BufferTooSmall { needed: end })?;
        dst.fill(0);
        self.pos = end;
        Ok(())
    }

    #[inline(always)]
    pub(crate) fn u8(&mut self, v: u8) -> Result<(), EncodeError> {
        self.put(&[v])
    }

    #[inline(always)]
    pub(crate) fn u16(&mut self, v: u16) -> Result<(), EncodeError> {
        self.put(&v.to_be_bytes())
    }

    #[inline(always)]
    pub(crate) fn u32(&mut self, v: u32) -> Result<(), EncodeError> {
        self.put(&v.to_be_bytes())
    }

    #[inline(always)]
    pub(crate) fn u64(&mut self, v: u64) -> Result<(), EncodeError> {
        self.put(&v.to_be_bytes())
    }
}

/// Exact-length check helper: the encoder knows its length up front, so it
/// can report the full size needed rather than the first overflow point.
#[inline(always)]
pub(crate) fn ensure_len(out: &[u8], needed: usize) -> Result<(), EncodeError> {
    if out.len() < needed {
        Err(EncodeError::BufferTooSmall { needed })
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reader_is_bounds_checked() {
        let mut r = Reader::new(&[1, 2, 3]);
        assert_eq!(r.u16(), Ok(0x0102));
        assert_eq!(r.u16(), Err(DecodeError::Truncated));
        assert_eq!(r.u8(), Ok(3));
        assert_eq!(r.u8(), Err(DecodeError::Truncated));
        assert_eq!(r.bytes(usize::MAX), Err(DecodeError::Truncated));
        assert_eq!(r.rest(), &[] as &[u8]);
    }

    #[test]
    fn writer_is_bounds_checked() {
        let mut buf = [0u8; 3];
        let mut w = Writer::new(&mut buf);
        assert_eq!(w.u16(0xabcd), Ok(()));
        assert_eq!(w.u16(1), Err(EncodeError::BufferTooSmall { needed: 4 }));
        assert_eq!(w.u8(7), Ok(()));
        assert_eq!(buf, [0xab, 0xcd, 7]);
    }
}
