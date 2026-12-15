//! Fixed-size record lists that work without an allocator: when encoding, a
//! list borrows a slice of records; when decoding, it borrows the wire bytes
//! and decodes records on iteration.
//!
//! On the wire a list is `count` u16, `stride` u8 (bytes per record), then
//! `count * stride` bytes. A decoder accepts any `stride` at least as large
//! as the record it knows and ignores the extra bytes of each record, so a
//! later protocol revision can append fields to a record without breaking
//! older readers. A record that has had fields appended also accepts the
//! shorter strides of its earlier revisions ([`Record::MIN_WIRE_LEN`]) and
//! gives the missing fields their documented defaults, so a newer reader
//! still understands an older writer.

use crate::wire::{Reader, Writer};
use crate::{DecodeError, EncodeError};
use core::fmt;

mod sealed {
    pub trait Sealed {}
}

/// A fixed-size wire record. Implemented by the record types of this crate.
pub trait Record: Copy + sealed::Sealed {
    /// Encoded size in bytes.
    const WIRE_LEN: usize;
    /// Smallest stride accepted when decoding: the size of the record's
    /// first revision. Fields beyond the stride take their defaults.
    const MIN_WIRE_LEN: usize = Self::WIRE_LEN;
    /// Decodes from at least `MIN_WIRE_LEN` bytes (extra bytes ignored;
    /// fields past the end of a shorter record take their defaults).
    fn read(bytes: &[u8]) -> Result<Self, DecodeError>;
    /// Encodes into exactly `WIRE_LEN` bytes.
    fn write(&self, out: &mut [u8]) -> Result<(), EncodeError>;
}

pub(crate) use sealed::Sealed;

/// A list of records: borrowed records (to encode) or borrowed wire bytes
/// (decoded).
#[derive(Clone, Copy)]
pub enum List<'a, T: Record> {
    /// Records to encode.
    Slice(&'a [T]),
    /// Records as decoded from the wire. Already validated.
    Wire {
        /// The record bytes (`count * stride`).
        bytes: &'a [u8],
        /// Bytes per record on the wire.
        stride: usize,
    },
}

impl<'a, T: Record> List<'a, T> {
    /// An empty list.
    pub const fn empty() -> Self {
        Self::Slice(&[])
    }

    /// Number of records.
    pub fn len(&self) -> usize {
        match self {
            Self::Slice(s) => s.len(),
            Self::Wire { bytes, stride } => bytes.len().checked_div(*stride).unwrap_or(0),
        }
    }

    /// Whether the list is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Iterates the records.
    pub fn iter(&self) -> ListIter<'a, T> {
        ListIter {
            list: *self,
            index: 0,
        }
    }

    /// Bytes the list takes on the wire (count, stride and records).
    pub fn encoded_len(&self) -> usize {
        3 + self.len() * T::WIRE_LEN
    }

    pub(crate) fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        let count = u16::try_from(self.len()).map_err(|_| EncodeError::TooLong)?;
        let stride = u8::try_from(T::WIRE_LEN).map_err(|_| EncodeError::TooLong)?;
        w.u16(count)?;
        w.u8(stride)?;
        let mut buf = [0u8; 255];
        for rec in self.iter() {
            let dst = buf.get_mut(..T::WIRE_LEN).ok_or(EncodeError::TooLong)?;
            rec.write(dst)?;
            w.put(dst)?;
        }
        Ok(())
    }

    pub(crate) fn decode(r: &mut Reader<'a>) -> Result<Self, DecodeError> {
        let count = r.u16()? as usize;
        let stride = r.u8()? as usize;
        if stride < T::MIN_WIRE_LEN {
            return Err(DecodeError::Invalid("record stride too small"));
        }
        let total = count.checked_mul(stride).ok_or(DecodeError::Truncated)?;
        let bytes = r.bytes(total)?;
        // Validate every record once so iteration cannot fail later.
        for chunk in bytes.chunks_exact(stride) {
            T::read(chunk)?;
        }
        Ok(Self::Wire { bytes, stride })
    }

    /// A list at the end of a message that older peers do not send.
    pub(crate) fn decode_if_any(r: &mut Reader<'a>) -> Result<Self, DecodeError> {
        if r.remaining() == 0 {
            return Ok(Self::empty());
        }
        Self::decode(r)
    }

    #[cfg(feature = "std")]
    /// Collects the records into a vector.
    pub fn to_vec(&self) -> Vec<T> {
        self.iter().collect()
    }
}

/// Iterator over a [`List`].
#[derive(Clone)]
pub struct ListIter<'a, T: Record> {
    list: List<'a, T>,
    index: usize,
}

impl<T: Record> Iterator for ListIter<'_, T> {
    type Item = T;

    fn next(&mut self) -> Option<T> {
        let i = self.index;
        self.index = i.checked_add(1)?;
        match self.list {
            List::Slice(s) => s.get(i).copied(),
            List::Wire { bytes, stride } => {
                let start = i.checked_mul(stride)?;
                let end = start.checked_add(stride)?;
                // Validated at decode time; a failure here just ends the list.
                T::read(bytes.get(start..end)?).ok()
            }
        }
    }
}

impl<T: Record + PartialEq> PartialEq for List<'_, T> {
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len() && self.iter().eq(other.iter())
    }
}

impl<T: Record + Eq> Eq for List<'_, T> {}

impl<T: Record + fmt::Debug> fmt::Debug for List<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}
