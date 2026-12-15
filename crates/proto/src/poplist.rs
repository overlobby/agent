//! The signed PoP list.
//!
//! Signed with Ed25519 by a key the operator holds offline. Agents and PoPs
//! accept a list only if the signature verifies under one of their trusted
//! keys (two are trusted at a time, for rotation) and its serial number is
//! greater than the cached one. There is no expiry: an old list keeps
//! working through a long control-plane outage.
//!
//! # Format
//!
//! A signed list is `body ‖ signature`, where `signature` is the 64-byte
//! Ed25519 signature over [`SIGNING_CONTEXT`] ‖ `body`. All integers are
//! big-endian.
//!
//! | Field | Size | Notes |
//! |---|---|---|
//! | magic | 4 | `GSPL` |
//! | format | u8 | [`FORMAT`] (1) |
//! | serial | u64 | Only increases |
//! | issued_at | u64 | Unix seconds, for display |
//! | ext_len | u16 | Length of list-level extension bytes, then those bytes (ignored today) |
//! | pop_count | u16 | |
//! | pops | … | `pop_count` records, each `rec_len` u16 then the record |
//!
//! PoP record (bytes beyond the fields below, up to `rec_len`, are ignored so
//! fields can be appended):
//!
//! | Field | Size | Notes |
//! |---|---|---|
//! | pop_id | u16 | Non-zero, unique, never reused; the envelope `pop` value |
//! | state | u8 | 1 active, 2 draining, 3 retired |
//! | static_key | 32 | X25519 Noise static key |
//! | name | u8 len + UTF-8 | |
//! | region | u8 len + UTF-8 | |
//! | https_host | u8 len + UTF-8 | Status and latency endpoints |
//! | v4 addrs | u8 count + 4 each | Agent-facing IPv4 addresses (UDP 7844) |
//! | v6 addrs | u8 count + 16 each | Agent-facing IPv6 addresses (unused in v1) |
//! | pool addrs | u8 count + 8 each | `pool_id` u32, IPv4 address u32 |
//! | site | u8 len + UTF-8 | Left out when empty; absent reads as empty |
//!
//! [`PopList::sign`] is what the offline signing tool calls;
//! [`SignedPopList::verify`] is what agents and PoPs call.

use crate::control::PoolAddress;
use crate::keys::{decode_fixed, Fingerprint, KeyError, PublicKey};
use crate::rand::{RandomError, SecureRandom};
use crate::wire::Reader;
use crate::{DecodeError, EncodeError};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use core::fmt;
use core::net::{Ipv4Addr, Ipv6Addr};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use std::collections::HashSet;
use zeroize::Zeroizing;

/// Magic bytes at the start of a list body.
pub const MAGIC: [u8; 4] = *b"GSPL";
/// Body format version.
pub const FORMAT: u8 = 1;
/// Domain-separation prefix for the signature.
pub const SIGNING_CONTEXT: &[u8] = b"overlobby-poplist-v1\n";
/// Length of an Ed25519 signature.
pub const SIGNATURE_LEN: usize = 64;

/// Lifecycle state of a PoP in the list.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PopState {
    /// Takes new links.
    Active,
    /// Keeps mesh and existing links up but takes no new links.
    Draining,
    /// Tear down.
    Retired,
    /// A state this version does not know; treat as not usable.
    Other(u8),
}

impl PopState {
    fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Active,
            2 => Self::Draining,
            3 => Self::Retired,
            o => Self::Other(o),
        }
    }

    fn as_u8(self) -> u8 {
        match self {
            Self::Active => 1,
            Self::Draining => 2,
            Self::Retired => 3,
            Self::Other(o) => o,
        }
    }

    /// Whether agents may pick this PoP for a new link.
    pub fn accepts_new_links(self) -> bool {
        self == Self::Active
    }

    /// Whether mesh peers should hold sessions with this PoP.
    pub fn in_mesh(self) -> bool {
        matches!(self, Self::Active | Self::Draining)
    }
}

/// One PoP.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PopEntry {
    /// PoP id (non-zero).
    pub id: u16,
    /// Lifecycle state.
    pub state: PopState,
    /// Noise static public key.
    pub static_key: PublicKey,
    /// Display name.
    pub name: String,
    /// Region label.
    pub region: String,
    /// HTTPS hostname for status and latency endpoints.
    pub https_host: String,
    /// Agent-facing IPv4 addresses.
    pub agent_addrs_v4: Vec<Ipv4Addr>,
    /// Agent-facing IPv6 addresses (not used in version 1).
    pub agent_addrs_v6: Vec<Ipv6Addr>,
    /// Pool addresses this PoP owns.
    pub pool_addrs: Vec<PoolAddress>,
    /// The location this PoP is in, shared by every PoP there.
    /// Empty means the PoP is alone at its location: compare sites with
    /// [`PopEntry::same_site`], never directly.
    pub site: String,
}

impl PopEntry {
    /// Whether both PoPs are in the same location. Two PoPs without a site
    /// are not.
    pub fn same_site(&self, other: &PopEntry) -> bool {
        !self.site.is_empty() && self.site == other.site
    }
}

/// The PoP list content.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PopList {
    /// Serial number; a list is accepted only if it is greater than the
    /// cached one.
    pub serial: u64,
    /// Issue time, Unix seconds.
    pub issued_at: u64,
    /// The PoPs.
    pub pops: Vec<PopEntry>,
}

/// Why a PoP list was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PopListError {
    /// No trusted key verifies the signature.
    BadSignature,
    /// The body does not decode.
    Decode(DecodeError),
    /// The list cannot be encoded.
    Encode(EncodeError),
    /// The serial is not greater than the cached one (rollback).
    NotNewer {
        /// Serial of the offered list.
        offered: u64,
        /// Serial already held.
        cached: u64,
    },
}

impl fmt::Display for PopListError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadSignature => f.write_str("PoP list signature does not verify"),
            Self::Decode(e) => write!(f, "PoP list body: {e}"),
            Self::Encode(e) => write!(f, "PoP list encoding: {e}"),
            Self::NotNewer { offered, cached } => {
                write!(f, "PoP list serial {offered} is not newer than {cached}")
            }
        }
    }
}

impl std::error::Error for PopListError {}

impl From<DecodeError> for PopListError {
    fn from(e: DecodeError) -> Self {
        Self::Decode(e)
    }
}

fn put_str(out: &mut Vec<u8>, s: &str) -> Result<(), EncodeError> {
    let n = u8::try_from(s.len()).map_err(|_| EncodeError::TooLong)?;
    out.push(n);
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

fn get_str(r: &mut Reader<'_>) -> Result<String, DecodeError> {
    let n = r.u8()? as usize;
    let b = r.bytes(n)?;
    core::str::from_utf8(b)
        .map(str::to_owned)
        .map_err(|_| DecodeError::Utf8)
}

fn count_u8(n: usize) -> Result<u8, EncodeError> {
    u8::try_from(n).map_err(|_| EncodeError::TooLong)
}

impl PopList {
    /// Encodes the body (the signed bytes, without the context prefix).
    pub fn to_body(&self) -> Result<Vec<u8>, EncodeError> {
        self.validate()
            .map_err(|_| EncodeError::Invalid("PoP list"))?;
        let mut out = Vec::with_capacity(64 + self.pops.len() * 128);
        out.extend_from_slice(&MAGIC);
        out.push(FORMAT);
        out.extend_from_slice(&self.serial.to_be_bytes());
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        let count = u16::try_from(self.pops.len()).map_err(|_| EncodeError::TooLong)?;
        out.extend_from_slice(&count.to_be_bytes());
        for p in &self.pops {
            let mut rec = Vec::with_capacity(128);
            rec.extend_from_slice(&p.id.to_be_bytes());
            rec.push(p.state.as_u8());
            rec.extend_from_slice(p.static_key.as_bytes());
            put_str(&mut rec, &p.name)?;
            put_str(&mut rec, &p.region)?;
            put_str(&mut rec, &p.https_host)?;
            rec.push(count_u8(p.agent_addrs_v4.len())?);
            for a in &p.agent_addrs_v4 {
                rec.extend_from_slice(&a.octets());
            }
            rec.push(count_u8(p.agent_addrs_v6.len())?);
            for a in &p.agent_addrs_v6 {
                rec.extend_from_slice(&a.octets());
            }
            rec.push(count_u8(p.pool_addrs.len())?);
            for pa in &p.pool_addrs {
                rec.extend_from_slice(&pa.pool_id.to_be_bytes());
                rec.extend_from_slice(&pa.addr.octets());
            }
            // Left out when empty, so a list without sites keeps the bytes
            // it had before the field existed. A field appended after this
            // one must write it always.
            if !p.site.is_empty() {
                put_str(&mut rec, &p.site)?;
            }
            let len = u16::try_from(rec.len()).map_err(|_| EncodeError::TooLong)?;
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(&rec);
        }
        Ok(out)
    }

    /// Decodes a body. Total: never panics. Call only on a body whose
    /// signature verified (or through [`SignedPopList::verify`]).
    pub fn from_body(body: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(body);
        if r.array::<4>()? != MAGIC {
            return Err(DecodeError::Invalid("PoP list magic"));
        }
        let format = r.u8()?;
        if format != FORMAT {
            return Err(DecodeError::UnsupportedFormat(format));
        }
        let serial = r.u64()?;
        let issued_at = r.u64()?;
        let ext = r.u16()? as usize;
        r.bytes(ext)?;
        let count = r.u16()? as usize;
        let mut pops = Vec::with_capacity(count.min(1024));
        for _ in 0..count {
            let len = r.u16()? as usize;
            let mut p = Reader::new(r.bytes(len)?);
            let id = p.u16()?;
            let state = PopState::from_u8(p.u8()?);
            let static_key = PublicKey::from_bytes(p.array()?);
            let name = get_str(&mut p)?;
            let region = get_str(&mut p)?;
            let https_host = get_str(&mut p)?;
            let n4 = p.u8()?;
            let mut agent_addrs_v4 = Vec::with_capacity(n4 as usize);
            for _ in 0..n4 {
                agent_addrs_v4.push(Ipv4Addr::from(p.array::<4>()?));
            }
            let n6 = p.u8()?;
            let mut agent_addrs_v6 = Vec::with_capacity(n6 as usize);
            for _ in 0..n6 {
                agent_addrs_v6.push(Ipv6Addr::from(p.array::<16>()?));
            }
            let np = p.u8()?;
            let mut pool_addrs = Vec::with_capacity(np as usize);
            for _ in 0..np {
                pool_addrs.push(PoolAddress {
                    pool_id: p.u32()?,
                    addr: Ipv4Addr::from(p.array::<4>()?),
                });
            }
            // Lists signed before the field existed end here.
            let site = if p.remaining() == 0 {
                String::new()
            } else {
                get_str(&mut p)?
            };
            pops.push(PopEntry {
                id,
                state,
                static_key,
                name,
                region,
                https_host,
                agent_addrs_v4,
                agent_addrs_v6,
                pool_addrs,
                site,
            });
        }
        let list = Self {
            serial,
            issued_at,
            pops,
        };
        list.validate()?;
        Ok(list)
    }

    /// Checks list-level rules: PoP ids non-zero and unique, static keys
    /// unique.
    pub fn validate(&self) -> Result<(), DecodeError> {
        let mut ids = HashSet::new();
        let mut keys = HashSet::new();
        for p in &self.pops {
            if p.id == 0 {
                return Err(DecodeError::Invalid("PoP id zero"));
            }
            if !ids.insert(p.id) {
                return Err(DecodeError::Invalid("duplicate PoP id"));
            }
            if !keys.insert(p.static_key) {
                return Err(DecodeError::Invalid("duplicate PoP static key"));
            }
        }
        Ok(())
    }

    /// Signs the list (offline tool).
    pub fn sign(&self, key: &PopListSigningKey) -> Result<SignedPopList, PopListError> {
        let body = self.to_body().map_err(PopListError::Encode)?;
        let sig = key.0.sign(&signed_message(&body));
        Ok(SignedPopList {
            body,
            signature: sig.to_bytes(),
        })
    }

    /// The entry for a PoP id.
    pub fn pop(&self, id: u16) -> Option<&PopEntry> {
        self.pops.iter().find(|p| p.id == id)
    }
}

fn signed_message(body: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(SIGNING_CONTEXT.len() + body.len());
    m.extend_from_slice(SIGNING_CONTEXT);
    m.extend_from_slice(body);
    m
}

/// A signed list as distributed: body and signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedPopList {
    body: Vec<u8>,
    signature: [u8; SIGNATURE_LEN],
}

impl SignedPopList {
    /// The distributable bytes: body then signature.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = self.body.clone();
        v.extend_from_slice(&self.signature);
        v
    }

    /// Splits distributable bytes. Does not verify anything yet.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PopListError> {
        let split = bytes
            .len()
            .checked_sub(SIGNATURE_LEN)
            .ok_or(PopListError::Decode(DecodeError::Truncated))?;
        let (body, sig) = bytes.split_at(split);
        let mut signature = [0u8; SIGNATURE_LEN];
        signature.copy_from_slice(sig);
        Ok(Self {
            body: body.to_vec(),
            signature,
        })
    }

    /// Base64 of [`SignedPopList::to_bytes`], for text caches and JSON.
    pub fn to_base64(&self) -> String {
        STANDARD.encode(self.to_bytes())
    }

    /// Parses the base64 form.
    pub fn from_base64(s: &str) -> Result<Self, PopListError> {
        let bytes = STANDARD
            .decode(s.trim())
            .map_err(|_| PopListError::Decode(DecodeError::Invalid("base64")))?;
        Self::from_bytes(&bytes)
    }

    /// Verifies the signature under any of `trusted`, then decodes the body.
    pub fn verify(&self, trusted: &[PopListVerifyingKey]) -> Result<PopList, PopListError> {
        let msg = signed_message(&self.body);
        let sig = Signature::from_bytes(&self.signature);
        if !trusted
            .iter()
            .any(|k| k.0.verify_strict(&msg, &sig).is_ok())
        {
            return Err(PopListError::BadSignature);
        }
        Ok(PopList::from_body(&self.body)?)
    }

    /// [`SignedPopList::verify`] plus rollback protection: the serial must
    /// be greater than `cached_serial` (if any).
    pub fn verify_newer(
        &self,
        trusted: &[PopListVerifyingKey],
        cached_serial: Option<u64>,
    ) -> Result<PopList, PopListError> {
        let list = self.verify(trusted)?;
        if let Some(cached) = cached_serial {
            if list.serial <= cached {
                return Err(PopListError::NotNewer {
                    offered: list.serial,
                    cached,
                });
            }
        }
        Ok(list)
    }
}

/// The offline PoP-list signing key (Ed25519). Zeroized on drop; `Debug`
/// shows only the public half.
pub struct PopListSigningKey(SigningKey);

impl PopListSigningKey {
    /// Generates a key from the random source.
    pub fn generate(rng: &mut dyn SecureRandom) -> Result<Self, RandomError> {
        let seed = Zeroizing::new(crate::rand::array::<32>(rng)?);
        Ok(Self(SigningKey::from_bytes(&seed)))
    }

    /// From a 32-byte seed.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self(SigningKey::from_bytes(seed))
    }

    /// The seed as base64, in a string zeroized on drop.
    pub fn to_base64(&self) -> Zeroizing<String> {
        let seed = Zeroizing::new(self.0.to_bytes());
        Zeroizing::new(STANDARD.encode(&seed[..]))
    }

    /// Parses the base64 seed.
    pub fn from_base64(s: &str) -> Result<Self, KeyError> {
        let seed = decode_fixed::<32>(s)?;
        Ok(Self::from_seed(&seed))
    }

    /// The public half, to build into agents and PoPs.
    pub fn verifying_key(&self) -> PopListVerifyingKey {
        PopListVerifyingKey(self.0.verifying_key())
    }
}

impl fmt::Debug for PopListSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PopListSigningKey")
            .field("public", &self.verifying_key())
            .field("secret", &"<redacted>")
            .finish()
    }
}

/// A trusted PoP-list verifying key (Ed25519 public key).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PopListVerifyingKey(VerifyingKey);

impl PopListVerifyingKey {
    /// From 32 bytes; rejects encodings that are not valid points.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, KeyError> {
        VerifyingKey::from_bytes(bytes)
            .map(Self)
            .map_err(|_| KeyError::Invalid)
    }

    /// The 32 bytes.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    /// Standard base64.
    pub fn to_base64(&self) -> String {
        STANDARD.encode(self.0.to_bytes())
    }

    /// Parses standard base64.
    pub fn from_base64(s: &str) -> Result<Self, KeyError> {
        Self::from_bytes(&*decode_fixed::<32>(s)?)
    }

    /// Short display fingerprint.
    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint::of(&self.0.to_bytes())
    }
}

impl fmt::Debug for PopListVerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PopListVerifyingKey({})", self.to_base64())
    }
}

impl fmt::Display for PopListVerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_base64())
    }
}
