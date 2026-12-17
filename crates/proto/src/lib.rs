//! Wire protocol between the Overlobby agent and the edge (PoPs), and between
//! PoPs.
//!
//! The exact formats are in the module docs; `README.md` lists which module
//! has which, and the rules for changing them.
//!
//! # Layers
//!
//! The crate has a `no_std` core that is allocation-free and builds for the
//! BPF target, and a `std` layer (the default `std` feature) on top.
//!
//! | Module | Needs `std` | What |
//! |---|---|---|
//! | [`envelope`] | no | 28-byte header, packet kinds, receiver rules |
//! | [`seq`] | no | Sequence number: 8-bit lane, 56-bit counter |
//! | [`mac`] | no | SipHash-2-4 per-packet MAC, word API for XDP |
//! | [`replay`] | no | Sliding replay window, PoP lock-free decision |
//! | [`nat`] | no | NAT rebinding decision, packed endpoints |
//! | [`session`] | no | Pending/confirmed session takeover, keepalive timing |
//! | [`control`] | no (owned helpers need `std`) | Control message codecs |
//! | [`mtu`] | no | Overhead, inner MTU, MSS clamping |
//! | [`version`] | no | Envelope version sets |
//! | `rand` | yes | Injected randomness (`SecureRandom`, `OsRandom`) |
//! | `keys` | yes | X25519 static keys, base64, fingerprints |
//! | `handshake` | yes | Noise IK initiator and responder, sans-IO |
//! | `poplist` | yes | Ed25519-signed PoP list |
//!
//! Nothing in this crate does I/O, reads a clock or draws randomness on its
//! own: callers pass bytes, times and a random source in, and get bytes and
//! decisions out.
//!
//! # eBPF rules for the core
//!
//! Everything the XDP program uses is written so the BPF verifier can accept
//! it: no recursion, loops only with a compile-time bound, no panicking
//! paths (no unchecked slice indexing, no overflow panics), no 128-bit
//! arithmetic and no floating point. The hot functions are
//! `#[inline(always)]`. See [`mac`] for the pattern the XDP program should
//! use to feed packet bytes to the MAC.
#![cfg_attr(not(any(feature = "std", test)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod control;
pub mod envelope;
pub mod mac;
pub mod mtu;
pub mod nat;
pub mod replay;
pub mod seq;
pub mod session;
#[cfg(feature = "std")]
pub mod stream;
pub mod version;
mod wire;

#[cfg(feature = "std")]
pub mod handshake;
#[cfg(feature = "std")]
pub mod keys;
#[cfg(feature = "std")]
pub mod poplist;
#[cfg(feature = "std")]
pub mod rand;
#[cfg(feature = "std")]
pub mod release;
#[cfg(feature = "std")]
pub mod sealed;

/// Compiles and runs the examples in `README.md` as doc tests.
#[cfg(all(doctest, feature = "std"))]
#[doc = include_str!("../README.md")]
pub struct ReadmeDoctests;

pub use envelope::{Envelope, EnvelopeError, Header, Kind};
pub use wire::{DecodeError, EncodeError};

/// Envelope version implemented by this crate. Always the first byte of
/// every envelope. Bumped only for incompatible changes such as adding
/// encryption; compatible additions use TLV fields and capability bits.
pub const VERSION: u8 = 1;

/// UDP port the edge listens on for agent and mesh traffic.
pub const EDGE_PORT: u16 = 7844;

/// Length of the per-packet MAC field in the envelope header.
pub const MAC_LEN: usize = 8;

/// Length of a per-session MAC key (a SipHash-2-4 key).
pub const MAC_KEY_LEN: usize = 16;

/// Bytes added to every tunnelled packet with an IPv4 outer header:
/// 20 (IPv4) + 8 (UDP) + 28 (envelope).
pub const OVERHEAD_V4: usize = mtu::OVERHEAD_V4;

/// Largest UDP payload (envelope header plus payload) any receiver accepts:
/// a 1500-byte outer IPv4 path minus the IPv4 and UDP headers. The XDP MAC
/// loop bound is derived from this, so a larger datagram is malformed.
pub const MAX_DATAGRAM_LEN: usize = 1472;
