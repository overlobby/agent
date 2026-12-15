//! NAT rebinding as a pure decision, and the packed endpoint format.
//!
//! Rebinding is when the agent's public address or port changes without the
//! agent doing anything (its NAT made a new mapping, or the host moved
//! networks). Packets then arrive from a new outer source with a valid MAC.
//! The rule, applied by XDP to from-agent data and authenticated
//! control alike:
//!
//! 1. Verify the MAC first. Nothing about an unauthenticated packet can
//!    change state.
//! 2. The packet must arrive at the PoP address the session was created on;
//!    otherwise drop (a different address needs a new handshake).
//! 3. Mesh sessions never rebind: PoP addresses are fixed by the PoP list.
//! 4. From the stored endpoint: normal replay check (not too old against
//!    `rx_max`, then the counter claimed in the session's shared window).
//! 5. From a new source: require `seq > rx_max`, the counter claimed in the
//!    shared window and a successful CAS raising `rx_max` to `seq`
//!    ([`crate::replay::pop_check`] returns
//!    [`crate::replay::PopAction::Rebind`]); then store the new endpoint with
//!    one atomic 64-bit store and emit an event.
//!
//! [`decide`] performs steps 1 to 5 except the shared-window claim
//! ([`crate::replay::claim_with`]), the CAS and the stores.

use crate::replay::{self, PopAction, ReplayError};
use core::fmt;

/// Packs an IPv4 address and UDP port into the 64-bit endpoint value
/// stored in `SessionState::peer_ep`: address in the high 32 bits,
/// port in the next 16, zero in the low 16. One aligned 64-bit store replaces
/// it, so readers never see half an update.
///
/// The address and port are numeric values (`u32::from(Ipv4Addr)`,
/// host-order port). The XDP program converts from the packet's network
/// byte order with `u32::from_be` / `u16::from_be` first; what matters is
/// that every writer and reader of the map uses this function.
#[inline(always)]
pub const fn pack_endpoint(addr: u32, port: u16) -> u64 {
    ((addr as u64) << 32) | ((port as u64) << 16)
}

/// Address part of a packed endpoint.
#[inline(always)]
pub const fn endpoint_addr(ep: u64) -> u32 {
    (ep >> 32) as u32
}

/// Port part of a packed endpoint.
#[inline(always)]
pub const fn endpoint_port(ep: u64) -> u16 {
    (ep >> 16) as u16
}

/// The session's state as XDP reads it.
#[derive(Clone, Copy, Debug)]
pub struct SessionView {
    /// Mesh session (`SessionEntry::flags & MESH`).
    pub is_mesh: bool,
    /// Our address the peer dialled (`SessionEntry::local_addr`).
    pub local_addr: u32,
    /// Current peer endpoint (`SessionState::peer_ep`), packed.
    pub endpoint: u64,
    /// Shared highest accepted `seq` (`SessionState::rx_max`), as read.
    pub rx_max: u64,
}

/// The received packet as XDP sees it.
#[derive(Clone, Copy, Debug)]
pub struct RxPacket {
    /// The MAC verified under the session key. Must be checked first.
    pub mac_verified: bool,
    /// Outer destination address.
    pub dst_addr: u32,
    /// Outer source, packed with [`pack_endpoint`].
    pub src: u64,
    /// Raw `seq`.
    pub seq: u64,
}

/// What to do with an authenticated packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RxDecision {
    /// From the current endpoint. Claim the counter in the shared window
    /// (drop if that fails); raise `rx_max` if asked.
    Accept {
        /// See [`PopAction::Accept`].
        raise_rx_max: bool,
    },
    /// From a new source. Claim the counter in the shared window, then CAS
    /// `rx_max` from the value read to `seq`; if both succeed store
    /// `new_endpoint` and emit a rebind event; otherwise drop.
    Rebind {
        /// The packed endpoint to store.
        new_endpoint: u64,
    },
}

/// Why [`decide`] dropped a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RxDrop {
    /// The MAC did not verify (or was not checked).
    Unauthenticated,
    /// Arrived at a PoP address other than the session's.
    WrongLocalAddress,
    /// A mesh session packet from a source other than the peer's listed
    /// address.
    MeshSourceMismatch,
    /// Rejected by the replay check.
    Replay(ReplayError),
}

impl fmt::Display for RxDrop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthenticated => f.write_str("MAC not verified"),
            Self::WrongLocalAddress => f.write_str("wrong local address for session"),
            Self::MeshSourceMismatch => f.write_str("mesh packet from unexpected source"),
            Self::Replay(e) => write!(f, "replay check: {e}"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for RxDrop {}

/// The receive decision for an authenticated packet on a PoP: MAC gate,
/// local address, mesh source pinning, replay and rebinding.
#[inline(always)]
pub fn decide(session: &SessionView, pkt: &RxPacket) -> Result<RxDecision, RxDrop> {
    if !pkt.mac_verified {
        return Err(RxDrop::Unauthenticated);
    }
    if pkt.dst_addr != session.local_addr {
        return Err(RxDrop::WrongLocalAddress);
    }
    let same = pkt.src == session.endpoint;
    if session.is_mesh && !same {
        return Err(RxDrop::MeshSourceMismatch);
    }
    match replay::pop_check(session.rx_max, pkt.seq, same) {
        Ok(PopAction::Accept { raise_rx_max }) => Ok(RxDecision::Accept { raise_rx_max }),
        Ok(PopAction::Rebind) => Ok(RxDecision::Rebind {
            new_endpoint: pkt.src,
        }),
        Err(e) => Err(RxDrop::Replay(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packing() {
        let ep = pack_endpoint(0xc0a8_0001, 51820);
        assert_eq!(endpoint_addr(ep), 0xc0a8_0001);
        assert_eq!(endpoint_port(ep), 51820);
        assert_eq!(ep & 0xffff, 0);
    }

    #[test]
    fn rebinding_rules() {
        let ep = pack_endpoint(1, 1000);
        let s = SessionView {
            is_mesh: false,
            local_addr: 7,
            endpoint: ep,
            rx_max: 10,
        };
        let pkt = |src, seq| RxPacket {
            mac_verified: true,
            dst_addr: 7,
            src,
            seq,
        };
        assert_eq!(
            decide(&s, &pkt(ep, 11)),
            Ok(RxDecision::Accept { raise_rx_max: true })
        );
        assert_eq!(
            decide(&s, &pkt(ep, 9)),
            Ok(RxDecision::Accept {
                raise_rx_max: false
            })
        );
        let new = pack_endpoint(1, 2000);
        assert_eq!(
            decide(&s, &pkt(new, 11)),
            Ok(RxDecision::Rebind { new_endpoint: new })
        );
        // Replayed old packet from elsewhere cannot move the endpoint.
        assert_eq!(
            decide(&s, &pkt(new, 10)),
            Err(RxDrop::Replay(ReplayError::RebindNotNewer))
        );
        assert_eq!(
            decide(
                &s,
                &RxPacket {
                    mac_verified: false,
                    ..pkt(ep, 11)
                }
            ),
            Err(RxDrop::Unauthenticated)
        );
        assert_eq!(
            decide(
                &s,
                &RxPacket {
                    dst_addr: 8,
                    ..pkt(ep, 11)
                }
            ),
            Err(RxDrop::WrongLocalAddress)
        );
        let mesh = SessionView { is_mesh: true, ..s };
        assert_eq!(
            decide(&mesh, &pkt(new, 11)),
            Err(RxDrop::MeshSourceMismatch)
        );
        assert!(decide(&mesh, &pkt(ep, 11)).is_ok());
    }
}
