//! An encrypted byte stream from a PoP to an agent, inside a TCP connection.
//!
//! The envelope authenticates a player's packets but does not encrypt them,
//! because games bring their own encryption. HTTPS for a game's web page ends
//! at the PoP, so the PoP encrypts that traffic again on the way to the agent.
//!
//! It starts with the handshake of the agent link's Noise pattern
//! ([`crate::handshake::NOISE_PATTERN`]) with the prologue [`PROLOGUE`]:
//!
//! 1. PoP to agent, [`INIT_LEN`] bytes: the first Noise message. Its payload
//!    is the tunnel id, big endian.
//! 2. Agent to PoP, [`REPLY_LEN`] bytes: the second, without a payload.
//!
//! Then both sides send frames: the length of the rest (u16, big endian) and
//! one Noise transport message of up to [`MAX_DATA`] bytes of data. Each
//! direction counts its frames from zero, and that is the nonce. A frame
//! without data ends a direction, so a stream that was cut short is told from
//! one that ended.
//!
//! A recorded first message can be sent again, but whoever does that cannot
//! send a frame. Do nothing with the stream before its first frame is read.

use crate::handshake::{fill_slot, Slot, SlotResolver, NOISE_PATTERN};
use crate::keys::{PublicKey, StaticSecret, KEY_LEN};
use crate::rand::SecureRandom;
use core::fmt;
use std::sync::Arc;

/// Ties the handshake to this use.
pub const PROLOGUE: &[u8] = b"overlobby stream v1";
/// Length of the PoP's handshake message.
pub const INIT_LEN: usize = 32 + 48 + 8 + TAG;
/// Length of the agent's answer.
pub const REPLY_LEN: usize = 32 + TAG;
/// Most data in one frame.
pub const MAX_DATA: usize = 16 * 1024 - HEAD - TAG;
/// What a frame adds to its data.
pub const FRAME_OVERHEAD: usize = HEAD + TAG;

const TAG: usize = 16;
const HEAD: usize = 2;

/// The stream cannot be trusted or read any more. Close it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamError;

impl fmt::Display for StreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the encrypted stream is damaged or not for us")
    }
}

impl std::error::Error for StreamError {}

fn builder<'a>(secret: &'a StaticSecret, rng: &mut dyn SecureRandom) -> Result<snow::Builder<'a>, StreamError> {
    let random = Slot::default();
    fill_slot(&random, rng).map_err(|_| StreamError)?;
    let params = NOISE_PATTERN.parse().map_err(|_| StreamError)?;
    snow::Builder::with_resolver(params, Box::new(SlotResolver(random)))
        .prologue(PROLOGUE)
        .and_then(|b| b.local_private_key(secret.expose_secret()))
        .map_err(|_| StreamError)
}

fn halves(hs: snow::HandshakeState) -> Result<(Sealer, Opener), StreamError> {
    let t = Arc::new(hs.into_stateless_transport_mode().map_err(|_| StreamError)?);
    let sealer = Sealer { noise: t.clone(), frames: 0 };
    Ok((sealer, Opener { noise: t, frames: 0, partial: Vec::new(), ended: false }))
}

/// A stream the PoP has asked for.
pub struct Opening(snow::HandshakeState);

impl Opening {
    /// Starts a stream to `agent` for `tunnel`. Send the returned bytes.
    pub fn start(
        secret: &StaticSecret,
        agent: &PublicKey,
        tunnel: u64,
        rng: &mut dyn SecureRandom,
    ) -> Result<(Self, [u8; INIT_LEN]), StreamError> {
        let mut hs = builder(secret, rng)?
            .remote_public_key(agent.as_bytes())
            .and_then(|b| b.build_initiator())
            .map_err(|_| StreamError)?;
        let mut out = [0; INIT_LEN];
        let n = hs.write_message(&tunnel.to_be_bytes(), &mut out).map_err(|_| StreamError)?;
        (n == INIT_LEN).then_some((Self(hs), out)).ok_or(StreamError)
    }

    /// Takes the agent's answer.
    pub fn finish(mut self, reply: &[u8; REPLY_LEN]) -> Result<(Sealer, Opener), StreamError> {
        let n = self.0.read_message(reply, &mut [0; REPLY_LEN]).map_err(|_| StreamError)?;
        if n != 0 {
            return Err(StreamError);
        }
        halves(self.0)
    }
}

/// Answers a stream for `tunnel`. `known` says whether a key is a PoP's.
pub fn accept(
    secret: &StaticSecret,
    init: &[u8; INIT_LEN],
    tunnel: u64,
    known: impl FnOnce(&PublicKey) -> bool,
    rng: &mut dyn SecureRandom,
) -> Result<([u8; REPLY_LEN], Sealer, Opener), StreamError> {
    let mut hs = builder(secret, rng)?.build_responder().map_err(|_| StreamError)?;
    let mut payload = [0; INIT_LEN];
    let n = hs.read_message(init, &mut payload).map_err(|_| StreamError)?;
    let from = hs.get_remote_static().and_then(|k| <[u8; KEY_LEN]>::try_from(k).ok());
    let from = PublicKey::from_bytes(from.ok_or(StreamError)?);
    if payload.get(..n) != Some(&tunnel.to_be_bytes()) || !known(&from) {
        return Err(StreamError);
    }
    let mut reply = [0; REPLY_LEN];
    let n = hs.write_message(&[], &mut reply).map_err(|_| StreamError)?;
    if n != REPLY_LEN {
        return Err(StreamError);
    }
    let (sealer, opener) = halves(hs)?;
    Ok((reply, sealer, opener))
}

/// The sending half.
pub struct Sealer {
    noise: Arc<snow::StatelessTransportState>,
    frames: u64,
}

impl Sealer {
    /// Adds the frames for `data` to `out`.
    pub fn seal(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<(), StreamError> {
        data.chunks(MAX_DATA).try_for_each(|c| self.frame(c, out))
    }

    /// Adds the frame that ends this direction. Send nothing after it.
    pub fn finish(&mut self, out: &mut Vec<u8>) -> Result<(), StreamError> {
        self.frame(&[], out)
    }

    fn frame(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<(), StreamError> {
        let sealed = data.len() + TAG;
        out.extend_from_slice(&u16::try_from(sealed).map_err(|_| StreamError)?.to_be_bytes());
        let at = out.len();
        out.resize(at + sealed, 0);
        let space = out.get_mut(at..).ok_or(StreamError)?;
        let n = self.noise.write_message(self.frames, data, space).map_err(|_| StreamError)?;
        self.frames += 1;
        (n == sealed).then_some(()).ok_or(StreamError)
    }
}

/// The receiving half.
pub struct Opener {
    noise: Arc<snow::StatelessTransportState>,
    frames: u64,
    /// A frame that has not arrived in full.
    partial: Vec<u8>,
    ended: bool,
}

impl Opener {
    /// Takes received bytes and adds the data in them to `out`. Nothing that
    /// was changed on the way gets into it.
    pub fn open(&mut self, mut received: &[u8], out: &mut Vec<u8>) -> Result<(), StreamError> {
        while !received.is_empty() {
            if self.ended {
                return Err(StreamError);
            }
            if self.partial.is_empty() {
                // Most frames arrive whole and need no copy.
                if let Some((frame, rest)) = split(received)? {
                    self.frame(frame, out)?;
                    received = rest;
                    continue;
                }
            }
            let want = match self.partial.first_chunk::<HEAD>() {
                None => HEAD,
                Some(h) => HEAD + length(*h)?,
            };
            let n = received.len().min(want.saturating_sub(self.partial.len()));
            let (now, rest) = received.split_at_checked(n).ok_or(StreamError)?;
            self.partial.extend_from_slice(now);
            received = rest;
            let mut partial = std::mem::take(&mut self.partial);
            if let Some((frame, _)) = split(&partial)? {
                self.frame(frame, out)?;
                partial.clear();
            }
            self.partial = partial;
        }
        Ok(())
    }

    /// Whether the other side ended its direction. If the connection closes
    /// before that, the stream was cut short.
    pub fn ended(&self) -> bool {
        self.ended
    }

    fn frame(&mut self, sealed: &[u8], out: &mut Vec<u8>) -> Result<(), StreamError> {
        let at = out.len();
        out.resize(at + sealed.len(), 0);
        let space = out.get_mut(at..).ok_or(StreamError)?;
        let read = self.noise.read_message(self.frames, sealed, space);
        out.truncate(at + read.as_ref().map_or(0, |n| *n));
        self.ended = read.map_err(|_| StreamError)? == 0;
        self.frames += 1;
        Ok(())
    }
}

fn length(head: [u8; HEAD]) -> Result<usize, StreamError> {
    let n = usize::from(u16::from_be_bytes(head));
    (TAG..=MAX_DATA + TAG).contains(&n).then_some(n).ok_or(StreamError)
}

/// A frame without its length, and what follows it.
type Split<'a> = (&'a [u8], &'a [u8]);

/// The first frame of `b`, if all of it is there.
fn split(b: &[u8]) -> Result<Option<Split<'_>>, StreamError> {
    let Some((head, rest)) = b.split_first_chunk::<HEAD>() else { return Ok(None) };
    Ok(rest.split_at_checked(length(*head)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rand::OsRandom;

    fn keys() -> (StaticSecret, StaticSecret) {
        (StaticSecret::from_bytes([3; 32]), StaticSecret::from_bytes([4; 32]))
    }

    type Half = (Sealer, Opener);

    fn pair() -> (Half, Half) {
        let (pop, agent) = keys();
        let (o, init) = Opening::start(&pop, &agent.public_key(), 7, &mut OsRandom).unwrap();
        let (reply, s, r) = accept(&agent, &init, 7, |k| *k == pop.public_key(), &mut OsRandom).unwrap();
        (o.finish(&reply).unwrap(), (s, r))
    }

    #[test]
    fn carries_data_both_ways_in_any_pieces() {
        let (mut pop, mut agent) = pair();
        let data: Vec<u8> = (0..70_000u32).map(|i| i as u8).collect();
        for piece in [1, 2, 3, 17, 1_400, 16_384, 100_000] {
            for (from, to) in [(&mut pop.0, &mut agent.1), (&mut agent.0, &mut pop.1)] {
                let (mut wire, mut got) = (Vec::new(), Vec::new());
                from.seal(&data, &mut wire).unwrap();
                assert_eq!(wire.len(), data.len() + data.len().div_ceil(MAX_DATA) * FRAME_OVERHEAD);
                for c in wire.chunks(piece) {
                    to.open(c, &mut got).unwrap();
                }
                assert!(got == data && !to.ended(), "pieces of {piece}");
            }
        }
        let mut wire = Vec::new();
        pop.0.finish(&mut wire).unwrap();
        agent.1.open(&wire, &mut Vec::new()).unwrap();
        assert!(agent.1.ended() && !pop.1.ended());
        assert_eq!(agent.1.open(b"x", &mut Vec::new()), Err(StreamError), "nothing follows the end");
    }

    #[test]
    fn only_a_pop_gets_a_stream_and_only_for_its_tunnel() {
        let (pop, agent) = keys();
        let (_, init) = Opening::start(&pop, &agent.public_key(), 7, &mut OsRandom).unwrap();
        let ok = |k: &StaticSecret, init: &[u8; INIT_LEN], tunnel, known| accept(k, init, tunnel, |_| known, &mut OsRandom).is_ok();
        assert!(ok(&agent, &init, 7, true));
        assert!(!ok(&agent, &init, 8, true), "another tunnel");
        assert!(!ok(&agent, &init, 7, false), "not a PoP");
        assert!(!ok(&pop, &init, 7, true), "another agent");
        for i in 0..INIT_LEN {
            let mut bad = init;
            bad[i] ^= 1;
            assert!(!ok(&agent, &bad, 7, true), "byte {i}");
        }
    }

    #[test]
    fn a_damaged_reply_or_frame_is_refused() {
        let (pop, agent) = keys();
        for i in 0..REPLY_LEN {
            let (o, init) = Opening::start(&pop, &agent.public_key(), 7, &mut OsRandom).unwrap();
            let (mut reply, ..) = accept(&agent, &init, 7, |_| true, &mut OsRandom).unwrap();
            reply[i] ^= 1;
            assert!(o.finish(&reply).is_err(), "byte {i}");
        }
        for i in 0..5 + FRAME_OVERHEAD {
            let (mut pop, mut agent) = pair();
            let (mut wire, mut got) = (Vec::new(), Vec::new());
            pop.0.seal(b"hello", &mut wire).unwrap();
            wire[i] ^= 1;
            // A longer length waits for bytes that never come.
            let r = agent.1.open(&wire, &mut got);
            assert!(got.is_empty() && (r.is_err() || i < HEAD), "byte {i}");
        }
        // The same frame twice, and frames in the wrong order.
        let (mut pop, mut agent) = pair();
        let (mut a, mut b) = (Vec::new(), Vec::new());
        pop.0.seal(b"a", &mut a).unwrap();
        pop.0.seal(b"b", &mut b).unwrap();
        assert!(agent.1.open(&b, &mut Vec::new()).is_err());
        agent.1.open(&a, &mut Vec::new()).unwrap();
        assert!(agent.1.open(&a, &mut Vec::new()).is_err());
    }
}
