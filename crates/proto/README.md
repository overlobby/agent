# overlobby-proto

The wire protocol between the Overlobby agent (on a host's machine) and the
edge PoPs, and between PoPs.

- Default feature `std`: everything. `default-features = false`: the `no_std`,
  allocation-free core that the XDP program uses (`bpfel-unknown-none`).
- No dependencies on other crates in this repository.
- Sans-IO: nothing opens sockets, reads clocks or draws randomness. Time comes in
  as values and randomness through `&mut dyn SecureRandom`, so tests are
  deterministic.

## Formats

The exact bytes are in the module docs. All integers are big-endian unless stated
otherwise.

| Format | Where |
|---|---|
| Envelope header (28 bytes), sequence numbers | `src/envelope.rs`, `src/seq.rs` |
| Per-packet MAC, and how XDP feeds packet bytes to it | `src/mac.rs` |
| Replay window | `src/replay.rs` |
| Control messages | `src/control/mod.rs` |
| `SessionInfo`, the tunnel list | `src/control/session_info.rs` |
| `StatusReport` | `src/control/status.rs` |
| `PlayerReport`: a PoP's latency samples for an agent's players | `src/control/quality.rs` |
| Messages between PoPs, `LinkRecord` | `src/control/mesh.rs` |
| Handshake, its prologues and TLVs | `src/handshake.rs` |
| Keys and fingerprints | `src/keys.rs` |
| Signed PoP list and its extension items (where shared worlds are) | `src/poplist.rs` |
| Encrypted stream for a game's web page | `src/stream.rs` |
| Signed release file | `src/release.rs` |
| Sealed pairing code | `src/sealed.rs` |

Rules for changing them:

- The first byte of every envelope is its version, in every version. What the MAC
  covers is part of the wire format.
- Bodies only grow at the end: decoders ignore bytes after the fields they know, skip
  unknown TLV tags and accept records longer than they know. Flag bits and tags are
  never reused.
- `Error` is permanent: whatever envelope versions exist later, it is a version-1
  envelope that every agent ever shipped can read.
- No unauthenticated reply is larger than the request that caused it, so a PoP cannot
  amplify traffic towards a spoofed address.
- A tunnel that only lets in listed players is in a list apart from the others, so
  that an agent that does not know the flag does not serve it.

## Using the crate

The examples are compiled and run as doc tests.

### Agent and PoP: a handshake

```rust
use overlobby_proto::handshake::*;
use overlobby_proto::keys::StaticKeypair;
use overlobby_proto::rand::OsRandom;
use overlobby_proto::session::LinkRole;
use overlobby_proto::version::VersionSet;
use std::time::SystemTime;

let mut rng = OsRandom;
let agent = StaticKeypair::generate(&mut rng)?;
let pop = StaticKeypair::generate(&mut rng)?;
let pop_id = 7;

// Agent: build message 1 (pop key and id come from the signed PoP list).
let hello = AgentHello {
    timestamp: Tai64N::from_system_time(SystemTime::now()),
    versions: VersionSet::SUPPORTED,
    agent_version: "0.1.0".into(),
    role: LinkRole::Active,
    link_epoch: 1,
    capabilities: 0,
};
let (mut initiator, msg1) =
    AgentInitiator::start(agent.secret(), &pop.public(), pop_id, &hello, &mut rng)?;

// PoP daemon: decrypt, decide, answer.
let mut guard = TimestampGuard::new();
let incoming = read_agent_init(pop.secret(), pop_id, &msg1)?;
let msg2 = if incoming.agent_key() != agent.public() {
    // Not in config: authenticated refusal, the agent tries another PoP.
    incoming.refuse(Refusal::UnknownAgent, &mut rng)?
} else {
    guard.check_and_record(&incoming.agent_key(), incoming.hello().timestamp)?;
    let version = negotiate_version(incoming.hello().versions).expect("common version");
    let session = SessionGrant::generate(&mut rng, |_id| false /* id in use? */)?;
    incoming.accept(&AgentWelcome::new(session, version), &mut rng)?
};

// Agent: read message 2.
match initiator.read_response(&msg2)? {
    Outcome::Accepted(welcome) => {
        assert_eq!(welcome.mtu_default, 1400);
        // Use welcome.session.id and welcome.session.key from now on.
    }
    Outcome::Refused(reason) => panic!("refused: {reason:?}"),
}
# Ok::<(), Box<dyn std::error::Error>>(())
```

### Agent: sending and receiving

```rust
use overlobby_proto::control::{self, ControlMessage, Keepalive};
use overlobby_proto::envelope::{Envelope, Header, Kind};
use overlobby_proto::replay::LaneReplay;
use overlobby_proto::seq::{SeqCounter, LANE_AGENT};
use overlobby_proto::{mac, MAX_DATAGRAM_LEN};

let key = [7u8; 16]; // from the handshake
let session = 42;
let mut tx = SeqCounter::new(LANE_AGENT);
let mut buf = [0u8; MAX_DATAGRAM_LEN];

// A reply from the game server (an inner IPv4 packet).
let inner = [0x45u8; 40];
let header = Header::authenticated(Kind::FromAgent, 0, session, tx.next_seq()?.to_wire());
let n = Envelope::write(&header, &inner, &mut buf)?;
mac::seal(&key, &mut buf[..n])?;

// A keepalive that marks this link active.
let mut ka = [0u8; 128];
let ka_len = control::encode_authenticated(
    &ControlMessage::Keepalive(Keepalive { active: true, link_epoch: 5, ..Keepalive::default() }),
    session,
    tx.next_seq()?,
    &key,
    &mut ka,
)?;
assert!(ka_len < 128);

// Receiving from the PoP: parse, verify the MAC, then the replay window
// (lanes 0 and 1).
let mut rx = LaneReplay::<2>::new();
let env = Envelope::parse(&buf[..n])?;
mac::verify(&key, &buf[..n])?;
rx.check_and_mark(env.header.seq)?;
assert!(rx.check_and_mark(env.header.seq).is_err()); // duplicate
# Ok::<(), Box<dyn std::error::Error>>(())
```

## Tests and fixtures

- `cargo test -p overlobby-proto` (and with `--no-default-features`).
- `tests/fixtures/` holds golden bytes. If a change alters the wire format, they
  fail. Regenerate them only after a deliberate, versioned change:
  `OVERLOBBY_UPDATE_FIXTURES=1 cargo test -p overlobby-proto --test fixtures`.
- `control_status_report_v1`, `mesh_link_update_v1` and `mesh_route_nack_v1` are
  frozen: an older agent's report and an older PoP's 56-byte link records, only
  decoded and never regenerated.
- `envelope_mac_vectors.txt` is shared with the XDP program's tests.
