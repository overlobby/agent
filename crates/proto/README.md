# overlobby-proto

The wire protocol between the Overlobby agent (on a host's machine) and the
edge PoPs, and between PoPs. This file is the exact format and the usage guide.
The code wins over it.

- Default feature `std`: everything.
- `default-features = false`: a `no_std`, allocation-free core that builds
  for `bpfel-unknown-none`. It holds everything the XDP program needs: the
  envelope layout, packet kinds, sequence and lane encoding, the per-packet
  MAC, the replay window, and the rebinding decision.
- No dependencies on other crates in this repository.

| Module | `no_std` | Contents |
|---|---|---|
| `envelope` | yes | `Header`, `Kind`, `Envelope`, receiver rules (`validate_v1`), field offsets |
| `seq` | yes | `Seq`, lanes, `SeqCounter` |
| `mac` | yes | SipHash-2-4, `MAC_COVERAGE`, XDP word API, `MacKey` |
| `replay` | yes | `ReplayWindow`, `LaneReplay`, `pop_check`, `SharedWindow`, `claim_with` |
| `nat` | yes | `pack_endpoint`, `decide` (rebinding) |
| `session` | yes | `SessionTakeover`, `KeepaliveTiming`, `LinkRole` |
| `control` | yes (plus `std` helpers) | All control messages, packet encode/decode |
| `mtu` | yes | Overhead, inner MTU, MSS clamping |
| `version` | yes | `VersionSet` |
| `rand` | no | `SecureRandom`, `OsRandom` |
| `keys` | no | `StaticSecret`, `PublicKey`, `StaticKeypair`, `Fingerprint` |
| `handshake` | no | Noise IK initiator and responder (sans-IO) |
| `stream` | no | Encrypted stream from a PoP to an agent, for a game's web page; format in the module docs |
| `poplist` | no | Signed PoP list |
| `release` | no | Signed release file of the host app; format in the module docs |
| `sealed` | no | The pairing code, readable only by the agent it is for; format in the module docs |

Nothing in the crate opens sockets, reads clocks or draws randomness
itself. Time comes in as values and randomness through `&mut dyn
SecureRandom`, so tests are deterministic.

## Wire format

All multi-byte integers are big-endian unless stated otherwise.

### Outer transport

| Field | Value |
|---|---|
| Outer IP | IPv4 in version 1; DF set on PoP-sent packets |
| UDP port | 7844 (`EDGE_PORT`) on the PoP side, both for agents and for mesh |
| UDP checksum | Zero on PoP-sent packets; receivers accept zero or valid |
| Overhead | 20 + 8 + 28 = 56 bytes (`OVERHEAD_V4`) |
| Largest datagram | 1472 bytes of UDP payload (`MAX_DATAGRAM_LEN`); larger is malformed |

### Envelope header (28 bytes)

| Offset | Size | Field | Rule (version 1) |
|---|---|---|---|
| 0 | 1 | `version` | `1`. Always the first byte, in every version. |
| 1 | 1 | `kind` | 1 `ToAgent`, 2 `FromAgent`, 3 `Mesh`, 4 `Control` |
| 2 | 2 | `pop` | Entry PoP id on `Mesh` (non-zero); zero on every other kind |
| 4 | 8 | `session` | Zero only on unauthenticated control messages |
| 12 | 8 | `seq` | Lane (top 8 bits) and counter (low 56 bits, from 1); zero iff `session` is zero |
| 20 | 8 | `mac` | SipHash-2-4 tag, little-endian; zero iff `session` is zero |
| 28 | … | payload | Up to the UDP length field (never the frame end) |

Lanes: 0 is the PoP's XDP program and the agent, 1 is the PoP's daemon,
2 to 255 are reserved. Agent packets must use lane 0, and so do all packets on
mesh sessions.

### Per-packet MAC

SipHash-2-4. The 128-bit key is split into `k0` (bytes 0..8) and `k1`
(bytes 8..16), each read little-endian. The output is written little-endian
into `mac`. The MAC input is the envelope with bytes 20..28 replaced:

| MAC input bytes | Content |
|---|---|
| 0..20 | Header bytes 0..20 |
| 20..28 | Zero (whole-packet coverage). Under prefix coverage: payload length u32 BE, then 4 zero bytes. |
| 28.. | Payload: all of it (whole packet), or the first N bytes (prefix N) |

Version 1 uses whole-packet coverage (`mac::MAC_COVERAGE`), which is
part of the wire format. Test vectors are in
`tests/fixtures/envelope_mac_vectors.txt`.

An agent session uses the granted key in both directions. A mesh session derives
one key per direction from it (`MacKey::directions`): each 8-byte half is
SipHash-2-4, under the granted key, of `"overlobby mesh i2r 0"` and `"… i2r 1"`
(initiator to responder), or `"overlobby mesh r2i 0"` and `"… r2i 1"`.

### Kinds

| Kind | Direction | Payload | Authenticated by |
|---|---|---|---|
| `ToAgent` (1) | PoP to agent | One inner IP packet | Session MAC (XDP, lane 0; the daemon for relayed connections, lane 1) |
| `FromAgent` (2) | agent to PoP | One inner IP packet | Session MAC (agent, lane 0) |
| `Mesh` (3) | PoP to PoP | One inner IP packet | Mesh session MAC |
| `Control` (4) | both | Control message | Noise, session MAC, or nothing |

### Control messages

A control payload is `type` u8 followed by a body. Decoders ignore bytes
after the fields they know and skip unknown TLV tags. TLV means `tag` u8,
`len` u16, `value`. A record list is `count` u16, `stride` u8, then `count`
records of `stride` bytes; readers accept a larger stride than they know and
ignore the extra bytes.

| Type | Name | Dir | Auth | Body |
|---|---|---|---|---|
| 0x01 | `HandshakeInit` | A→P | Noise | `sender_index` u32, Noise message 1 |
| 0x02 | `HandshakeResp` | P→A | Noise | `sender_index` u32 (echoed), Noise message 2 |
| 0x03 | `Keepalive` | A→P | MAC | `flags` u8 (bit 0 active), `link_epoch` u64, `agent_time_us` u64, `rtt_us` u32, `loss_permille` u16, TLVs (1: inner MTU u16; 2: RTT variation u32 µs) |
| 0x04 | `KeepaliveAck` | P→A | MAC | `agent_time_us` u64, `flags` u8 (bit 0 draining, bit 1 unconfirmed), `reflexive_addr` u32, `reflexive_port` u16, `config_version` u64 |
| 0x05 | `SessionInfoRequest` | A→P | MAC | `page` u16 |
| 0x06 | `SessionInfo` | P→A | MAC | see below |
| 0x07 | `MtuProbe` | A→P | MAC | `probe_id` u32, `size` u16 (= datagram length), zero padding |
| 0x08 | `MtuProbeAck` | P→A | MAC | `probe_id` u32, `size` u16 |
| 0x09 | `Close` | both | MAC | `reason` u8 (0 unspecified, 1 shutdown, 2 replaced, 3 deselected, 4 draining, 5 suspended) |
| 0x0A | `Ping` | A→P | none | `nonce` u64, at least 3 zero bytes of padding |
| 0x0B | `Pong` | P→A | none | `nonce` u64, `pop_id` u16, `flags` u8 (bit 0 draining) |
| 0x0C | `Error` | P→A | none | `code` u8, detail (permanent format, below) |
| 0x0D | reserved | | | cookie reply, if ever needed |
| 0x0E | `StatusReport` | A→P | MAC | TLVs: 1 agent version (UTF-8), 2 OS, 6 record list of `{tunnel_id u64, state u8, local_rtt_us u32}` (state 0 unknown, 1 reachable, 2 unreachable; `local_rtt_us` 0 = unknown), 7 last failover `{from_pop u16, to_pop u16, gap_ms u32, ago_s u32}` |
| 0x0F | `PlayerReport` | P→A | MAC | per-player latency (below) |
| 0x20–0x3F | mesh | P→P | MAC | PoP-to-PoP messages (below); `ControlMessage` passes them through as a `MeshFrame`, decode with `control::mesh::MeshMessage` |

"none" and "Noise" messages travel with `session`, `seq` and `mac` all
zero. No unauthenticated reply is larger than the request that caused it:
`Ping` is padded to the size of `Pong`, `Error` is sent only in answer to a
request of at least 34 bytes, and handshake message 1 is padded to at least
256 bytes.

**`Error` is permanent.** Whatever envelope versions exist later, an
`Error` is a version-1 envelope (`01 04 0000`, then zero session, seq and
MAC) followed by `0C`, `code`, detail. Readers ignore detail bytes they do
not understand. Code 1 means unsupported version; its detail is the
supported versions as a u32 bitmap where bit n is version n. Read it with
`control::decode_error_packet`.

**`SessionInfo`** (the tunnel list):

| Field | Size |
|---|---|
| `format` | u8 = 1 |
| `config_version` | u64 |
| `page`, `pages` | u16, u16 (`page < pages`) |
| endpoints | record list, stride 211 (see below) |
| pools | record list of `{pool_id u32, addr u32}` (8 bytes): every PoP's address in each pool used, because with mesh the inner destination can be any PoP's |
| bans | record list of `{tunnel_id u64, addr [16]}` (24 bytes; IPv4 as IPv4-mapped): players the agent must refuse |
| guarded | record list like endpoints: those of tunnels that only let in listed players, with flag bit 3. Apart from the others, so that an agent that does not know the flag does not serve them |
| allowed | record list like bans: the players let in to them |

An endpoint record (`control::EndpointRecord`):

| Offset | Field | Meaning |
|---|---|---|
| 0 | `tunnel_id` u64 | tunnel |
| 8 | `pool_id` u32 | pool whose address the player reaches |
| 12 | `proto` u8 | 6 TCP, 17 UDP |
| 13 | `public_port` u16 | first public port |
| 15 | `port_count` u16 | ports in the range (port-routed endpoints) |
| 17 | `alias_port` u16 | hostname-routed only: the port the PoP relay sends this tunnel's connections to on the pool address (the shared `public_port` is the relay's, not the tunnel's); 0 otherwise |
| 19 | `flags` u16 | bit 0 hostname-routed, bit 1 effective mesh (`ENDPOINT_MESH`), bit 2 the server expects PROXY protocol v2 from the relay (`ENDPOINT_PROXY_V2`, a hint for the agent's health checks and status), bit 3 only players in `allowed` may join (`ENDPOINT_ALLOW_ONLY`) |
| 21 | `profile` [64] | profile id, visible ASCII, NUL-padded |
| 85 | `label` [63] | the tunnel's hostname label (for example `cozy-otter`; for hostname-routed tunnels it is what players type), visible ASCII, NUL-padded |
| 148 | `domain` [63] | the player domain the label is under (for example `example.gg`), visible ASCII, NUL-padded |

The first 21 bytes are the v1 record, the first 148 the v2 one. Records grow
through the stride, so `format` stays 1: readers accept a stride of 21 or more,
and missing fields read as unknown or empty. Text bytes after the first NUL must
be zero.

The agent maps an inner destination address to a pool, then finds the
endpoint with `control::TunnelList::lookup(addr, proto, port)`, which returns
an `EndpointMatch { endpoint, offset }`. A port-routed endpoint matches
`public_port..public_port + port_count` (offset is the position in the range);
a hostname-routed one matches only its `alias_port` (offset 0), never the
shared public port. `EndpointRecord::serves` is the same rule for one record.
The PoP pages the list with `paginate_session_info` (at most
`MAX_SESSION_INFO_PAGES` = 4096 pages, about 20 000 endpoints at a 1200-byte
page) and the agent reassembles it with `TunnelListAssembler`, which ignores
pages that claim more than that, so a peer cannot make it allocate without
bound (at most about 6 MB). The PoP pushes the first pages unasked; the agent
pulls the rest with `SessionInfoRequest`, keeping a few requests in flight.

**Fields that older agents do not send** (older PoPs skip them):

- `Keepalive` TLV 2 `rttvar_us` (u32): RTT variation on the link, RFC 6298
  weights like `rtt_us`. Also absent before the first RTT sample.
- `TunnelHealth` `local_rtt_us` (u32, 0 = unknown): the duration of the agent's
  last successful TCP connect to the game server. It made the stride 13;
  readers accept 9 or more (`TUNNEL_HEALTH_V1_LEN`).
- `StatusReport` TLV 7 `last_failover` (`LastFailover`, 12 bytes; readers
  ignore bytes after them): `ago_s` is seconds before the report, so the PoP
  turns it into a wall time with its own clock. The agent sends a report
  at once after a failover, and keeps the TLV in every later report.
- `StatusReport` TLV 8 `addons_found`: mods such as Simple Voice Chat that
  listen on their usual port on the agent's computer and can be an extra port
  of one of its games, as profile ids with a space between them. TLV 9
  `extras_answered` (`ExtraPort`, stride 11): extra ports where a program there
  has answered someone.

The fixture `control_status_report_v1` (stride 9) is frozen: only decoded, never
regenerated.

**`PlayerReport`** (`control::quality`): the PoP's
latency samples for the players of one agent, sent by the daemon on lane 1
of the PoP's own session with that agent (active or standby). No
acknowledgement; the next report replaces the last.

| Field | Size |
|---|---|
| `report_id` | u32, shared by the parts of one report |
| `part`, `parts` | u8, u8 (`part < parts <= 8`) |
| `flags` | u16, bit 0 truncated (the PoP dropped samples that did not fit) |
| samples | record list of `PlayerSample`, at most 31 per part (`MAX_SAMPLES_PER_REPORT_PART`; 248 per report) |

A `PlayerSample` (46 bytes; IPv6 will be a new record type):

| Offset | Field | Meaning |
|---|---|---|
| 0 | `player_addr` u32, `player_port` u16 | the player |
| 6 | `public_addr` u32, `public_port` u16 | the entry PoP pool address the player used |
| 12 | `proto` u8 | 6 or 17 (others refused) |
| 13 | `method` u8 | 0 none, 1 `tcp_join`, 2 `tcp_live` (relay), 3 `stun_join`; 4, 5 reserved; unknown values kept |
| 14 | `entry_pop` u16, `via_pop` u16 | both non-zero; equal when there is no mesh leg |
| 18 | `flags` u8 | bit 0 relayed, 1 mesh leg known, 2 player jitter known, 3 player resend share known, 4 player sample stale |
| 19 | `_pad` u8 | zero, ignored on read |
| 20 | `player_rtt_us` u32 | 0 = unknown |
| 24 | `player_rttvar_us` u32 | with flag bit 2 |
| 28 | `player_age_s` u16 | seconds since the sample, saturating |
| 30 | `player_resent_permille` u16 | with flag bit 3 |
| 32 | `connected_s` u32 | seconds since the entry PoP first saw the flow |
| 36 | `mesh_rtt_us` u32, `mesh_rttvar_us` u32, `mesh_loss_permille` u16 | with flag bit 1 |

`PlayerReport::split(report_id, samples, truncated)` cuts a sample list into
parts that each fit one datagram, dropping (and flagging) anything past 248.

**Mesh control messages** (`control::mesh`). They travel only
on a PoP-to-PoP **control** session (MAC, lane 0, the daemons are the only
senders). Unknown types in 0x20–0x3F decode to `None` and are ignored;
every body may grow at its end and readers ignore trailing bytes.

| Type | Name | Body |
|---|---|---|
| 0x20 | `LinkUpdate` | `update_seq` u64, record list of `LinkRecord` |
| 0x21 | `LinkUpdateAck` | `update_seq` u64 |
| 0x22 | `SnapshotRequest` | empty |
| 0x23 | `Snapshot` | `snapshot_id` u64, `part` u16, `parts` u16 (`part < parts`), record list of `LinkRecord` |
| 0x24 | `Probe` | `probe_seq` u64, `sent_us` u64 |
| 0x25 | `ProbeReply` | `probe_seq` u64, `sent_us` u64 (both echoed), `received_us` u64 |
| 0x26 | `RouteNack` | `agent` [32], `flags` u8 (bit 0 a record follows), one 56-byte `LinkRecord` if flagged |
| 0x27 | `Goodbye` | `reason` u8 (0 unspecified, 1 draining, 2 shutting down) |
| 0x28 | `PlayerRelay` | `agent` [32], `report_id` u32, `part` u8, `parts` u8 (`part < parts <= 8`), `flags` u16 (bit 0 truncated), record list of `PlayerSample` (at most 30 per part, `MAX_SAMPLES_PER_RELAY_PART`) |
| 0x29 | `PlayerPass` | `id` [16], `tunnel` u64, `player_addr` u32, `player_port` u16 |
| 0x2A | `PlayersHere` | `tunnel` u64, `players` u16 |

A `LinkRecord` (56 bytes): `agent` [32] (the agent's static key), `pop` u16
(the holder; must be the sender), `role` u8 (1 active, 2 standby), `flags`
u8 (bit 0 usable, bit 1 withdrawn), `epoch` u64 (the agent's `link_epoch`),
`mtu` u16, `version` u64 (holder's counter; newest wins), `agent_rtt_ms`
u16. `MAX_RECORDS_PER_UPDATE` and `MAX_RECORDS_PER_SNAPSHOT_PART` are the
records that fit one datagram. `MeshMessage::encode_packet` builds a whole
MAC'd packet. `PlayerRelay` carries the player samples of the
PoP a player entered at to the PoP whose link carries them to the agent;
`PlayerRelay::split` cuts a list into parts (at most 8 × 30, the rest
dropped and flagged).

### Handshake

The pattern is `Noise_IK_25519_ChaChaPoly_BLAKE2s`, one round trip.

| Use | Prologue |
|---|---|
| Agent to PoP | `"overlobby agent v1"` ‖ PoP id u16 |
| PoP to PoP | `"overlobby mesh v2"` ‖ initiator id u16 ‖ responder id u16 (the lower id initiates) |

Message 1 payload TLVs: 1 `timestamp` (TAI64N, 12 bytes, required), 2
`versions` (u32 bitmap, required), 3 `agent_version` (UTF-8, at most 64
bytes), 4 `role` (1 active, 2 standby, required for agents), 5 `link_epoch`
u64, 6 `capabilities` u32, 16 `pop_id` u16 (mesh), 17 `boot_id` u64 (mesh),
255 padding.

Message 2 payload TLVs: 1 `result` (0 ok, 1 unknown agent or PoP, 2
suspended, 3 unsupported version, 4 draining), 2 `session_id` u64, 3
`mac_key` (16 bytes), 4 `version` u8, 5 `keepalive` (five u32 values in
milliseconds: active interval, active dead-after, standby interval, standby
dead-after, PoP session timeout), 6 `reflexive` (addr u32, port u16), 7
`config_version` u64, 8 `mtu_default` u16, 9 PoP versions u32 (on refusal 3),
17 `boot_id` (mesh), 18 data session and 19 control session (mesh, each
`id u64 ‖ key[16]`).

```text
agent                                             PoP daemon                          XDP
  │ HandshakeInit (≥256 B) ───────────────────────▶ read_agent_init
  │                                                  look up agent key in config
  │                                                  TimestampGuard: drop replays
  │                                                  SessionGrant::generate
  │                                                  install maps; SessionTakeover::install_pending
  │ ◀──────────────────────── HandshakeResp (≤ init) accept(welcome) / refuse(reason)
  │ read_response → Accepted{session, key, timing, mtu} / Refused(reason)
  │ Keepalive (session MAC, lane 0) ──────────────────────────────────────────────────▶ MAC ok, replay ok
  │                                                  on_authenticated → Confirmed:      ◀── XDP_PASS
  │                                                  switch ROUTES to the new session; old one retires (30 s)
  │ ◀──────────────────────── KeepaliveAck (lane 1)
```

A new session stays pending until the first packet that passes its MAC:
until then it does not take over forwarding, and it is deleted after 10
seconds. So someone who replays an old message 1 right after a PoP restart,
when the timestamp table is empty, gets a session that is never confirmed,
and the agent's working session is not touched.

The initiator ignores a message 2 that fails to decrypt or authenticate
(`read_response` returns the error but keeps the handshake pending), so a
forged or corrupted reply cannot end the attempt; the agent keeps waiting
for the genuine reply until its own retry timeout.

`TimestampGuard::with_limit(n)` bounds the table (a new key beyond `n` is
refused with `GuardError::Full`; replays give `GuardError::Replayed`); the
daemon calls `retain` with the configured agent keys after each config
change, and `keys`/`last`/`len` let it inspect the table.

`SessionTakeover::remove(id)` drops a session in any role (for example a
pending session whose agent sent `Close`, or an expired one) and returns the
role it had; `sessions` lists what is tracked.

### Signed PoP list

The file is `body ‖ Ed25519 signature (64 bytes)`. The signature covers
`"overlobby-poplist-v1\n" ‖ body`.

| Body field | Size |
|---|---|
| magic | `GSPL` |
| format | u8 = 1 |
| serial | u64; accept only if greater than the cached serial |
| issued_at | u64, Unix seconds |
| ext_len, ext | u16, bytes (ignored) |
| pop_count | u16 |
| each PoP | `rec_len` u16, then: `pop_id` u16, `state` u8 (1 active, 2 draining, 3 retired), `static_key`[32], `name`, `region`, `https_host` (each u8 length + UTF-8), IPv4 addresses (u8 count + 4 bytes each), IPv6 addresses (u8 count + 16 bytes each), pool addresses (u8 count + `{pool_id u32, addr u32}`), `site` (u8 length + UTF-8, left out when empty); extra bytes up to `rec_len` ignored |

There is no expiry. Rollback protection comes from the serial number.

### Keys

X25519 static keys are 32 bytes. In text they are standard base64 with
padding (44 characters), as in the config snapshot. A fingerprint is the
first 8 bytes of SHA-256 over the raw key, written as `xxxx-xxxx-xxxx-xxxx`
in lowercase hex.

## Using the crate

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

The agent clamps TCP MSS itself:

```rust
use overlobby_proto::mtu;
let inner_mtu = mtu::DEFAULT_INNER_MTU;
assert_eq!(mtu::mss_for_inner_mtu_v4(inner_mtu), 1360);
assert_eq!(mtu::probe_size_for_inner_mtu(1444), 1472);
// For each forwarded inner IPv4 packet:
let mut packet = vec![0u8; 20];
packet[0] = 0x45;
let _ = mtu::clamp_mss_ipv4(&mut packet, inner_mtu); // Err(Truncated) here
```

### Edge daemon: confirming sessions

```rust
use overlobby_proto::session::{SessionTakeover, TakeoverEvent};

let mut link = SessionTakeover::new();
link.install_pending(0xaaaa, 0); // after sending message 2
assert_eq!(link.forwarding(), None);
// The first packet that passes the MAC under 0xaaaa:
match link.on_authenticated(0xaaaa, 15) {
    TakeoverEvent::Confirmed { new, retiring, evicted } => {
        // point ROUTES at `new`; keep `retiring` for its grace period;
        // delete `evicted` now
        assert_eq!((new, retiring, evicted), (0xaaaa, None, None));
    }
    _ => unreachable!(),
}
let expired = link.poll(60_000); // delete what this returns
assert_eq!(expired.pending, None);
```

### XDP: per-packet checks

The XDP program depends on the crate with `default-features = false`. The
receive path for an agent packet is the MAC first, then `nat::decide`, which
covers the local address, mesh pinning, the `rx_max` side of replay and
rebinding, then claiming the counter in the session's `SharedWindow`, which
every CPU updates with compare-and-swap, so a counter is accepted at most
once whichever CPU each copy lands on:

```rust
use overlobby_proto::{mac, nat, replay::{self, SharedWindow}, envelope::{Header, Kind}};
use core::sync::atomic::{AtomicU64, Ordering::SeqCst};

let key = [1u8; 16];
let mut pkt = [0u8; 60];
Header::authenticated(Kind::FromAgent, 0, 9, 1).write(&mut pkt).unwrap();
mac::seal(&key, &mut pkt).unwrap();

let view = nat::SessionView {
    is_mesh: false,
    local_addr: 0xc000_0201,                              // SessionEntry::local_addr
    endpoint: nat::pack_endpoint(0x6440_0709, 41000),      // SessionState::peer_ep
    rx_max: 0,                                            // SessionState::rx_max
};
let rx = nat::RxPacket {
    mac_verified: mac::verify(&key, &pkt).is_ok(),
    dst_addr: 0xc000_0201,
    src: nat::pack_endpoint(0x6440_0709, 41000),
    seq: 1,
};
assert_eq!(nat::decide(&view, &rx), Ok(nat::RxDecision::Accept { raise_rx_max: true }));

// REPLAY value: one per session, shared by every CPU (XDP uses its own
// 64-bit cmpxchg on the map value; AtomicU64 here).
let window: [AtomicU64; replay::SHARED_SLOTS] = core::array::from_fn(|_| AtomicU64::new(0));
let slot = &window[replay::shared_slot(rx.seq)];
let claim = || replay::claim_with(rx.seq, || slot.load(SeqCst), |o, n| slot.compare_exchange(o, n, SeqCst, SeqCst));
assert_eq!(claim(), Ok(()));
assert_eq!(claim(), Err(replay::ReplayError::Duplicate)); // the same packet again, on any CPU
# let _ = SharedWindow::new();
```

`mac::verify` is the slice-based reference. Inside XDP, use the word API
(`SipHash24`, `mac::input_word`, `mac::tail_from_last8`, `mac::covered_len`)
with the loop pattern in the `mac` module docs. The loop bound is
`mac::MAX_FULL_WORDS` (184). `SharedWindow` (`repr(C)`, 256 bytes) is the value
type of the XDP program's `REPLAY` map.

### Offline tool: signing the PoP list

```rust
use overlobby_proto::poplist::*;
use overlobby_proto::rand::OsRandom;

let key = PopListSigningKey::generate(&mut OsRandom)?; // kept offline
let list = PopList { serial: 1, issued_at: 1_765_000_000, pops: vec![] };
let file = list.sign(&key)?.to_bytes();

// Agent or PoP: verify against the built-in trusted keys and the cached serial.
let trusted = [key.verifying_key()];
let accepted = SignedPopList::from_bytes(&file)?.verify_newer(&trusted, Some(0))?;
assert_eq!(accepted.serial, 1);
# Ok::<(), Box<dyn std::error::Error>>(())
```

## Tests and fixtures

- `cargo test -p overlobby-proto` (and with `--no-default-features`).
- `tests/fixtures/` holds golden bytes for the envelope, every control
  message (mesh messages in `mesh_*.hex`), a full handshake transcript and
  a signed PoP list. If a change
  alters the wire format, these fail. Regenerate them only after a
  deliberate, versioned change:
  `OVERLOBBY_UPDATE_FIXTURES=1 cargo test -p overlobby-proto --test fixtures`.
- `tests/fixtures/envelope_mac_vectors.txt` is shared with the XDP program's
  tests. It covers payload lengths 0, 1, 3, 4, 5, 7, 8, 100 and 1444.
