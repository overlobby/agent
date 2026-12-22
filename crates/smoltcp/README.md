# smoltcp, with better recovery from packet loss

[smoltcp](https://github.com/smoltcp-rs/smoltcp) 0.14.0 (0BSD), the TCP stack that
players' connections end in. `[patch.crates-io]` in the workspace's `Cargo.toml`
puts it in the place of the released crate.

With the release, almost every packet lost on the way to a player stopped the game
for a second. It waits for three duplicate ACKs that carry no data, and game clients
send data all the time, or for a timeout of at least a second.

## What is different

Taken from smoltcp's main branch, so the next release will have them:

- `bd424c8`: a fast retransmission that could not be sent is tried again.
- `bfe5f95`: data lost while the player's window is closed is sent again once it opens.

Ours, all in `src/socket/tcp.rs`, `src/socket/tcp/scoreboard.rs` (new) and
`src/socket/tcp/congestion/`:

- The retransmission timeout is the round trip plus at least 200 ms, like in Linux, not
  at least 1 s. Before the first measurement it is still 1 s (RFC 6298).
- What the player reports with SACK is used (RFC 6675): a segment that reports new data is
  a duplicate ACK whatever else it carries, only what is missing is sent again, also
  after a timeout, and the congestion window counts what is really in the network.
- A gap counts as a loss after a quarter of a round trip, without three later segments. A
  retransmission counts as lost when later data has arrived. Both follow RFC 8985 (RACK), but
  without a send time per segment.
- Without SACK: an ACK of only part of the data sent before the loss makes the next
  segment go out at once (RFC 6582, NewReno).
- Cubic starts with ten segments (RFC 6928) and grows by octets acknowledged, not by
  ACKs (RFC 9438, RFC 3465), so delayed ACKs do not halve its growth.
- The congestion window does not grow while it is not used, and with SACK a loss reduces
  the window, not the data in flight (RFC 9438, 4.6 and 5.8). Otherwise it soon would
  not hold what a game sends at once.
- One lost SYN-ACK does not cost the initial window, like in Linux.
- No small segments when the congestion window has no room for a full one.

`examples`, `benches`, `tests` and `utils` are left out, with their entries in `Cargo.toml`.

## Working on it

See the whole difference with the release
(<https://static.crates.io/crates/smoltcp/smoltcp-0.14.0.crate>):

```sh
diff -ru smoltcp-0.14.0/src crates/smoltcp/src
```

Its own tests, which are not part of the workspace's:

```sh
cd crates/smoltcp && cargo test --lib --features socket-tcp-cubic,socket-tcp-reno
```

For a new release: replace the files, apply the difference again without the two commits
it already has, and set the version here and in `crates/agent/Cargo.toml`. This directory
can go once a release recovers from loss with SACK.
