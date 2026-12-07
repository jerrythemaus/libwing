# Change Log

## [Unreleased]

### Breaking

- Removed the C API, `libwing.h`, public FFI handle types, and `cdylib` output;
  libwing now exposes only its Rust API.
- Source (`0xA7`) and output (`0xA8`) meters are whole groups with per-group word counts
  (`SOURCE_GROUP_WORDS`, 18 groups; `OUTPUT_GROUP_WORDS`, 11 groups), not 8 words each:
  `MeterFrameEntry::Source`/`Output` hold a `Vec<i16>`, `SOURCE_WORDS`/`OUTPUT_WORDS` are
  gone, and `Meter::Source` accepts 1-18 (was 1-16). Observed in the WING 3.1.1 firmware
  (static analysis + emulator); not hardware-verified.
- `NodeDump` gains a public `unknown_models` field; struct literals must set it (or
  use `..Default::default()`).
- `dump_subtree` now captures StringEnum leaves (including model selectors) as
  `NodeValue::String(label)` instead of `NodeValue::Int(index)`. Restoring through
  `set_nodes`/`restore` and comparing through `values_match_at` treat both forms
  alike, but a stored dump compared byte-for-byte against one taken before this
  change will differ on every StringEnum entry.
- `request_meter` rejects out-of-family meter indices instead of sending them;
  see `Meter::wire` in `src/console.rs` for the family ranges. `Meter::Monitor`
  and `Meter::Rta` have no index.
- `osc::WingOscClient::request` also accepts a `/*` answer for `/?` and for requests
  with a single `,s` argument: WING 3.1.1 firmware (static analysis + emulator) answers
  the identity, node text commands and `BUFFER OVERFLOW` there. Such a `/*` no longer
  lands in `take_unsolicited`.
- `osc::WingOscClient::request_with_policy` sends a relative write (`osc::toggle`,
  i.e. any single `,i -1` argument) exactly once and returns `OscError::Timeout`, not
  `OscError::RetriesExhausted`, when its reply is lost: a retry would toggle back.
- `read_meters` returns `Error::Timeout` when no meter frame arrives for one keepalive
  interval (3 s) instead of waiting forever.
  Loops that treat every error as fatal must treat `Timeout` as "keep reading".
- Each `request_meter` replaces the previous subscription: the meter keepalive renews
  only the most recent report id, so earlier ids stop streaming. A failed subscribe no
  longer spends an id, and ids wrap (skipping 0) instead of failing at `u16::MAX`.
- `DiscoveryInfo::ip` from `scan` is the reply's source address, not the address the reply
  claims; `scan` lists each console once instead of once per rebroadcast.
- `read()` no longer returns a node-name selector token (0xc0-0xcf) as a string value, and
  ignores bytes on any Native channel other than the Audio Engine.
- `reconnect` on a clone that waited for another clone's reconnect returns that session
  (`attempts == 0`) instead of replacing it a second time.

### Added

- `dyn_gr_db`: per-model dB decode of the strip meters' gate/dyn gain-reduction words (all 32
  gate/dyn models), observed in the WING 3.1.1 firmware; not hardware-verified beyond one COMP point.

- `rta_band_hz`: centre frequency of each of the 120 RTA bands (semitones at A = 440 Hz,
  20.6 Hz to 19.9 kHz), observed in the WING 3.1.1 firmware; not hardware-verified.

- `osc::MAX_RECV_BYTES` (65,507): `WingOscClient` now receives whole datagrams up to
  that size; WING 3.1.1 firmware answers node `?`/`#`/`*` text of up to ~32 KB in one
  IP-fragmented datagram, which the old 32 KB buffer could truncate.
- OSC docs: firmware-derived (WING 3.1.1, static analysis + emulator) notes on `,i`
  writes (ignored on float parameters, one step low on integers with a negative
  minimum; use `osc::set_float`), two-step-only `,i -1` toggles, subscription
  ownership/expiry/no-echo, `#HEX` path segments and requests that get no answer.
- The embedded property map carries the custom WING firmware's feature nodes (`/xf`,
  `/xf/syseq4`, `/xf/mjssl`, `/xf/mjd5`; 39 rows from `extensions/wing-firmware.jsonl`, see
  PROVENANCE.md). `wingschema embed` takes several row files in order and defaults to the
  sweep plus that file.
- `Error::Reconnecting`: an operation was interrupted by a reconnect on
  another clone. Retry it; do not reconnect again.
- `WingNodeData::string_enum_item`: resolves a StringEnum value sent either as an
  index or as a label.
- `native::BoundedResponseEncoder::wire_len`: the length of the frame `finish`
  would return now.
- `osc::UNSOLICITED_CAP` and `osc::WingOscClient::take_unsolicited_dropped`: the
  unsolicited buffer's size limit and how many messages it has dropped.
- `WingConsole::read_meters_timeout` and `WingConsole::read_meters_into` (decodes into a
  caller buffer).
- `WingConsole::preload_property_map`: builds the embedded map and its id index up front
  (about 20 ms), so an application can take that cost on a background thread.

### Fixed

- Package metadata now declares `license = "Apache-2.0"`, matching the `LICENSE` file that has
  shipped since the initial commit. The `MIT` value arrived with the C++ to Rust port and never
  had a matching license text. Files changed in this fork relative to
  `dannydulai/libwing` are recorded in this change log and in `PROVENANCE.md`, which is the
  fork's statement of modification under Apache-2.0 section 4(b).

- `reconnect` counts a session the console closes within 100 ms as a failed attempt. A WING
  that is shutting down accepts and closes every connection at once; `reconnect` used to
  report success, so a read-fail/reconnect loop spun without backoff.
- `reconnect` no longer deadlocks against `keep_alive` on another clone.
- `reconnect` keeps the known firmware when its re-probe gets no reply.
- `dump_subtree` no longer fails on a model the embedded map does not know (newer
  firmware); it skips that model's branches and lists the selector in
  `NodeDump::unknown_models`. It also stops with `Error::Reconnecting` when another
  clone asks to reconnect instead of holding that reconnect for the whole sweep.
- OSC decode ignores the content of padding bytes (trailing bytes after the
  declared arguments are still rejected).
- `native::BoundedResponseEncoder::push` keeps a running wire length instead of
  rescanning the whole batch on every push (quadratic for large batches). Output and
  the size cap are unchanged.
- `native::NativeRequestDecoder` finds a meter collection's terminator without
  rescanning the buffered collection on every byte (quadratic up to
  `max_buffered_bytes`).
- `native::NativeRequestDecoder::push` resets the decoder on every error. Before, only
  limit violations did; other errors (for example `max_meter_entries`, a bad meter
  family, or invalid UTF-8) left the rejected bytes buffered, so every later push
  failed until the caller called `reset`.
- OSC `request`/`request_with_policy` skip a datagram that fails to decode instead of
  aborting the wait on it.
- The OSC unsolicited buffer keeps at most `UNSOLICITED_CAP` (1024) messages, dropping
  the oldest, instead of growing until `take_unsolicited` drains it.
- OSC reply matching ignores a `/%<port>` reply-port prefix, and a `/#<hash>` request
  also accepts a reply on the hash's plain path from the embedded property map.
- `set_string` escapes the length byte of a 224-byte string (0xdf). Before, a body starting
  with 0xd0-0xdd (UTF-8 lead bytes for Cyrillic, Hebrew, Arabic, ...) was read by the
  console as a channel switch. Client value encoding now shares the server encoder.
- An attended get (`get_node_data`, `get_node_definition`, and `get_nodes`/`dump_subtree`
  on top of them) fails with `InvalidData` after 64 Ki unrelated responses instead of
  buffering without bound, and one that times out hands what it buffered to the next
  `read()` instead of dropping it.
- `LiveSchema::refresh_subtree` honors its timeout even when the console never answers
  (it held the shared read gate forever), and hands interleaved `NodeData` to the next
  `read()` instead of dropping it.
- `read_meters` no longer holds the meter lock while waiting for a frame, so
  `keep_alive_meters`/`request_meter` on another clone never wait behind it.
- The firmware probe ignores replies from any host but the console.
- `WingConsole`'s drop shuts its sockets down even when a lock was poisoned.
- The embedded property map is allocated at its final size (no rehashing at startup).
- `read()` costs about 80 ns per value instead of 260 ns: it checked the keepalive clock on
  every byte (two thirds of its time went to `Instant::now`), and it re-locked state,
  re-allocated a buffer, and round-tripped every byte through a queue per token.
- Property-map lookups use FNV-1a instead of SipHash and borrow the embedded path strings
  instead of allocating one `String` per entry (`name_to_id` 10 -> 7 ns, id lookups
  14 -> 8 ns, map build about 20% faster). Meter frames decode about 2x faster.

### Documentation

- WING 3.1.1 server behaviour (static analysis + emulator, not hardware-verified) on
  `connect`, `reconnect`, `set_int`, the `native` module and `safety`: 24 connections (the
  25th is reset), SHUTDOWN closes every connection, `/$syscfg/tcplock` has no effect, only
  channels 1 and 3 are served, token `0xe0` is a no-op, integer writes to float parameters
  are converted, change events reach every client (followers also the sender), and values
  read right after boot can be defaults.

## [2.0.0] - 2026-07-05

The wing-control-first v1 release: dynamic firmware-aware schema, a higher-level
Rust API, typed metering, an OSC transport, and safety tooling. See
`COVERAGE.md` for per-surface status and `PROVENANCE.md` for source provenance.

### Breaking

- `NodeType` and `NodeUnit` are no longer `#[repr(C)]`, gain a data-carrying
  `Unknown(u8)` variant (novel firmware discriminants are preserved, not coerced),
  and are now `#[non_exhaustive]`. `Error` is also `#[non_exhaustive]` with new
  variants (`Timeout`, `MeterFrameLength`). Matches on these enums now require a
  wildcard arm.
- C ABI: `wing_node_definition_get_type`/`get_unit` now return `FfiNodeType` /
  `FfiNodeUnit` (repr(C) mirrors keeping the header's 0-7 values, adding
  `Unknown = 8`) instead of the no-longer-repr(C) Rust enums.

### Added

- Embedded property map regenerated from the full per-model sweep (60,748
  entries, WING Rack firmware 3.1) + offline `wingschema embed` regeneration.
- Model-aware resolution (`Schema::resolve_id`/`resolve_path`), runtime overlay
  (`LiveSchema`), firmware metadata + stale-map detection.
- Attended get (`get_node_data`/`get_node_definition` + by-name) with timeouts;
  injectable `Transport` + `from_transports` for replay/testing.
- `reconnect` with bounded backoff + `SessionGap`; typed enum/bulk/dump-restore
  helpers; typed meter-frame decode (all families + RTA); the `osc` module
  (get/set, node ops, subscriptions, robustness, availability map).
- Operation risk taxonomy + confirmation hooks; destructive-crawl safeguards.
- C ABI: reverse lookups, keepalives, structured last-error.

## [1.0.4] - 2025-03-04

- removed eframe dependency from libwing

## [1.0.3] - 2025-03-03

- Close read socket when dropping WingConsole

## [1.0.2] - 2025-03-03

- Made public fields of WingConsoleHandle and ResponseHandle

## [1.0.1] - 2025-03-03

- Exposed ffi WingConsoleHandle and ResponseHandle so you can write async wrappers around read()

## [1.0.0] - 2025-03-03

- Calls are thread safe now
- NodeData no longer contains a channel ID (the first parameter), which was always the same before.
- Updates docs

## [unreleased] - 2025-02-17
- Added meters API
