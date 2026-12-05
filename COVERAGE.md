# Coverage

Per-surface implementation status for the v1 (wing-control-first) scope
(origin R55/R56). Four labels: **implemented** (offline-verified by tests),
**spec-derived** (implemented + tested against the WING Remote Protocols
V3.1-03 document, hardware verification pending; **firmware-derived** marks
behaviour observed in the WING 3.1.1 firmware by static analysis + emulator), **best-effort** (works, not
a v1 gate), **deferred** (out of v1 scope, untouched).

## Surfaces

| Surface | Status | Notes |
| --- | --- | --- |
| Discovery (UDP broadcast scan) | implemented | pre-existing, hardened re-broadcast |
| Native TCP get/set/read | implemented | pre-existing + attended-get layer; 3.1.1 server limits (24 connections, channels 1/3 only, tcplock inert, int-to-float writes) documented from static analysis + emulator |
| Embedded property map (per-model) | implemented | 60,748 entries from the full 3.1 WING Rack sweep; consistency + field-fidelity suites |
| Offline map regeneration (`wingschema embed`) | implemented | reproducible without a console |
| Model-aware resolution (`Schema`) | implemented | id/path entry points, drift → explicit `Unknown` |
| Runtime subtree refresh (`LiveSchema`) | implemented | overlay tested offline; live wire path exercised via replay harness only |
| Firmware metadata + stale-map detection | implemented | baseline pinned at 3.1; unicast firmware probe is **firmware-derived** (unicast `WING?` reply, same tuple as OSC `/?`; unverified on hardware) |
| Attended get (value/definition, by id/name) | implemented | timeout-bounded, buffers unrelated traffic |
| Reconnect + session recovery | implemented | localhost-TCP tested; `SessionGap` surfaces losses; adopted by wing-core; a session closed at once (console shutting down) counts as a failed attempt |
| Typed enum + bulk + dump/restore helpers | implemented | model-first restore ordering |
| Compatibility-preserving value types | implemented | unknown type/unit/enum preserved, `#[non_exhaustive]` policy |
| Channel-meter frame decode (all families incl. V2) | spec-derived | layouts from spec pp.97–99; source (18 groups) / output (11 groups) word counts and per-model GR scale (`dyn_gr_db`) **firmware-derived** (WING 3.1.1 static analysis + emulator); stock WING Rack capture pending |
| RTA decode + scaling | spec-derived | 120 bins, 1/256 dB; bin→Hz: `rta_band_hz`, semitones at A = 440 (20.6 Hz–19.9 kHz), firmware-derived; the spec is silent |
| Meter keepalive ownership | implemented | caller-owned renewal (3 s) documented; server-side semantics **firmware-derived**, hardware pending: 48 ms datagrams while requested/renewed in the last 7 s, new id stops the old stream, ≤256 entries / 2,002 values, unfit or out-of-range entries silently dropped; port byte 0xDF escaped (tested) |
| OSC codec + get/set/node ops | spec-derived | byte-exact against spec examples; **firmware-derived**: `/?` and node text answers (`OK`, errors, `BUFFER OVERFLOW`) come at `/*`, `?`/`#`/`*` answers up to ~32 KB in one datagram (64 KB receive buffer), `,i` ignored on float parameters and one step low on integers with a negative minimum (documented: use `set_float`), no answer on leaf `?`/`#`/`*`, wildcards or meters (timeout); live console behavior pending |
| OSC subscriptions + robustness | spec-derived | one-active/takeover semantics documented; renewal cadence tested offline; **firmware-derived**: last asker wins, pushes to its reply port, 10 s expiry, OSC writes not echoed (their followers are) |
| Native/OSC availability map | implemented | total over the v1 operation set with rationale |
| Risk taxonomy + confirmation hooks | implemented | |
| Destructive-crawl safeguards | implemented | snapshot/restore logic unit-tested; full live crawl hardware-pending |
| CI test gates | implemented | fmt and full/minimal all-targets Rust tests on push/PR; parent CI also runs the differential pipeline and Apple Silicon tests |
| Parser/encoding conformance | implemented | |
| Record-replay harness + redaction guard | implemented | fixtures currently **synthetic** (spec-derived); no hardware captures yet |
| Docs (README/PROVENANCE/REDACTION/COVERAGE) | implemented | |

## Hardware verification tier — all pending

No WING console was reachable during implementation (2026-07-05). The
following remain open until a WING Rack session happens (Verification
Contract, hardware tier):

1. Channel-meter layout + RTA scaling confirmation against real captures.
2. OSC get/set + one renewable subscription exercised live.
3. Unicast discovery/firmware probe behavior (firmware-derived so far).
4. A recorded, redacted verification run (model, firmware, traces, schema
   dumps, pass/fail) backing the 3.1 baseline claim (R70/R56).
5. Replacing synthetic replay fixtures with sanitized hardware captures
   (`REDACTION.md` gates check-in).

## Cross-model status

Full WING / WING-BK / WING Compact: **unverified** (origin OQ11). The map and
I/O-dependent surfaces are known-good for the WING Rack only.

## Known data caveats

- The map is the 3.1 sweep with the 3.1.1 schema changes merged in (see
  `PROVENANCE.md`). A console on 3.1 reports `Staleness::MapNewer`: the map
  describes StageConnect head amps and the USB/DIN MIDI enables, which that
  console does not have.
- Firmware newer than 3.1.1 will trip `Schema::staleness` → use `LiveSchema`
  refresh for drifted subtrees.

## Deferred surfaces (origin scope boundaries — untouched)

Offline/show-prep mode, automation/scripting surface, console emulator,
Dante/AES50 expansion control.

## Offline consumer and differential checks

- `cargo test --all-targets` and `cargo test --no-default-features --all-targets`
  verify the Rust library and helper tools with and without the embedded map.
- In a wing-control checkout, `tests/differential_selftest.sh` exercises the actual
  emulator/driver/proxy/capture pipeline and checks both its zero-deviation floor
  and known changed values. Cargo metadata selects the current build artifacts;
  `WING_DIFFERENTIAL_LOG_DIR` preserves logs/reports on failure. Parent CI runs
  this check with a bounded timeout and uploads failure diagnostics.

These checks are synthetic/offline verification, not hardware evidence.
