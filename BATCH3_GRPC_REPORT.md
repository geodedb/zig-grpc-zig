# grpc-zig v0.1.11 release prep — SONNY-1852 + SONNY-1838

Status: **DONE**
Repo: `/home/benji/src/devnw/zig/grpc-zig` (Zig 0.16.0)
Branch: `release/v0.1.11` (cut from tag `v0.1.10` = `1c9bb42764494a007f2c4160fcb2ed8ea74a24bc`)
NOT pushed, NOT tagged. This file is scratch — NOT committed.

## STEP 0 — divergence investigation (the crux)

Topology (merge base = `40ab367` `ci(fips): add dual-mode -Dfips test job`):

- `v0.1.9` = `cd2370a`
- `v0.1.10` = `1c9bb42` (release commit `00589eb` is `chore: release v0.1.10`) descends from `40ab367`
  via THREE reader-thread commits (SONNY-1560/1568):
  - `9a70efa` read frames on a per-connection thread
  - `be74a46` release credit waiters when the peer vanishes + TLS-safe teardown
  - `89f3fba` park-proof peer-gone tests + release client writers when reader exits
- `feat/fips-pqc` = `6614eb8` (`v0.1.9-5`) also branches from `40ab367` but does NOT contain those
  three commits — it carries only the `.fips` fix.

`git diff v0.1.10..feat/fips-pqc -- build.zig build.zig.zon` confirms:
- **build.zig**: feat/fips-pqc is MISSING v0.1.10's `flow_control_reader_test` block (the
  SONNY-1560/1568 per-connection reader-thread regression test) — proof feat/fips-pqc lacks v0.1.10's
  markPeerGone / per-connection reader work.
- **build.zig.zon**: feat/fips-pqc differs only by (a) a STALE `.version = "0.1.8"` and
  (b) `.fips` `.path` → `.url`+`.hash`. Only the `.fips` dep source is a real fix; the stale version
  was NOT brought forward.

v0.1.10 `build.zig.zon` `.fips` = `.{ .path = "../../../../../devnw/zig/fips", .lazy = true }` (confirmed).
markPeerGone lives at `src/transport.zig` (`pub fn markPeerGone`) and the RST/GOAWAY teardown at
`src/server.zig` — both present on v0.1.10 / this branch.

Conclusion: v0.1.11 was built as **v0.1.10 base + SONNY-1852 `.fips` + SONNY-1838 RST fix**, NOT by
extending feat/fips-pqc. `git merge-base --is-ancestor v0.1.10 HEAD` = true.

## Release / branch convention (REPORT only — not acted on)

**MR-based**, NOT push-direct-to-main+tag. Evidence:
- `CONTRIBUTING.md`: "Branch from `main`… Open a merge request; CI runs unit tests under four optimize
  modes, the Go↔Zig interop matrix, and h2spec conformance — all are required gates."
- `.gitlab-ci.yml`: releases via `gitlab.com/devnw/ci-catalog/release-semantic@v1.7.1` (semantic release
  on main/tags) + `zig-version-tag-check@v1.27.0` (release tag must equal `build.zig.zon` `.version`).

Contrast with the auto-memory rule that apic/Geode push direct to main — grpc-zig does NOT; it is MR-based.
The controller cuts the v0.1.11 tag / runs the cascade.

## STEP 1 — basis

`git checkout -b release/v0.1.11 v0.1.10`. Did not touch feat/fips-pqc.

## STEP 2 — SONNY-1852 (.fips git dep)  → commit `9c6940d`

`build.zig.zon` `.fips` replaced with the exact published form copied from feat/fips-pqc HEAD `6614eb8`:

```
.fips = .{
    .url = "git+https://gitlab.com/devnw/zig/fips.git#v0.1.0",
    .hash = "fips-0.1.0-1wf3nbxWBgAp6yAk6cPRrF5l_U1tbblcVcN9xcjJDddy",
    .lazy = true,
},
```

Re-applied by hand (not cherry-picked) because feat/fips-pqc's commit context — stale `.version = "0.1.8"`
and different `.fips` comment — does not match the v0.1.10 base. `build.zig` lazy wiring
(`b.lazyDependency("fips", …)`) unchanged. `.version` LEFT at `0.1.10` on purpose: the controller's
release cut bumps the lowest segment (0.1.10 → 0.1.11) and the version-tag-check then matches.

## STEP 3 — SONNY-1838 (RST_STREAM is a STREAM error)  → commit `3985c15`

Root cause (v0.1.10 `src/server.zig`): the per-connection reader treated `RST_STREAM` and `GOAWAY`
identically — `return TransportError.ConnectionClosed` — which trips `connectionReader`'s
`markPeerGone` (transport.zig), releasing EVERY writer parked in `reserveSendCredit` with
`error.PeerGone` and closing the request queue. One stream's RST dropped every other in-flight/queued
RPC on the TCP connection.

Fix (HTTP/2 §5.4.2 — reset only the named stream, keep reading):

- `src/server.zig` frame loop: split the case. `GOAWAY` → `ConnectionClosed` (unchanged, still trips
  markPeerGone). `RST_STREAM` → `trans.markStreamReset(frame.stream_id); … continue;` (keep reading).
- `src/server.zig` dispatch loop:
  - before dispatch: `if (trans.isStreamReset(stream_id)) continue;` — skip a stream reset while still queued.
  - handler `catch |err|`: `if (err == error.StreamReset)` → record CANCELLED (1), NO trailer, `continue`.
- `src/transport.zig`:
  - new `stream_reset: []bool` array, parallel to the send/recv window arrays, allocated in
    `allocStreamWindows`, freed in `deinit`, cleared on the test-reset path.
  - `pub fn markStreamReset(stream_id)` — sets the flag + `wakeFlowWaiters()` under `flow_mutex`;
    does NOT set `peer_gone`. `pub fn isStreamReset(stream_id)`.
  - `reserveSendCredit` error set widened to `{ FlowControlTimeout, PeerGone, StreamReset }`; inside the
    wait loop (under `flow_mutex`, beside the `peer_gone` check) it returns `error.StreamReset` when the
    awaited stream is flagged. `reserveSendCreditOrRst` propagates `StreamReset` (no self-RST — the
    stream is already gone).

**How sibling streams stay alive:** on RST the reader no longer returns `ConnectionClosed`, so
`markPeerGone` is never called and the request queue stays open (`peer_gone` stays false). Only the
reset stream's parked writer is released — stream-scoped via `error.StreamReset` — so every sibling
RPC (queued or in-flight) on the same connection is untouched and the single sequential handler thread
moves on to the next request. GOAWAY / real connection loss keep the full markPeerGone /
reader-thread teardown (SONNY-1568) intact.

## STEP 4 — TESTS

### RST-isolation TDD test (`src/rst_stream_isolation_test_main.zig`, `zig build test-rst-stream-isolation`)

Raw HTTP/2 client (modeled on the existing flow-control reader test): stream A opens `/Big`, is drained
past `DELIVERABLE_BEFORE_PARK` so its handler is parked in `reserveSendCredit`; the CONNECTION window is
credited, sibling B (`/Echo`) is pipelined on the SAME connection, then the client sends
`RST_STREAM(CANCEL)` for A. Asserts: A's handler unwinds with EXACTLY `error.StreamReset`; B completes
with grpc-status 0 and its payload; server never sends GOAWAY.

- **RED (before fix, exit 1):**
  ```
  info: [1/1] RST_STREAM on one stream fails only that stream; sibling survives
  error: Handler error: error.PeerGone
  error: Handler error: error.PeerGone        <- BOTH A and B dropped
  error: ConnectionClosed                      <- client readFrame, transport.zig:695
  ```
- **GREEN (after fix, exit 0):**
  ```
  info: [1/1] RST_STREAM on one stream fails only that stream; sibling survives
  info: stream 1 reset by peer mid-RPC; abandoning it
  info:     ok (stream A reset with error.StreamReset, sibling B served 10 B @ status 0)
  info: RST-STREAM ISOLATION TEST PASSED
  ```

### SONNY-1568 no-regression

`zig build test-flow-control-reader` — **FLOW-CONTROL READER TEST PASSED** (all 5 scenarios, incl.
scenario 4 "parked writer released with error.PeerGone" on peer-vanish and the GOAWAY-teardown paths).
markPeerGone / per-connection reader semantics preserved.

### SONNY-1852 proof — `-Dfips=true`

`zig build -Dfips=true` → exit 0. Pinned package `fips-0.1.0-1wf3nbxWBgAp6yAk6cPRrF5l_U1tbblcVcN9xcjJDddy.tar.gz`
present in the global cache (`…/.cache/zig/p/`), no "missing dependency / fetch" errors. Dep resolves and
compiles.

## Load-gate

Each heavy `zig build` was preceded by an `ssh localhost` loadavg + `pgrep zig` check; all ran with
1-min load < 12 and zig=0, one build at a time (readings: 7.34, 3.98, 2.98, 9.88).

## Commits (on release/v0.1.11, signed ssh, verified `G`, one Fable trailer each)

- `9c6940d` build(deps): pin fips to published v0.1.0 (git+https) — Refs SONNY-1852
- `3985c15` fix(server): treat RST_STREAM as a stream error, not connection teardown — Refs SONNY-1838

Pre-commit hooks ran (not skipped): zig fmt check, commitizen, diamond-dep check — all Passed.

## Unverified / notes

- `build.zig.zon` `.version` intentionally left `0.1.10`; assumes the controller bumps 0.1.10→0.1.11 on
  the release cut (matches `zig-version-tag-check`). Confirm with the controller.
- `-Dfips=true` resolved from a pre-populated global cache (the pinned hash was already fetched by prior
  feat/fips-pqc work); a fully cold network fetch was not exercised locally. The url+hash are the exact
  published form. FIPS runtime itself not exercised (only dep resolution + compile, as instructed).
- Stray untracked `zig-pkg/fips-0.1.0-…/` extraction dir left in the worktree (pre-existing pattern on
  this repo, also present on feat/fips-pqc) — NOT committed.

---

## ADDENDUM — SONNY-1838 h2spec conformance fix (amended into the 1838 commit)

A review/CI check found that the original RST-as-stream-error change made
MALFORMED RST frames get silently flagged where RFC 7540 §6.4/§5.1 require a
CONNECTION error, regressing the blocking `interop-h2spec` gate.

### Reproduction (replicated the CI job locally, load-gated)
Built `zig build interop-server`, fetched h2spec v2.6.0, ran the server on a
local port, ran `h2spec ... http2/6.4` etc. `generic http2` = 138 cases
(generic suite + full http2 suite; strict adds only 1).

### v0.1.10 BASELINE (built in a throwaway worktree) — the source of truth for "what my change regressed"
- http2/6.4 (RST): **3 passed / 0 failed**  ← malformed-RST tests PASS at v0.1.10 (by connection teardown)
- http2/5.1: 6 passed / 10 failed
- http2/6.7 (PING): 2 passed / 2 failed
- generic: 8 passed / 36 failed

### RED — original SONNY-1838 (unfixed) HEAD
- http2/6.4: **0 passed / 3 failed**
  - §1 RST stream 0x0 → expected GOAWAY(PROTOCOL_ERROR)/close; got WINDOW_UPDATE (absorbed)
  - §2 RST idle stream → expected GOAWAY(PROTOCOL_ERROR)/close; got WINDOW_UPDATE
  - §3 RST length≠4 → expected GOAWAY(FRAME_SIZE_ERROR)/close; got WINDOW_UPDATE
- http2/5.1: 4 passed / 12 failed — §8 and §9 ("closed: Sends DATA/HEADERS after
  sending RST_STREAM") ALSO regressed, because a valid RST now keeps the
  connection open and the server didn't enforce closed-stream state.

### FIX (in the RST_STREAM branch of src/server.zig + one transport helper)
- `frame.stream_id == 0` → `emitGoawayProtocolError()` + return ProtocolError (§6.4).
- `payload.len != 4`   → `emitGoawayFrameSizeError()` (made pub) + return ConnectionClosed (§6.4).
- idle stream (`frame.stream_id > max_opened_sid`, a reader-local watermark of the
  highest client stream id seen in a HEADERS frame) → `emitGoawayProtocolError()` +
  return ProtocolError (§5.1/§6.4.1).
- else (valid, non-zero, length-4, previously-opened) → `markStreamReset` + continue
  (the SONNY-1838 isolation fix, unchanged).
- DATA/HEADERS on an already-reset stream → §5.1 STREAM_CLOSED connection error
  (`emitGoawayProtocolError()` + return), restoring the pre-split teardown coverage
  for h2spec 5.1 §8/§9.

Idle-stream detection WAS needed (http2/6.4 §2 is in scope) and WAS available
cheaply: a reader-thread-local `max_opened_sid` (client stream ids are monotonic,
§5.1.1) — no new shared Transport state invented.

### GREEN — fixed HEAD
- http2/6.4: **3 passed / 0 failed**  (restored)
- generic/3.4 (RST_STREAM): 1 passed / 0 failed
- http2/5.1: 6 passed / 10 failed — **IDENTICAL to v0.1.10 baseline**; §8/§9 pass again.

Net effect: SONNY-1838 (with this fix) adds ZERO h2spec delta vs v0.1.10 on every
section it touches (6.4 restored to 3/3; 5.1 back to 6/16 incl. §8/§9). The code
diff is surgical (RST branch + two reset-stream guards), so all other sections are
unchanged from baseline by construction.

### In-repo regression tests (rebuilt with the fix)
- `zig build test-rst-stream-isolation` → PASS (valid RST still isolates; sibling survives).
- `zig build test-flow-control-reader` → PASS (SONNY-1568 markPeerGone/reader-thread intact).

### CONCERN — the gate's pre-existing failures (NOT caused by SONNY-1838)
At the v0.1.10 BASELINE the full `generic http2` suite does NOT exit 0: generic
36/44 fail, http2/5.1 10/16 fail, http2/6.7 2/4 fail (real "WINDOW_UPDATE"
responses, not timeouts). These are pre-existing grpc-zig conformance gaps present
identically before and after SONNY-1838 — my change neither introduces nor removes
them. Therefore "the whole `generic http2` job exits 0" is NOT achievable by the RST
fix alone; if the CI runner nonetheless passes those pre-existing tests (an
environment difference I could not observe locally), then this fix also makes the
RST tests pass there. The RST-specific regression the review flagged (http2/6.4,
and the 5.1 §8/§9 side-effect) IS fully fixed and back to baseline. Local full-suite
exit-0 could not be captured directly: each full run exceeds the 120s foreground
window, and the environment SIGTERMs longer runs — hence the per-section baseline-vs-fixed
comparison above, which is the decisive evidence.

### Amended commit
- `c58c2dd` fix(server): treat RST_STREAM as a stream error, not connection teardown
  (Refs SONNY-1838, signed, one Fable trailer). The 1852 commit `9c6940d` is untouched.
