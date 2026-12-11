# BASTION code challenge: LibAFL + ASan fuzzing of a C protocol parser

Code challenge for the [BASTION](https://github.com/KathiraveluLab/BASTION) GSoC idea (Alaska).

The fuzz target is a small C parser for a store-and-forward message frame, the kind of thing an edge node uses to queue messages while a link is down. It has three planted memory-safety bugs, each a different ASan error class. A Rust fuzzer built on LibAFL finds them, an automated triage step groups the crash inputs into unique bugs, and a hardened build of the same parser has to survive the same campaign with zero crashes.

```
corpus/ ──► LibAFL in-process fuzzer ──► out/crashes/ ──► triage ──► out/triage.json
              │  edge coverage + CmpLog (SanitizerCoverage)   (replay under ASan,
              │  ASan abort → crash                             group by error class
              └► out/report.json (execs, edges covered, crashes) + source location)
```

## Quick start

Needs Rust ≥ 1.93 (LibAFL 0.16 MSRV), clang, and `llvm-symbolizer` (package `llvm`) for readable stack traces.

```bash
cargo build --release
./target/release/bastion-sfm-fuzz fuzz --seconds 30 --out out --expect-crash
./target/release/bastion-sfm-fuzz triage out/crashes --json out/triage.json
```

Example output (30 s, seed 1, laptop):

```
Done: 627587 execs (20913/s), 29 corpus entries, 33/37 edges (89.2%), 8 crash(es) saved
8 crash input(s) replayed, 4 unique bug(s):
  - global-buffer-overflow in parse_ack at sfm.c:98 (WRITE of 1 bytes): 2 input(s)
  - heap-buffer-overflow in parse_data at sfm.c:71 (WRITE of 5 bytes): 3 input(s)
  - stack-buffer-overflow in parse_topic at sfm.c:49 (WRITE of 37 bytes): 2 input(s)
  - stack-buffer-overflow in parse_topic at sfm.c:50 (WRITE of 1 bytes): 1 input(s)
```

All three bugs are found. Bug 1 shows up at two sites: a topic of exactly 33 bytes fits the `memcpy` but overflows on the NUL terminator one line later. That is one root cause with two crash signatures, and the single length check in the hardened build fixes both.

The hardened build, under the same budget:

```bash
CARGO_TARGET_DIR=target/hardened cargo build --release --features hardened
./target/hardened/release/bastion-sfm-fuzz fuzz --seconds 30 --out out-hardened --fail-on-crash
# Done: 3442456 execs (110979/s), 37 corpus entries, 35/39 edges (89.7%), 0 crash(es) saved
```

The difference in throughput (21k vs 111k execs/s) is the cost of crashes: each one forks a fresh fuzzer process and restores state from shared memory.

With Docker instead: `docker build -t bastion-sfm-fuzz . && docker run --rm bastion-sfm-fuzz` (or `... hardened 60`).

## The target

`csrc/sfm.h` documents the wire format: a 6-byte header (`SF`, version, record count, declared payload capacity), then TLV records (TOPIC, DATA, TTL, ACK).

| Bug | Where | Class | Cause |
|---|---|---|---|
| 1 | `parse_topic` | stack-buffer-overflow | topic copied into a 33-byte stack buffer before its length is checked |
| 2 | `parse_data` | heap-buffer-overflow | DATA appended to a buffer sized from the sender-controlled `payload_cap` |
| 3 | `parse_ack` | global-buffer-overflow | ACK slot checked with `>` instead of `>=` |

Bug 3 is only reachable after a valid TOPIC record, so the fuzzer has to build a two-record message with the right byte in the right place. `-DSFM_HARDENED` (cargo feature `hardened`) compiles the fixes: three checks, no other changes, so `git diff`-style reading of the `#ifdef`s shows exactly what the patch is.

## Design notes

- **Instrumentation.** `build.rs` compiles the C code with clang, `-fsanitize=address -fsanitize-coverage=trace-pc-guard`. `libafl_targets` provides the coverage callbacks. rustc links the final binary through clang with `-fsanitize=address` (`.cargo/config.toml`) so the ASan runtime comes along.
- **Crash detection.** ASan on Linux calls `_exit(1)` by default, which an in-process fuzzer cannot distinguish from a clean exit. `harness.c` defines `__asan_default_options` with `abort_on_error=1`, so ASan raises SIGABRT and LibAFL's handler records the input.
- **Restarts.** `SimpleRestartingEventManager` forks: the child fuzzes, and the parent respawns it after a crash with the fuzzer state restored from shared memory. The time budget is computed before the fork so every respawned child uses the same deadline.
- **Crash deduplication.** A crash is saved only if its call stack hash is new (`BacktraceObserver` + `NewHashFeedback`). My first version deduplicated on "crash reached new coverage", and it never saved bug 3: earlier heap-overflow inputs had already covered the ACK path. Stack hashes don't have that blind spot.
- **Coverage numbers.** The edges observer is sized to the number of edges SanitizerCoverage instrumented (`edges_max_num()`), not the 64 KiB map, so `edge_coverage_pct` is a real percentage. The few uncovered edges are defensive branches (`malloc` failure, NULL arguments) that the harness cannot reach.
- **Dictionary.** The magic, version and record headers are added as LibAFL tokens. This is the lightest step toward grammar-aware fuzzing; a real grammar mutator would be the next step.
- **CmpLog.** Edge coverage gives no signal for bug 3: `slot == 8` takes exactly the same edges as `slot == 3`. With `-fsanitize-coverage=trace-cmp`, a shadow execution records the operands of every comparison, and the input-to-state mutator writes the compared constant (8) into the input. `--no-cmplog` turns this off for comparison; see the experiment below.
- **Two linking pitfalls, both silent.** (1) The ASan runtime ships weak no-op versions of the `trace-cmp` hooks and is linked first, so LibAFL's real hooks were never pulled out of its static archive and CmpLog recorded nothing; `nm` showed the weak `W` symbol. Fixed with libafl_targets' `whole_archive` feature (and its `sanitizers_flags` feature off, because `harness.c` defines its own ASan options). (2) LibAFL builds a symbolized crash dump on every crash and passes it to `log`, which this binary never prints. That cost about 200 ms per crash; `.crashdump(false)` made restarts about 10× cheaper.
- **Triage.** `triage` re-runs each crash input in a child process with symbolization on, parses the ASan report, takes the first stack frame outside the sanitizer runtime, and groups by `(error class, function, file:line)`. It works on AFL++ crash directories too.

## Tests

```bash
cargo test --release                                                     # vulnerable build: 11 tests
CARGO_TARGET_DIR=target/hardened cargo test --release --features hardened  # hardened build: 14 tests
```

- `src/triage.rs`: unit tests for the ASan report parser (interceptor frames skipped, signatures independent of build directory).
- `tests/parser.rs`: the parser's functional behaviour through FFI: valid frames, every error code, and boundary cases (32-byte topic accepted, 33 rejected; ACK slot 7 accepted, 8 rejected) in the hardened build.
- `tests/pocs.rs`: each proof-of-concept in `tests/pocs/` is replayed in a child process. The vulnerable build must produce the expected ASan class in the expected function; the hardened build must not crash.

CI (`.github/workflows/ci.yml`) runs fmt, clippy, both test suites, a 60 s campaign per build (`--expect-crash` for vulnerable, `--fail-on-crash` for hardened), and the AFL++ job below.

`scripts/make_inputs.py` regenerates `corpus/` and `tests/pocs/`.

## Experiment: does CmpLog help?

`scripts/cmplog_experiment.sh` fuzzes 10 seeds with and without CmpLog, one run at a time, and counts which bugs each run's crashes contain. Two budgets on my laptop:

| Budget | Mode | Bug 1 | Bug 2 | Bug 3 |
|---|---|---|---|---|
| 5 s | CmpLog | 9/10 | 10/10 | **10/10** |
| 5 s | plain edge coverage | 10/10 | 10/10 | **2/10** |
| 20 s | CmpLog | 10/10 | 10/10 | 10/10 |
| 20 s | plain edge coverage | 10/10 | 10/10 | 9/10 |

Bugs 1 and 2 only need a length field to be large, which byte-level mutations find quickly. Bug 3 needs one specific byte value behind a valid TOPIC record, and there CmpLog makes the difference in time-to-find. Given 20 s, plain coverage usually gets there anyway, so the gap is speed rather than reachability. CmpLog is not free either: the extra tracing run costs throughput (about 111k vs 147k execs/s on the hardened build), which is probably why it missed bug 1 once at 5 s. Ten seeds is a small sample; time-to-first-crash per bug would be the better metric and is the next thing I would measure.

Reproduce with `scripts/cmplog_experiment.sh 10 5` and `scripts/cmplog_experiment.sh 10 20`.

## Same harness, AFL++

`csrc/harness.c` is a plain `LLVMFuzzerTestOneInput`, so AFL++ can run it unchanged:

```bash
make -C afl && make -C afl fuzz SECONDS=30
./target/release/bastion-sfm-fuzz triage afl/out/default/crashes
```

In a 20 s run AFL++ also found all three bugs.

## Layout

```
csrc/          C target: sfm.h (format), sfm.c (parser), harness.c (entry point)
src/fuzz.rs    LibAFL fuzzer and report.json
src/triage.rs  ASan report parsing and crash grouping
src/ffi.rs     Rust bindings to the parser
tests/         functional tests and PoC regression tests
afl/           AFL++ build of the same harness
corpus/        seed inputs
```

## What I would do next (for BASTION)

- Replace the token dictionary with a structured grammar mutator for the frame format, and compare it the same way as the CmpLog experiment (bugs found, time to each bug, edge coverage over time). That comparison is the coverage-calibration question in the project idea.
- Fuzz the parser behind a real socket (a containerized store-and-forward service) instead of in-process.
- Add a MISRA-C pass (cppcheck's MISRA addon) as a second gate next to `--fail-on-crash`.
- Turn `report.json` + `triage.json` into the quest-progress telemetry (coverage threshold reached, zero sanitizer crashes, compliance passed).

## AI assistance

Most of the code in this repository was written with Claude, an AI coding assistant, and I'm reviewing it. The tests, the CI gates and the experiment scripts are there so that every claim and number in this README can be checked independently.
