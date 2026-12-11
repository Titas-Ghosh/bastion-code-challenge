//! Coverage-guided, in-process LibAFL fuzzer for the SFM parser.
//!
//! Process layout: `SimpleRestartingEventManager` forks. The parent only
//! respawns the child; the child fuzzes. When ASan aborts on a bad input,
//! LibAFL's SIGABRT handler saves the input to `crashes/`, serialises the
//! fuzzer state into shared memory, and the parent forks a new child that
//! picks up where the old one stopped. When the time budget runs out, the
//! child writes `report.json` and tells the parent to shut down.

use std::{
    fs,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use libafl::{
    Error, HasMetadata, HasNamedMetadata,
    corpus::{Corpus, InMemoryCorpus, OnDiskCorpus},
    events::{SendExiting, SimpleRestartingEventManager},
    executors::{ExitKind, ShadowExecutor, inprocess::InProcessExecutor},
    feedback_and_fast, feedback_or,
    feedbacks::{
        CrashFeedback, MapFeedbackMetadata, MaxMapFeedback, NewHashFeedback, TimeFeedback,
    },
    fuzzer::{Fuzzer, StdFuzzer},
    inputs::{BytesInput, HasTargetBytes},
    monitors::SimpleMonitor,
    mutators::{HavocScheduledMutator, I2SRandReplace, Tokens, havoc_mutations, tokens_mutations},
    observers::{
        BacktraceObserver, CanTrack, HarnessType, HitcountsMapObserver, StdMapObserver,
        TimeObserver,
    },
    schedulers::{IndexesLenTimeMinimizerScheduler, QueueScheduler},
    stages::{IfStage, ShadowTracingStage, StdMutationalStage},
    state::{HasCorpus, HasExecutions, HasSolutions, StdState},
};
use libafl_bolts::{
    rands::StdRand,
    shmem::{ShMemProvider, StdShMemProvider},
    tuples::{Merge, tuple_list},
};
use libafl_targets::{CmpLogObserver, edges_map_mut_ptr, edges_max_num};
use serde::{Deserialize, Serialize};

use crate::ffi;

/// Settings for one fuzzing campaign.
#[derive(Debug, Clone)]
pub struct FuzzConfig {
    /// Seed inputs.
    pub corpus_dir: PathBuf,
    /// Output directory; gets `crashes/` and `report.json`.
    pub out_dir: PathBuf,
    /// Wall-clock budget for the whole campaign.
    pub duration: Duration,
    /// RNG seed, for reproducible runs.
    pub seed: u64,
    /// Use comparison logging (CmpLog) and input-to-state mutations.
    pub cmplog: bool,
}

/// Machine-readable summary written to `<out>/report.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FuzzReport {
    /// "vulnerable" or "hardened", depending on the build.
    pub target_variant: String,
    pub seed: u64,
    pub cmplog: bool,
    pub duration_secs: f64,
    pub executions: u64,
    pub execs_per_sec: f64,
    pub corpus_size: usize,
    /// Inputs saved to `crashes/` (one per distinct crash call stack).
    pub crashes_saved: usize,
    /// Edges instrumented by SanitizerCoverage in the C target.
    pub edges_total: usize,
    /// Edges hit at least once during the campaign.
    pub edges_covered: usize,
    pub edge_coverage_pct: f64,
}

/// Name of the edges observer; also the key of its coverage-history metadata.
const EDGES: &str = "edges";

/// Byte strings that are meaningful in the SFM format. The token mutators
/// splice them into inputs, so the fuzzer does not have to guess the magic,
/// version, and record headers one bit at a time.
fn sfm_dictionary() -> Tokens {
    Tokens::from(vec![
        b"SF\x01".to_vec(),       // magic + version
        b"\x01\x00".to_vec(),     // TOPIC record, high length byte
        b"\x02\x00".to_vec(),     // DATA record
        b"\x03\x00\x04".to_vec(), // TTL record, length 4
        b"\x04\x00\x01".to_vec(), // ACK record, length 1
    ])
}

pub fn target_variant() -> &'static str {
    if cfg!(feature = "hardened") {
        "hardened"
    } else {
        "vulnerable"
    }
}

/// Run a campaign. Returns `Ok(None)` in the parent process once the child
/// has finished, and the report in the child process.
pub fn run(cfg: &FuzzConfig) -> Result<Option<FuzzReport>, Error> {
    // Taken before forking, so every respawned child sees the same deadline.
    let started = Instant::now();
    let deadline = started + cfg.duration;
    let crashes_dir = cfg.out_dir.join("crashes");
    fs::create_dir_all(&crashes_dir)?;

    let monitor = SimpleMonitor::new(|s| println!("{s}"));
    let mut shmem_provider = StdShMemProvider::new()?;
    let (state, mut mgr) =
        match SimpleRestartingEventManager::launch(monitor, &mut shmem_provider, true) {
            Ok(res) => res,
            // We are the parent and the child told us it is done.
            Err(Error::ShuttingDown) => return Ok(None),
            Err(err) => return Err(err),
        };

    // ---- From here on we are the fuzzing child. ----

    // Observe only the edges that actually exist in the target, so that the
    // coverage percentage in the report is honest.
    let edges_total = edges_max_num();
    // SAFETY: the edges map is a static owned by libafl_targets and is at
    // least `edges_total` entries long.
    let edges_observer = HitcountsMapObserver::new(unsafe {
        StdMapObserver::from_mut_ptr(EDGES, edges_map_mut_ptr(), edges_total)
    })
    .track_indices();
    let time_observer = TimeObserver::new("time");

    // Keep an input if it reaches new coverage (or new hit-count buckets).
    let mut feedback = feedback_or!(
        MaxMapFeedback::new(&edges_observer),
        TimeFeedback::new(&time_observer)
    );
    // Save a crash only if its call stack (hashed at the moment of the crash)
    // has not been seen before. This keeps hundreds of copies of the same bug
    // out of crashes/. Deduplicating on "new coverage" instead would drop a
    // second bug whose path an earlier crash input already covered.
    let backtrace_observer = BacktraceObserver::owned("backtrace", HarnessType::InProcess);
    let mut objective = feedback_and_fast!(
        CrashFeedback::new(),
        NewHashFeedback::new(&backtrace_observer)
    );

    let mut state = match state {
        Some(state) => state, // restored after a crash
        None => {
            let mut state = StdState::new(
                StdRand::with_seed(cfg.seed),
                InMemoryCorpus::new(),
                OnDiskCorpus::new(&crashes_dir)?,
                &mut feedback,
                &mut objective,
            )?;
            state.add_metadata(sfm_dictionary());
            state
        }
    };

    let scheduler = IndexesLenTimeMinimizerScheduler::new(&edges_observer, QueueScheduler::new());
    let mut fuzzer = StdFuzzer::new(scheduler, feedback, objective);

    let mut harness = |input: &BytesInput| {
        let target = input.target_bytes();
        let bytes: &[u8] = &target;
        // SAFETY: the harness reads at most bytes.len() bytes.
        unsafe { ffi::LLVMFuzzerTestOneInput(bytes.as_ptr(), bytes.len()) };
        ExitKind::Ok
    };

    let inprocess = InProcessExecutor::builder()
        .timeout(Duration::from_secs(1))
        // LibAFL's crash dump symbolises a backtrace on every crash (~200 ms)
        // and hands it to `log`, which we never print. ASan already reports
        // the crash, and `triage` symbolises it properly, so skip it.
        .crashdump(false)
        .harness(&mut harness)
        .observers(tuple_list!(
            edges_observer,
            time_observer,
            backtrace_observer
        ))
        .fuzzer(&mut fuzzer)
        .state(&mut state)
        .event_mgr(&mut mgr)
        .build()?;
    // The shadow executor runs the target a second time with CmpLog enabled
    // (only in the tracing stage below), recording the operands of every
    // comparison. `-fsanitize-coverage=trace-cmp` in build.rs feeds it.
    let cmplog_observer = CmpLogObserver::new("cmplog", true);
    let mut executor = ShadowExecutor::new(inprocess, tuple_list!(cmplog_observer));

    if state.must_load_initial_inputs() {
        state.load_initial_inputs(
            &mut fuzzer,
            &mut executor,
            &mut mgr,
            std::slice::from_ref(&cfg.corpus_dir),
        )?;
        println!(
            "Loaded {} seed inputs from {}",
            state.corpus().count(),
            cfg.corpus_dir.display()
        );
    }

    // Edge coverage alone cannot guide the fuzzer through a check like
    // `slot > 8`: slot == 8 takes the same edges as slot == 3. CmpLog records
    // that the input byte was compared against 8, and the input-to-state
    // mutator (I2S) writes 8 (and neighbouring values) into the input.
    let use_cmplog = cfg.cmplog;
    let cmplog_stages = IfStage::new(
        move |_, _, _, _| Ok(use_cmplog),
        tuple_list!(
            ShadowTracingStage::new(),
            StdMutationalStage::new(HavocScheduledMutator::new(tuple_list!(
                I2SRandReplace::new()
            ))),
        ),
    );
    let havoc = HavocScheduledMutator::new(havoc_mutations().merge(tokens_mutations()));
    let mut stages = tuple_list!(cmplog_stages, StdMutationalStage::new(havoc));

    while Instant::now() < deadline {
        fuzzer.fuzz_loop_for(&mut stages, &mut executor, &mut state, &mut mgr, 1_000)?;
    }

    let edges_covered = state
        .named_metadata::<MapFeedbackMetadata<u8>>(EDGES)
        .map(|m| m.num_covered_map_indexes)
        .unwrap_or(0);
    let elapsed = started.elapsed().as_secs_f64();
    let executions = *state.executions();
    let report = FuzzReport {
        target_variant: target_variant().to_string(),
        seed: cfg.seed,
        cmplog: cfg.cmplog,
        duration_secs: elapsed,
        executions,
        execs_per_sec: executions as f64 / elapsed.max(f64::EPSILON),
        corpus_size: state.corpus().count(),
        crashes_saved: state.solutions().count(),
        edges_total,
        edges_covered,
        edge_coverage_pct: if edges_total == 0 {
            0.0
        } else {
            100.0 * edges_covered as f64 / edges_total as f64
        },
    };
    write_report(&cfg.out_dir, &report)?;

    // Tell the parent not to respawn us.
    mgr.send_exiting()?;
    Ok(Some(report))
}

pub fn report_path(out_dir: &Path) -> PathBuf {
    out_dir.join("report.json")
}

fn write_report(out_dir: &Path, report: &FuzzReport) -> Result<(), Error> {
    let json = serde_json::to_string_pretty(report).map_err(|e| Error::serialize(e.to_string()))?;
    fs::write(report_path(out_dir), json + "\n")?;
    Ok(())
}

/// Read a report written by a finished campaign.
pub fn read_report(out_dir: &Path) -> std::io::Result<FuzzReport> {
    let text = fs::read_to_string(report_path(out_dir))?;
    serde_json::from_str(&text).map_err(std::io::Error::other)
}
