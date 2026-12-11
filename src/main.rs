use std::{path::PathBuf, process::ExitCode, time::Duration};

use bastion_sfm_fuzz::{ffi, fuzz, triage};
use clap::{Parser, Subcommand};

/// Coverage-guided fuzzing of a C store-and-forward message parser
/// with LibAFL and AddressSanitizer.
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Fuzz the parser for a fixed time budget.
    Fuzz {
        /// Directory with seed inputs.
        #[arg(long, default_value = "corpus")]
        corpus: PathBuf,
        /// Output directory (crashes/ and report.json are written here).
        #[arg(long, default_value = "out")]
        out: PathBuf,
        /// Time budget in seconds.
        #[arg(long, default_value_t = 60)]
        seconds: u64,
        /// RNG seed.
        #[arg(long, default_value_t = 1)]
        seed: u64,
        /// Disable CmpLog / input-to-state mutations (plain edge coverage only).
        #[arg(long)]
        no_cmplog: bool,
        /// Exit with status 1 if any crash was saved (a CI gate for the
        /// hardened build).
        #[arg(long)]
        fail_on_crash: bool,
        /// Exit with status 1 unless at least one crash was saved (a CI check
        /// that the fuzzer still finds the planted bugs).
        #[arg(long, conflicts_with = "fail_on_crash")]
        expect_crash: bool,
    },
    /// Run a single input through the harness (ASan reports any memory error).
    Replay { input: PathBuf },
    /// Replay every saved crash and group them into unique bugs.
    Triage {
        /// Directory with crash inputs, usually <out>/crashes.
        #[arg(default_value = "out/crashes")]
        crashes: PathBuf,
        /// Also write the result as JSON to this file.
        #[arg(long)]
        json: Option<PathBuf>,
    },
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode, Box<dyn std::error::Error>> {
    match cli.command {
        Command::Fuzz {
            corpus,
            out,
            seconds,
            seed,
            no_cmplog,
            fail_on_crash,
            expect_crash,
        } => {
            let cfg = fuzz::FuzzConfig {
                corpus_dir: corpus,
                out_dir: out.clone(),
                duration: Duration::from_secs(seconds),
                seed,
                cmplog: !no_cmplog,
            };
            println!(
                "Fuzzing the {} parser for {seconds}s",
                fuzz::target_variant()
            );
            if fuzz::run(&cfg)?.is_some() {
                // Fuzzing child: the parent prints the summary.
                return Ok(ExitCode::SUCCESS);
            }
            let report = fuzz::read_report(&out)?;
            println!(
                "\nDone: {} execs ({:.0}/s), {} corpus entries, {}/{} edges ({:.1}%), {} crash(es) saved",
                report.executions,
                report.execs_per_sec,
                report.corpus_size,
                report.edges_covered,
                report.edges_total,
                report.edge_coverage_pct,
                report.crashes_saved
            );
            println!("Report: {}", fuzz::report_path(&out).display());
            let failed = (fail_on_crash && report.crashes_saved > 0)
                || (expect_crash && report.crashes_saved == 0);
            Ok(if failed {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            })
        }
        Command::Replay { input } => {
            let bytes = std::fs::read(&input)?;
            ffi::run_harness(&bytes);
            // Only reached if ASan did not abort.
            match ffi::parse(&bytes) {
                Ok(msg) => println!("no crash; parsed: {msg:?}"),
                Err(err) => println!("no crash; rejected: {err:?}"),
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Triage { crashes, json } => {
            let exe = std::env::current_exe()?;
            let report = triage::triage_dir(&exe, &crashes)?;
            println!(
                "{} crash input(s) replayed, {} unique bug(s):",
                report.crashes_replayed,
                report.unique_bugs.len()
            );
            for bug in &report.unique_bugs {
                let access = match (&bug.finding.access, bug.finding.access_size) {
                    (Some(op), Some(n)) => format!(" ({op} of {n} bytes)"),
                    _ => String::new(),
                };
                println!(
                    "  - {}{access}: {} input(s)",
                    bug.signature,
                    bug.inputs.len()
                );
            }
            if !report.not_reproduced.is_empty() {
                println!(
                    "  {} input(s) did not reproduce",
                    report.not_reproduced.len()
                );
            }
            if let Some(path) = json {
                std::fs::write(&path, serde_json::to_string_pretty(&report)? + "\n")?;
                println!("Wrote {}", path.display());
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}
