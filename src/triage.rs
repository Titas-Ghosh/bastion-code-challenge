//! Crash triage: replay each saved crash in a fresh process, parse the
//! AddressSanitizer report, and group crashes into unique bugs.
//!
//! Two crashes are the same bug when ASan reports the same error class at the
//! same source location (the first stack frame outside the sanitizer runtime).

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use serde::{Deserialize, Serialize};

/// What we extract from one ASan report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsanFinding {
    /// e.g. "heap-buffer-overflow"
    pub kind: String,
    /// "READ" or "WRITE", when ASan reports it.
    pub access: Option<String>,
    /// Size of the bad access in bytes, when ASan reports it.
    pub access_size: Option<u64>,
    /// First frame that is not part of the sanitizer runtime.
    pub function: String,
    /// "file:line" of that frame (column dropped so the signature is stable).
    pub location: String,
}

impl AsanFinding {
    pub fn signature(&self) -> String {
        format!("{} in {} at {}", self.kind, self.function, self.location)
    }
}

/// One deduplicated bug and the crash inputs that trigger it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UniqueBug {
    pub signature: String,
    #[serde(flatten)]
    pub finding: AsanFinding,
    pub inputs: Vec<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriageReport {
    pub crashes_replayed: usize,
    /// Inputs that did not reproduce (no ASan report on replay).
    pub not_reproduced: Vec<PathBuf>,
    pub unique_bugs: Vec<UniqueBug>,
}

/// Frames from the sanitizer runtime and libc interceptors are noise: the bug
/// is in whoever called them.
fn is_runtime_frame(function: &str, location: &str) -> bool {
    function.starts_with("__asan")
        || function.starts_with("__interceptor")
        || function.starts_with("__sanitizer")
        || function.starts_with("___interceptor")
        || location.contains("compiler-rt")
        || location.contains("libclang_rt")
}

/// Parse the text ASan prints on stderr. Returns `None` if there is no report.
///
/// The parts we rely on look like this:
///
/// ```text
/// ==123==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7ff...
/// WRITE of size 40 at 0x7ff... thread T0
///     #0 0x55... in __asan_memcpy (/path/to/bin+0x...)
///     #1 0x55... in parse_topic /src/csrc/sfm.c:52:11
/// ```
pub fn parse_asan_report(stderr: &str) -> Option<AsanFinding> {
    let mut lines = stderr.lines();
    let kind = lines.by_ref().find_map(|line| {
        let rest = line.split("ERROR: AddressSanitizer: ").nth(1)?;
        rest.split_whitespace().next().map(str::to_string)
    })?;

    let mut access = None;
    let mut access_size = None;
    let mut frame = None;
    for line in lines {
        let line = line.trim();
        // Access line: "WRITE of size 40 at 0x... thread T0"
        if access.is_none()
            && frame.is_none()
            && let Some((op, rest)) = line.split_once(" of size ")
            && (op == "READ" || op == "WRITE")
        {
            access = Some(op.to_string());
            access_size = rest.split_whitespace().next().and_then(|n| n.parse().ok());
            continue;
        }
        // Stack frames: "#N 0xADDR in FUNCTION LOCATION"
        if !line.starts_with('#') {
            if frame.is_some() {
                break; // end of the first stack trace
            }
            continue;
        }
        let Some((_, after_in)) = line.split_once(" in ") else {
            continue;
        };
        let (function, location) = match after_in.split_once(' ') {
            Some((f, loc)) => (f, loc.trim()),
            None => (after_in, ""),
        };
        if frame.is_none() && !is_runtime_frame(function, location) {
            frame = Some((function.to_string(), strip_column(location)));
        }
    }

    let (function, location) = frame.unwrap_or_else(|| ("<unknown>".into(), "<unknown>".into()));
    Some(AsanFinding {
        kind,
        access,
        access_size,
        function,
        location,
    })
}

/// "/src/csrc/sfm.c:52:11" -> "sfm.c:52". Using the file name only keeps
/// signatures identical across machines and build directories.
fn strip_column(location: &str) -> String {
    let file_name = |path: &str| {
        Path::new(path)
            .file_name()
            .map_or_else(|| path.to_string(), |f| f.to_string_lossy().into_owned())
    };
    let parts: Vec<&str> = location.rsplitn(3, ':').collect();
    match parts.as_slice() {
        [col, line, path] if col.parse::<u32>().is_ok() && line.parse::<u32>().is_ok() => {
            format!("{}:{line}", file_name(path))
        }
        [line, path] if line.parse::<u32>().is_ok() => format!("{}:{line}", file_name(path)),
        // No source info, e.g. "(/bin/x+0x1234)": keep it as is.
        _ => location.to_string(),
    }
    .replace(['(', ')'], "")
}

/// Saved crash inputs in `dir`. LibAFL writes hidden metadata and lock files
/// next to them and AFL++ writes a README.txt; skip those.
pub fn crash_inputs(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut inputs: Vec<PathBuf> = fs::read_dir(dir)?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .filter(|p| {
            !p.file_name().is_some_and(|n| {
                let n = n.to_string_lossy();
                n.starts_with('.') || n == "README.txt"
            })
        })
        .collect();
    inputs.sort();
    Ok(inputs)
}

/// Replay one input with `<exe> replay <input>` and return ASan's stderr.
pub fn replay_in_subprocess(exe: &Path, input: &Path) -> std::io::Result<String> {
    let output = Command::new(exe)
        .arg("replay")
        .arg(input)
        // Symbolise here (the fuzzer runs with symbolize=0 for speed).
        .env(
            "ASAN_OPTIONS",
            "abort_on_error=1:detect_leaks=0:symbolize=1:allocator_may_return_null=1",
        )
        .output()?;
    Ok(String::from_utf8_lossy(&output.stderr).into_owned())
}

pub fn triage_dir(exe: &Path, crashes_dir: &Path) -> std::io::Result<TriageReport> {
    let inputs = crash_inputs(crashes_dir)?;
    let mut by_signature: BTreeMap<String, UniqueBug> = BTreeMap::new();
    let mut not_reproduced = Vec::new();

    for input in &inputs {
        let stderr = replay_in_subprocess(exe, input)?;
        match parse_asan_report(&stderr) {
            Some(finding) => {
                let signature = finding.signature();
                by_signature
                    .entry(signature.clone())
                    .or_insert_with(|| UniqueBug {
                        signature,
                        finding,
                        inputs: Vec::new(),
                    })
                    .inputs
                    .push(input.clone());
            }
            None => not_reproduced.push(input.clone()),
        }
    }

    Ok(TriageReport {
        crashes_replayed: inputs.len(),
        not_reproduced,
        unique_bugs: by_signature.into_values().collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const STACK_OVERFLOW: &str = "\
=================================================================
==4242==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7ffd5e3c1a41 at pc 0x55d0 bp 0x7ffd sp 0x7ffd
WRITE of size 40 at 0x7ffd5e3c1a41 thread T0
    #0 0x55d0c1 in __asan_memcpy (/work/target/release/bastion-sfm-fuzz+0x1a2b3c) (BuildId: abc)
    #1 0x55d0c2 in parse_topic /work/csrc/sfm.c:52:11
    #2 0x55d0c3 in sfm_parse /work/csrc/sfm.c:157:18
    #3 0x55d0c4 in LLVMFuzzerTestOneInput /work/csrc/harness.c:16:9

Address 0x7ffd5e3c1a41 is located in stack of thread T0 at offset 65 in frame
    #0 0x55d0c5 in parse_topic /work/csrc/sfm.c:42
";

    const GLOBAL_OVERFLOW: &str = "\
==7==ERROR: AddressSanitizer: global-buffer-overflow on address 0x55 at pc 0x1 bp 0x2 sp 0x3
WRITE of size 1 at 0x55 thread T0
    #0 0x1 in parse_ack /home/me/x/csrc/sfm.c:96:22
    #1 0x2 in sfm_parse /home/me/x/csrc/sfm.c:163:18
";

    #[test]
    fn parses_stack_overflow_and_skips_interceptor_frame() {
        let f = parse_asan_report(STACK_OVERFLOW).unwrap();
        assert_eq!(f.kind, "stack-buffer-overflow");
        assert_eq!(f.access.as_deref(), Some("WRITE"));
        assert_eq!(f.access_size, Some(40));
        assert_eq!(f.function, "parse_topic");
        assert_eq!(f.location, "sfm.c:52");
        assert_eq!(
            f.signature(),
            "stack-buffer-overflow in parse_topic at sfm.c:52"
        );
    }

    #[test]
    fn signature_does_not_depend_on_build_directory() {
        let a = parse_asan_report(GLOBAL_OVERFLOW).unwrap();
        let b = parse_asan_report(&GLOBAL_OVERFLOW.replace("/home/me/x", "/ci/build")).unwrap();
        assert_eq!(a.signature(), b.signature());
        assert_eq!(a.location, "sfm.c:96");
    }

    #[test]
    fn no_report_means_none() {
        assert_eq!(parse_asan_report("all good\n"), None);
        assert_eq!(parse_asan_report(""), None);
    }

    #[test]
    fn location_without_column() {
        assert_eq!(strip_column("/a/b/sfm.c:42"), "sfm.c:42");
        assert_eq!(strip_column("/a/b/sfm.c:42:7"), "sfm.c:42");
        assert_eq!(strip_column("(/bin/x+0x1234)"), "/bin/x+0x1234");
    }
}
