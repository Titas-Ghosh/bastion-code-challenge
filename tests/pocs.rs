//! Regression tests for the three planted bugs.
//!
//! Each proof-of-concept input in `tests/pocs/` is replayed in a child process
//! (`bastion-sfm-fuzz replay <file>`), because ASan aborts whichever process
//! hits the bug. The expectation depends on the build:
//!
//! - vulnerable build: the child aborts with the expected ASan error class,
//!   and triage groups it under the expected function;
//! - hardened build (`--features hardened`): the child exits cleanly.

use std::path::Path;

use bastion_sfm_fuzz::triage::{parse_asan_report, replay_in_subprocess};

const EXE: &str = env!("CARGO_BIN_EXE_bastion-sfm-fuzz");

/// (file, ASan error class, function containing the bad access)
const POCS: &[(&str, &str, &str)] = &[
    (
        "bug1_topic_stack_overflow.bin",
        "stack-buffer-overflow",
        "parse_topic",
    ),
    (
        "bug2_data_heap_overflow.bin",
        "heap-buffer-overflow",
        "parse_data",
    ),
    (
        "bug3_ack_off_by_one.bin",
        "global-buffer-overflow",
        "parse_ack",
    ),
];

fn replay(file: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/pocs")
        .join(file);
    assert!(path.exists(), "missing PoC {}", path.display());
    replay_in_subprocess(Path::new(EXE), &path).expect("failed to run replay")
}

#[cfg(not(feature = "hardened"))]
#[test]
fn vulnerable_build_crashes_on_every_poc() {
    for (file, kind, function) in POCS {
        let stderr = replay(file);
        let finding = parse_asan_report(&stderr)
            .unwrap_or_else(|| panic!("{file}: expected an ASan report, got:\n{stderr}"));
        assert_eq!(&finding.kind, kind, "{file}");
        assert_eq!(&finding.function, function, "{file}");
        assert_eq!(finding.access.as_deref(), Some("WRITE"), "{file}");
    }
}

#[cfg(feature = "hardened")]
#[test]
fn hardened_build_survives_every_poc() {
    for (file, _, _) in POCS {
        let stderr = replay(file);
        assert!(
            parse_asan_report(&stderr).is_none(),
            "{file}: hardened build should not crash, got:\n{stderr}"
        );
    }
}
