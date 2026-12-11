//! Compiles the C target with clang, SanitizerCoverage and AddressSanitizer.
//!
//! - `-fsanitize-coverage=trace-pc-guard` makes clang call
//!   `__sanitizer_cov_trace_pc_guard` on every edge; `libafl_targets`
//!   implements that callback and writes hit counts into the edges map.
//!   `trace-cmp` additionally reports the operands of every comparison, which
//!   the CmpLog stage uses (see `src/fuzz.rs`).
//! - `-fsanitize=address` instruments memory accesses. The ASan runtime is
//!   linked into the final binary by `-C link-arg=-fsanitize=address`
//!   (see `.cargo/config.toml`), since rustc does the final link.
//! - The `hardened` cargo feature defines `SFM_HARDENED`, which compiles the
//!   fixed parser instead of the vulnerable one.

fn main() {
    let hardened = std::env::var_os("CARGO_FEATURE_HARDENED").is_some();

    let mut build = cc::Build::new();
    build
        .compiler("clang")
        .file("csrc/sfm.c")
        .file("csrc/harness.c")
        .include("csrc")
        .flag("-std=c11")
        .flag("-g")
        .flag("-O1")
        .flag("-fno-omit-frame-pointer")
        .flag("-fsanitize=address")
        .flag("-fsanitize-coverage=trace-pc-guard,trace-cmp")
        .warnings(true)
        .extra_warnings(true)
        .flag("-Werror");
    if hardened {
        build.define("SFM_HARDENED", None);
    }
    build.compile("sfm_target");

    println!("cargo:rerun-if-changed=csrc/sfm.c");
    println!("cargo:rerun-if-changed=csrc/sfm.h");
    println!("cargo:rerun-if-changed=csrc/harness.c");
}
