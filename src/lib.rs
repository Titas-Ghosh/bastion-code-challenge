//! BASTION code challenge: a Rust/LibAFL fuzzer for a small C parser,
//! with AddressSanitizer and automated crash triage.

pub mod ffi;
pub mod fuzz;
pub mod triage;
