//! Bindings to the C target in `csrc/`.

use std::ffi::{c_char, c_int};

/// Mirror of `struct sfm_message` in `csrc/sfm.h`. Field order and types must
/// match the C definition exactly; `#[repr(C)]` gives the same layout.
#[repr(C)]
struct RawMessage {
    topic: [c_char; 33],
    ttl: u32,
    payload: *mut u8,
    payload_cap: usize,
    payload_len: usize,
    acked: [u8; 8],
    records_parsed: u8,
}

unsafe extern "C" {
    /// libFuzzer-style entry point from `csrc/harness.c`.
    pub fn LLVMFuzzerTestOneInput(data: *const u8, size: usize) -> c_int;
    fn sfm_parse(buf: *const u8, len: usize, out: *mut RawMessage) -> c_int;
    fn sfm_free(msg: *mut RawMessage);
}

/// Error codes from `enum sfm_status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    Short,
    Magic,
    Version,
    TooManyRecords,
    BadRecord,
    NoMemory,
    /// Only returned by the hardened parser.
    Overflow,
    Unknown(c_int),
}

impl From<c_int> for ParseError {
    fn from(code: c_int) -> Self {
        match code {
            1 => Self::Short,
            2 => Self::Magic,
            3 => Self::Version,
            4 => Self::TooManyRecords,
            5 => Self::BadRecord,
            6 => Self::NoMemory,
            7 => Self::Overflow,
            other => Self::Unknown(other),
        }
    }
}

/// A parsed message, copied out of C memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub topic: String,
    pub ttl: u32,
    pub payload: Vec<u8>,
    pub payload_cap: usize,
    /// Queue slots acknowledged by ACK records.
    pub acked_slots: Vec<usize>,
    pub records_parsed: u8,
}

/// Run the C parser on `input`.
///
/// Note: in the vulnerable build, some inputs corrupt memory. ASan aborts the
/// process on those, so only call this with inputs you expect to be handled.
pub fn parse(input: &[u8]) -> Result<Message, ParseError> {
    let mut raw = std::mem::MaybeUninit::<RawMessage>::uninit();
    // SAFETY: sfm_parse zeroes and fully initialises *out before reading it,
    // and only reads `input.len()` bytes from `input`.
    let code = unsafe { sfm_parse(input.as_ptr(), input.len(), raw.as_mut_ptr()) };
    if code != 0 {
        // On error sfm_parse has already released the payload buffer.
        return Err(ParseError::from(code));
    }
    // SAFETY: initialised by the successful sfm_parse call above.
    let mut raw = unsafe { raw.assume_init() };

    let topic_len = raw
        .topic
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(raw.topic.len());
    let topic_bytes: Vec<u8> = raw.topic[..topic_len].iter().map(|&c| c as u8).collect();
    // SAFETY: payload points to a buffer of at least payload_len bytes
    // (payload_cap >= payload_len, or 1 byte when payload_cap == 0).
    let payload = unsafe { std::slice::from_raw_parts(raw.payload, raw.payload_len) }.to_vec();
    let msg = Message {
        topic: String::from_utf8_lossy(&topic_bytes).into_owned(),
        ttl: raw.ttl,
        payload,
        payload_cap: raw.payload_cap,
        acked_slots: (0..raw.acked.len())
            .filter(|&i| raw.acked[i] != 0)
            .collect(),
        records_parsed: raw.records_parsed,
    };
    // SAFETY: raw came from a successful sfm_parse and is freed exactly once.
    unsafe { sfm_free(&mut raw) };
    Ok(msg)
}

/// Run one input through the fuzzing harness. Used by `replay`.
pub fn run_harness(input: &[u8]) {
    // SAFETY: the harness reads at most `input.len()` bytes from `input`.
    unsafe {
        LLVMFuzzerTestOneInput(input.as_ptr(), input.len());
    }
}
