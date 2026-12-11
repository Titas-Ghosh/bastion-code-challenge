//! Functional tests for the C parser, called in-process through FFI.
//!
//! Everything here is safe to run against both builds: none of these inputs
//! reach a planted bug. Inputs that do are tested in `tests/pocs.rs`, in a
//! child process, because ASan aborts the process that hits them.

use bastion_sfm_fuzz::ffi::{ParseError, parse};

const TOPIC: u8 = 0x01;
const DATA: u8 = 0x02;
const TTL: u8 = 0x03;
const ACK: u8 = 0x04;

fn record(rtype: u8, value: &[u8]) -> Vec<u8> {
    let mut r = vec![rtype];
    r.extend_from_slice(&u16::try_from(value.len()).unwrap().to_be_bytes());
    r.extend_from_slice(value);
    r
}

fn frame(records: &[Vec<u8>], payload_cap: u16) -> Vec<u8> {
    let mut f = b"SF".to_vec();
    f.push(1);
    f.push(u8::try_from(records.len()).unwrap());
    f.extend_from_slice(&payload_cap.to_be_bytes());
    for r in records {
        f.extend_from_slice(r);
    }
    f
}

#[test]
fn seed_corpus_parses() {
    for entry in std::fs::read_dir("corpus").unwrap() {
        let path = entry.unwrap().path();
        let bytes = std::fs::read(&path).unwrap();
        assert!(
            parse(&bytes).is_ok(),
            "seed {} should parse",
            path.display()
        );
    }
}

#[test]
fn full_message_round_trip() {
    let input = frame(
        &[
            record(TOPIC, b"alerts/temp"),
            record(TTL, &5u32.to_be_bytes()),
            record(DATA, b"21.5C"),
            record(ACK, &[7]),
        ],
        16,
    );
    let msg = parse(&input).unwrap();
    assert_eq!(msg.topic, "alerts/temp");
    assert_eq!(msg.ttl, 5);
    assert_eq!(msg.payload, b"21.5C");
    assert_eq!(msg.payload_cap, 16);
    assert_eq!(msg.acked_slots, vec![7]);
    assert_eq!(msg.records_parsed, 4);
}

#[test]
fn data_records_are_concatenated() {
    let input = frame(&[record(DATA, b"abcd"), record(DATA, b"efgh")], 8);
    assert_eq!(parse(&input).unwrap().payload, b"abcdefgh");
}

#[test]
fn longest_valid_topic_is_accepted() {
    let topic = "t".repeat(32);
    let msg = parse(&frame(&[record(TOPIC, topic.as_bytes())], 0)).unwrap();
    assert_eq!(msg.topic, topic);
}

#[test]
fn header_errors() {
    assert_eq!(parse(b""), Err(ParseError::Short));
    assert_eq!(parse(b"SF\x01\x00\x00"), Err(ParseError::Short));
    assert_eq!(parse(b"XF\x01\x00\x00\x00"), Err(ParseError::Magic));
    assert_eq!(parse(b"SF\x02\x00\x00\x00"), Err(ParseError::Version));
    assert_eq!(
        parse(b"SF\x01\x11\x00\x00"),
        Err(ParseError::TooManyRecords)
    );
}

#[test]
fn record_errors() {
    // record_count says 1 but no record follows
    assert_eq!(parse(b"SF\x01\x01\x00\x00"), Err(ParseError::Short));
    // record length runs past the end of the input
    assert_eq!(
        parse(b"SF\x01\x01\x00\x04\x02\x00\x09ab"),
        Err(ParseError::Short)
    );
    // unknown record type
    assert_eq!(
        parse(&frame(&[record(0x7f, b"")], 0)),
        Err(ParseError::BadRecord)
    );
    // TTL must be exactly 4 bytes
    assert_eq!(
        parse(&frame(&[record(TTL, &[0, 1])], 0)),
        Err(ParseError::BadRecord)
    );
    // topics are printable ASCII without spaces
    assert_eq!(
        parse(&frame(&[record(TOPIC, b"a b")], 0)),
        Err(ParseError::BadRecord)
    );
    // ACK needs a topic first, and exactly one byte
    assert_eq!(
        parse(&frame(&[record(ACK, &[1])], 0)),
        Err(ParseError::BadRecord)
    );
    assert_eq!(
        parse(&frame(&[record(TOPIC, b"q"), record(ACK, &[1, 2])], 0)),
        Err(ParseError::BadRecord)
    );
    // an ACK slot far out of range is rejected by both builds
    assert_eq!(
        parse(&frame(&[record(TOPIC, b"q"), record(ACK, &[200])], 0)),
        Err(ParseError::BadRecord)
    );
}

/// Boundary cases that hit the planted bugs in the vulnerable build, so they
/// only run in-process against the hardened one.
#[cfg(feature = "hardened")]
mod hardened {
    use super::*;

    #[test]
    fn topic_one_byte_too_long_is_rejected() {
        let topic = [b't'; 33];
        assert_eq!(
            parse(&frame(&[record(TOPIC, &topic)], 0)),
            Err(ParseError::Overflow)
        );
    }

    #[test]
    fn data_one_byte_over_capacity_is_rejected() {
        let input = frame(&[record(DATA, b"abcd"), record(DATA, b"efghi")], 8);
        assert_eq!(parse(&input), Err(ParseError::Overflow));
    }

    #[test]
    fn last_ack_slot_is_accepted_and_next_is_rejected() {
        let ok = frame(&[record(TOPIC, b"q"), record(ACK, &[7])], 0);
        assert_eq!(parse(&ok).unwrap().acked_slots, vec![7]);
        let bad = frame(&[record(TOPIC, b"q"), record(ACK, &[8])], 0);
        assert_eq!(parse(&bad), Err(ParseError::BadRecord));
    }
}
