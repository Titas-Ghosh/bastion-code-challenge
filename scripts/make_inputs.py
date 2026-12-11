#!/usr/bin/env python3
"""Regenerate the seed corpus (corpus/) and the proof-of-concept inputs
(tests/pocs/) for the SFM parser. Stdlib only.

Frame layout (see csrc/sfm.h):
  'S' 'F' | version=1 | record_count | payload_cap (u16 BE) | records...
  record: type (u8) | length (u16 BE) | value
"""
import struct
from pathlib import Path

TOPIC, DATA, TTL, ACK = 0x01, 0x02, 0x03, 0x04


def record(rtype: int, value: bytes) -> bytes:
    return struct.pack(">BH", rtype, len(value)) + value


def frame(records: list[bytes], payload_cap: int) -> bytes:
    return b"SF" + struct.pack(">BBH", 1, len(records), payload_cap) + b"".join(records)


SEEDS = {
    # A typical sensor message: topic, hop limit, one reading.
    "sensor_reading": frame(
        [record(TOPIC, b"alerts/temp"), record(TTL, struct.pack(">I", 5)), record(DATA, b"21.5C")],
        payload_cap=16,
    ),
    # A queue acknowledgement for slot 3 of topic "q/out".
    "ack": frame([record(TOPIC, b"q/out"), record(ACK, bytes([3]))], payload_cap=0),
    # Two DATA records that exactly fill payload_cap.
    "two_chunks": frame([record(DATA, b"abcd"), record(DATA, b"efgh")], payload_cap=8),
    # Header only.
    "empty": frame([], payload_cap=0),
}

POCS = {
    # BUG 1: 40-byte topic into a 33-byte stack buffer.
    "bug1_topic_stack_overflow": frame([record(TOPIC, b"A" * 40)], payload_cap=0),
    # BUG 2: header promises 4 payload bytes, DATA record carries 16.
    "bug2_data_heap_overflow": frame([record(DATA, b"B" * 16)], payload_cap=4),
    # BUG 3: ACK for slot 8 of an 8-slot table (off by one).
    "bug3_ack_off_by_one": frame([record(TOPIC, b"q"), record(ACK, bytes([8]))], payload_cap=0),
}


def write_all(directory: Path, inputs: dict[str, bytes]) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    for name, data in inputs.items():
        (directory / f"{name}.bin").write_bytes(data)


if __name__ == "__main__":
    root = Path(__file__).resolve().parent.parent
    write_all(root / "corpus", SEEDS)
    write_all(root / "tests" / "pocs", POCS)
    print(f"wrote {len(SEEDS)} seeds and {len(POCS)} PoCs")
