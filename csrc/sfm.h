/*
 * sfm.h - parser for a toy "store-and-forward message" (SFM) frame.
 *
 * Store-and-forward queues are common in edge / intermittently connected
 * networks: a node buffers messages and forwards them when a link is up.
 * This parser is the fuzz target for the BASTION code challenge.
 *
 * Wire format (all multi-byte integers are big-endian):
 *
 *   offset  size  field
 *   0       2     magic         'S' 'F'
 *   2       1     version       must be 1
 *   3       1     record_count  number of records that follow (<= 16)
 *   4       2     payload_cap   bytes the sender says all DATA records need
 *   6       ...   records
 *
 *   record:
 *   0       1     type          see enum sfm_record_type
 *   1       2     length        length of value in bytes
 *   3       len   value
 *
 * Build with -DSFM_HARDENED to get the fixed parser. Without it, the parser
 * contains three deliberate memory-safety bugs (marked "BUG n") that the
 * fuzzer is expected to find.
 */
#ifndef SFM_H
#define SFM_H

#include <stddef.h>
#include <stdint.h>

#define SFM_MAGIC_0 ((uint8_t)'S')
#define SFM_MAGIC_1 ((uint8_t)'F')
#define SFM_VERSION ((uint8_t)1U)
#define SFM_HEADER_LEN ((size_t)6U)
#define SFM_RECORD_HDR_LEN ((size_t)3U)
#define SFM_MAX_RECORDS ((uint8_t)16U)
#define SFM_TOPIC_MAX ((size_t)32U)
#define SFM_ACK_SLOTS ((size_t)8U)

enum sfm_record_type {
    SFM_REC_TOPIC = 0x01, /* UTF-8 topic name, copied into a fixed buffer */
    SFM_REC_DATA = 0x02,  /* opaque payload, appended to the payload buffer */
    SFM_REC_TTL = 0x03,   /* 4-byte hop limit */
    SFM_REC_ACK = 0x04    /* 1-byte index of a queue slot being acknowledged */
};

enum sfm_status {
    SFM_OK = 0,
    SFM_ERR_SHORT = 1,       /* input ended before a complete header/record */
    SFM_ERR_MAGIC = 2,
    SFM_ERR_VERSION = 3,
    SFM_ERR_TOO_MANY = 4,    /* record_count > SFM_MAX_RECORDS */
    SFM_ERR_BAD_RECORD = 5,  /* unknown type or invalid length for the type */
    SFM_ERR_NO_MEMORY = 6,
    SFM_ERR_OVERFLOW = 7     /* a record would overflow a buffer (hardened only) */
};

struct sfm_message {
    char topic[SFM_TOPIC_MAX + 1U]; /* NUL-terminated */
    uint32_t ttl;
    uint8_t *payload;               /* heap buffer of payload_cap bytes */
    size_t payload_cap;
    size_t payload_len;
    uint8_t acked[SFM_ACK_SLOTS];   /* 1 if the slot was acknowledged */
    uint8_t records_parsed;
};

/* Parse buf[0..len) into *out. On SFM_OK the caller must call sfm_free(out). */
enum sfm_status sfm_parse(const uint8_t *buf, size_t len, struct sfm_message *out);

/* Release memory owned by a parsed message. Safe to call on a zeroed message. */
void sfm_free(struct sfm_message *msg);

#endif /* SFM_H */
