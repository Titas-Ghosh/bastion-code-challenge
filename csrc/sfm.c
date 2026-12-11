/*
 * sfm.c - store-and-forward message parser (fuzz target).
 *
 * Three deliberate bugs are compiled in unless SFM_HARDENED is defined:
 *
 *   BUG 1  stack-buffer-overflow   TOPIC value copied into a fixed stack
 *                                  buffer without checking its length.
 *   BUG 2  heap-buffer-overflow    DATA values appended to a buffer sized from
 *                                  the sender-controlled payload_cap field.
 *   BUG 3  global-buffer-overflow  ACK index checked with '>' instead of '>='
 *                                  (off by one).
 *
 * Each bug is a different ASan error class, so crash triage can tell them
 * apart. The hardened build keeps the same control flow and only adds the
 * missing checks, which makes the diff a good "patch the crash" exercise.
 */
#include "sfm.h"

#include <stdlib.h>
#include <string.h>

/* Acknowledgement table for the node's outgoing queue. File-scope on purpose:
 * it models state that lives outside a single message. Reset per parse. */
static uint8_t ack_table[SFM_ACK_SLOTS];

static uint16_t read_be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8U) | (uint16_t)p[1]);
}

static uint32_t read_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24U) | ((uint32_t)p[1] << 16U) |
           ((uint32_t)p[2] << 8U) | (uint32_t)p[3];
}

static enum sfm_status parse_topic(const uint8_t *value, uint16_t len,
                                   struct sfm_message *out)
{
    /* Copy first, validate after: a common pattern, and a dangerous one. */
    char tmp[SFM_TOPIC_MAX + 1U];
    size_t i;

#ifdef SFM_HARDENED
    if ((size_t)len > SFM_TOPIC_MAX) {
        return SFM_ERR_OVERFLOW;
    }
#endif
    (void)memcpy(tmp, value, len); /* BUG 1: len is not bounded by tmp */
    tmp[len] = '\0';

    for (i = 0U; i < (size_t)len; i++) {
        /* Topics are printable ASCII with no spaces. */
        if ((tmp[i] <= ' ') || (tmp[i] > '~')) {
            return SFM_ERR_BAD_RECORD;
        }
    }
    (void)memcpy(out->topic, tmp, (size_t)len + 1U);
    return SFM_OK;
}

static enum sfm_status parse_data(const uint8_t *value, uint16_t len,
                                  struct sfm_message *out)
{
#ifdef SFM_HARDENED
    if ((size_t)len > (out->payload_cap - out->payload_len)) {
        return SFM_ERR_OVERFLOW;
    }
#endif
    /* BUG 2: trusts payload_cap from the header to be large enough. */
    (void)memcpy(&out->payload[out->payload_len], value, len);
    out->payload_len += (size_t)len;
    return SFM_OK;
}

static enum sfm_status parse_ack(const uint8_t *value, uint16_t len,
                                 const struct sfm_message *out)
{
    uint8_t slot;

    if (len != 1U) {
        return SFM_ERR_BAD_RECORD;
    }
    /* An ACK only makes sense once we know which topic queue it refers to. */
    if (out->topic[0] == '\0') {
        return SFM_ERR_BAD_RECORD;
    }
    slot = value[0];
#ifdef SFM_HARDENED
    if ((size_t)slot >= SFM_ACK_SLOTS) {
        return SFM_ERR_BAD_RECORD;
    }
#else
    if ((size_t)slot > SFM_ACK_SLOTS) { /* BUG 3: should be >= */
        return SFM_ERR_BAD_RECORD;
    }
#endif
    ack_table[slot] = 1U;
    return SFM_OK;
}

enum sfm_status sfm_parse(const uint8_t *buf, size_t len, struct sfm_message *out)
{
    size_t pos = SFM_HEADER_LEN;
    uint8_t record_count;
    uint8_t r;
    enum sfm_status st = SFM_OK;

    if ((buf == NULL) || (out == NULL)) {
        return SFM_ERR_SHORT;
    }
    (void)memset(out, 0, sizeof(*out));
    (void)memset(ack_table, 0, sizeof(ack_table));

    if (len < SFM_HEADER_LEN) {
        return SFM_ERR_SHORT;
    }
    if ((buf[0] != SFM_MAGIC_0) || (buf[1] != SFM_MAGIC_1)) {
        return SFM_ERR_MAGIC;
    }
    if (buf[2] != SFM_VERSION) {
        return SFM_ERR_VERSION;
    }
    record_count = buf[3];
    if (record_count > SFM_MAX_RECORDS) {
        return SFM_ERR_TOO_MANY;
    }

    out->payload_cap = (size_t)read_be16(&buf[4]);
    /* malloc(0) may return NULL; always allocate at least one byte. */
    out->payload = (uint8_t *)malloc((out->payload_cap > 0U) ? out->payload_cap : 1U);
    if (out->payload == NULL) {
        return SFM_ERR_NO_MEMORY;
    }

    for (r = 0U; (r < record_count) && (st == SFM_OK); r++) {
        uint8_t type;
        uint16_t vlen;
        const uint8_t *value;

        if ((len - pos) < SFM_RECORD_HDR_LEN) {
            st = SFM_ERR_SHORT;
            break;
        }
        type = buf[pos];
        vlen = read_be16(&buf[pos + 1U]);
        pos += SFM_RECORD_HDR_LEN;
        if ((len - pos) < (size_t)vlen) {
            st = SFM_ERR_SHORT;
            break;
        }
        value = &buf[pos];
        pos += (size_t)vlen;

        switch (type) {
        case SFM_REC_TOPIC:
            st = parse_topic(value, vlen, out);
            break;
        case SFM_REC_DATA:
            st = parse_data(value, vlen, out);
            break;
        case SFM_REC_TTL:
            if (vlen != 4U) {
                st = SFM_ERR_BAD_RECORD;
            } else {
                out->ttl = read_be32(value);
            }
            break;
        case SFM_REC_ACK:
            st = parse_ack(value, vlen, out);
            break;
        default:
            st = SFM_ERR_BAD_RECORD;
            break;
        }
        if (st == SFM_OK) {
            out->records_parsed++;
        }
    }

    if (st != SFM_OK) {
        sfm_free(out);
        return st;
    }
    (void)memcpy(out->acked, ack_table, sizeof(out->acked));
    return SFM_OK;
}

void sfm_free(struct sfm_message *msg)
{
    if (msg != NULL) {
        free(msg->payload);
        msg->payload = NULL;
        msg->payload_cap = 0U;
        msg->payload_len = 0U;
    }
}
