#include "l3ap.h"
#include <string.h>

size_t l3_encode(uint8_t *dst, size_t cap, uint64_t seq, const uint8_t *src, size_t len) {
    if (!dst || !src || !len || len > 1100 || cap < len + 8) return 0;
    memmove(dst + 8, src, len);
    for (unsigned i = 0; i < 8; ++i)
        dst[i] = (uint8_t)(seq >> (56 - 8 * i));
    return len + 8;
}

int l3_accept(l3_rx *rx, const uint8_t *frame, size_t len) {
    if (!rx || !frame || len < 9 || len > 1108) return -1;
    uint64_t seq = 0;
    for (unsigned i = 0; i < 8; ++i) seq = seq << 8 | frame[i];
    if (seq > rx->high) {
        uint64_t delta = seq - rx->high;
        rx->seen = delta >= 64 ? 0 : rx->seen << delta;
        rx->high = seq;
    }
    uint64_t age = rx->high - seq;
    if (age >= 64) return -1;
    uint64_t bit = UINT64_C(1) << age;
    if (rx->seen & bit) return 0;
    rx->seen |= bit;
    return 1;
}

static uint64_t slot(uint64_t seq) {
    return UINT64_C(1) << (seq & 63);
}

static int active(const l3_tx *tx, uint64_t seq) {
    return tx && seq < tx->next && tx->next - seq <= 64 && (tx->pending & slot(seq));
}

int l3_sent(l3_tx *tx, uint64_t seq, uint64_t ms) {
    if (!tx || (tx->next && seq != tx->next) || seq == UINT64_MAX) return -1;
    tx->next = seq + 1;
    tx->sent_ms[seq & 63] = ms;
    tx->pending |= slot(seq);
    tx->retried &= ~slot(seq);
    return (int)(seq & 1);
}

int l3_retry(l3_tx *tx, uint64_t seq, uint64_t ms) {
    if (!active(tx, seq) || (tx->retried & slot(seq))) return -1;
    uint64_t sent = tx->sent_ms[seq & 63];
    if (ms < sent || ms - sent < 25) return -1;
    tx->retried |= slot(seq);
    return 1 - (int)(seq & 1);
}

int l3_ack(l3_tx *tx, uint64_t seq) {
    if (!active(tx, seq)) return 0;
    tx->pending &= ~slot(seq);
    return 1;
}
