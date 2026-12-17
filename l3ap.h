#ifndef L3AP_H
#define L3AP_H
#include <stdint.h>
#include <stddef.h>

#if defined(_WIN32) && defined(L3_SHARED)
#define L3_API __declspec(dllexport)
#else
#define L3_API
#endif

/* Zero initialize per session. Sequence numbers start at zero and never wrap. */
typedef struct { uint64_t high, seen; } l3_rx;
typedef struct { uint64_t next, pending, retried, sent_ms[64]; } l3_tx;

L3_API size_t l3_encode(uint8_t *dst, size_t cap, uint64_t seq, const uint8_t *src, size_t len);
/* 1 = deliver and acknowledge, 0 = acknowledge only, -1 = discard. */
L3_API int l3_accept(l3_rx *rx, const uint8_t *frame, size_t len);
/* Return lane 0 or 1, or -1 if invalid or no retry is due. */
L3_API int l3_sent(l3_tx *tx, uint64_t seq, uint64_t ms);
L3_API int l3_retry(l3_tx *tx, uint64_t seq, uint64_t ms);
L3_API int l3_ack(l3_tx *tx, uint64_t seq);
#endif
