#include "l3ap.h"
#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <time.h>

int main(void) {
    l3_rx rx = {0};
    l3_tx tx = {0};
    unsigned char frame[1108], body[1100] = {1};
    assert(!l3_encode(frame, 8, 0, body, 1));
    assert(!l3_encode(frame, sizeof frame, 0, body, 1101));
    assert(l3_encode(frame, sizeof frame, 64, body, 1100) == 1108);
    assert(frame[7] == 64 && frame[8] == 1);
    assert(l3_accept(&rx, frame, 8) == -1);
    assert(l3_accept(&rx, frame, 1108) == 1);
    assert(l3_accept(&rx, frame, 1108) == 0);
    frame[7] = 1;
    assert(l3_accept(&rx, frame, 9) == 1);
    frame[7] = 0;
    assert(l3_accept(&rx, frame, 9) == -1);
    assert(l3_encode(frame, sizeof frame, UINT64_MAX, body, 1) == 9);
    assert(l3_accept(&rx, frame, 9) == 1);
    assert(l3_sent(&tx, 7, 100) == 1);
    assert(l3_retry(&tx, 7, 124) == -1);
    assert(l3_retry(&tx, 7, 125) == 0);
    assert(l3_retry(&tx, 7, 130) == -1);
    for (uint64_t i=8; i<=71; ++i) assert(l3_sent(&tx, i, 140) == (int)(i&1));
    assert(!l3_ack(&tx, 7));
    assert(l3_ack(&tx, 71));
    assert(l3_retry(&tx, 71, 170) == -1);
    assert(l3_sent(&tx, 70, 180) == -1);
    rx = (l3_rx){0};
    unsigned long delivered = 0;
    clock_t start = clock();
    for (unsigned long i=0; i<5000000; ++i) {
        size_t n=l3_encode(frame, sizeof frame, i, body, 100);
        delivered += l3_accept(&rx, frame, n) == 1;
    }
    assert(delivered == 5000000);
    printf("%lu messages, %.2f ns/message (encode + receive, no QUIC)\n",
           delivered, 1e9*(double)(clock()-start)/CLOCKS_PER_SEC/delivered);
}
