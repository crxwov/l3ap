// Private ABI for the local QUIC integration test.
#include "l3ap.hpp"
#include <new>
using namespace l3ap;
#ifdef _WIN32
#define EXPORT extern "C" __declspec(dllexport)
#else
#define EXPORT extern "C"
#endif

EXPORT Session* create_session(int dual) { return new(std::nothrow) Session(dual != 0); }
EXPORT void close_session(Session* s) { delete s; }
EXPORT int send_message(Session* s, const uint8_t* b, size_t n, uint64_t t, Frame* f) {
    return s->send(b, n, t, *f);
}
EXPORT int receive_message(Session* s, const uint8_t* b, size_t n, unsigned p, uint64_t t) {
    return s->receive(b, n, p, t);
}
EXPORT int next_frame(Session* s, uint64_t t, Frame* f) { return s->poll(t, *f); }
EXPORT unsigned outstanding(Session* s) { return s->pending(); }
EXPORT uint64_t failures(Session* s) { return s->failed(); }
