#undef NDEBUG
#include <cassert>
#include <cstdio>
#include "l3ap.hpp"
using namespace l3ap;

int main() {
    Session s, r;
    uint8_t bytes[1100]{42};
    Frame f{}, a{};
    assert(!s.send(nullptr, 1, 0, f));
    assert(!s.send(bytes, 1101, 0, f));
    assert(!r.receive(bytes, 8, 0, 0));
    assert(s.send(bytes, 1100, 0, f));
    assert(r.receive(f.data, f.size, f.path, 40));
    assert(!r.receive(f.data, f.size, f.path, 41));
    assert(!r.poll(43,a));
    assert(r.poll(44,a) && a.size==17);
    assert(!s.receive(a.data,a.size,a.path,84));
    assert(!s.pending() && s.rtt(0)==84);
    assert(!s.poll(200,f));
    assert(s.send(bytes,1,200,f));
    assert(s.poll(450,f) && f.path==0);
    assert(s.poll(950,f) && f.path==1);
    assert(!s.poll(3000,f) && s.failed()==1 && !s.pending());
    Session window;
    for (unsigned i=0;i<64;i++) assert(window.send(bytes,1,0,f));
    assert(!window.send(bytes,1,0,f));
    assert(!window.receive(a.data,a.size,0,84));
    assert(window.send(bytes,1,85,f));
    assert(!window.receive(a.data,a.size,0,86) && window.pending()==64);
    // Equal 40 ms paths, two selective receipts, no redundant sends.
    Session source, sink;
    unsigned receipts = 0;
    for (unsigned i = 0; i < 12; ++i) {
        assert(source.send(bytes, 100, 0, f));
        assert(sink.receive(f.data, f.size, f.path, 40));
        if (sink.poll(40,a)) {
            ++receipts;
            source.receive(a.data,a.size,a.path,80);
        }
    }
    assert(sink.poll(44,a));
    source.receive(a.data,a.size,a.path,84);
    assert(++receipts == 2 && !source.pending());
    assert(!source.poll(250,f));
    assert(source.rtt(1) > 0);
    // Loss of ACK, duplicate suppression and ACK regeneration.
    Session client(false), server(false);
    assert(client.send(bytes, 20, 0, f));
    assert(server.receive(f.data,f.size,0,10));
    assert(server.poll(14,a));
    assert(client.poll(250,f) && f.path == 0);
    assert(!server.receive(f.data,f.size,0,260));
    assert(server.poll(264,a));
    client.receive(a.data,a.size,0,274);
    assert(!client.pending() && client.rtt(0)==0);
    // Two losses, out-of-order delivery, then a late duplicate.
    Session left, right;
    Frame first{}, second{};
    assert(left.send(bytes, 1100, 0, first));
    assert(left.send(bytes, 7, 0, second));
    assert(right.receive(second.data,second.size,1,10));
    assert(right.poll(14,a));
    left.receive(a.data,a.size,a.path,24);
    assert(left.pending()==1);
    assert(left.poll(250,f) && f.path==1);
    assert(left.poll(750,f) && f.path==0);
    assert(right.receive(f.data,f.size,0,760));
    assert(!right.receive(first.data,first.size,0,761));
    assert(right.poll(764,a));
    left.receive(a.data,a.size,0,774);
    assert(!left.pending() && !left.failed());
    // An ACK for an unsent number must not clear the sender window.
    Session other;
    assert(other.send(bytes,1,0,f));
    other.receive(a.data,a.size,0,780);
    assert(other.pending()==1);
    // Warm up both RTT estimators and check a retry at the measured timeout.
    Session tx, rx;
    for (unsigned i=0; i<2; ++i) {
        assert(tx.send(bytes,1,100*i,f));
        assert(rx.receive(f.data,f.size,f.path,100*i+40));
        assert(rx.poll(100*i+4+40,a));
        tx.receive(a.data,a.size,a.path,100*i+84);
        assert(tx.rtt(i)==84);
    }
    assert(tx.send(bytes,1,200,f));
    assert(!tx.poll(225,f));
    assert(!tx.poll(455,f));
    assert(tx.poll(456,f));
    Session failover, peer;
    for (unsigned i=0; i<6; ++i) {
        assert(failover.send(bytes,1,0,f));
        if (f.path==0) assert(peer.receive(f.data,f.size,0,10));
    }
    assert(peer.poll(14,a));
    failover.receive(a.data,a.size,0,24);
    for (int i=0; i<3; ++i) assert(failover.poll(250,f) && f.path==0);
    assert(failover.send(bytes,1,251,f) && f.path==0);
    assert(failover.send(bytes,1,251,f) && f.path==0);
    assert(failover.send(bytes,1,1251,f) && f.path==0);
    assert(failover.send(bytes,1,1251,f) && f.path==1);
    std::puts("core OK");
}
