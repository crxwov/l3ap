#pragma once
#include <cstddef>
#include <cstdint>

namespace l3ap {
constexpr unsigned window = 64, max_body = 1100;
struct Frame {
    uint8_t data[9 + max_body]{};
    unsigned size{}, path{};
};

// One session per authenticated peer. Call from one event loop with monotonic ms.
class Session {
    struct Path {
        uint64_t mean{}, variation{}, held_at{};
        unsigned timeouts{};
        bool held(uint64_t ms) const {
            return timeouts >= 3 && ms >= held_at && ms - held_at < 1000;
        }
        void sample(uint64_t ms);
        uint64_t timeout() const;
    } paths[2]{};
    struct Slot {
        Frame original;
        uint64_t sent{}, wait{};
        unsigned attempts{};
    } slots[window]{};
    uint64_t next{}, base{}, high{}, seen{}, ack_time{}, losses{};
    unsigned count{}, dirty{}, reply_path{}, lanes;
    void finish(Slot& slot);
public:
    explicit Session(bool dual = true) : lanes(dual ? 2 : 1) {}
    bool send(const uint8_t* body, size_t len, uint64_t now, Frame& out);
    // True means deliver the borrowed payload [9, len) once.
    bool receive(const uint8_t* data, size_t len, unsigned path, uint64_t now);
    // Drain until false, even while idle. This also accounts for expired messages.
    bool poll(uint64_t now, Frame& out);
    unsigned pending() const { return count; }
    uint64_t failed() const { return losses; }
    uint64_t rtt(unsigned path) const { return path < lanes ? paths[path].mean : 0; }
};
}
