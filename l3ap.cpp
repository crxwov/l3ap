#include "l3ap.hpp"
#include <cstring>

namespace l3ap {
static uint64_t read64(const uint8_t* p) {
    uint64_t n = 0;
    for (unsigned i = 0; i < 8; ++i) n = (n << 8) | p[i];
    return n;
}

static void write64(uint8_t* p, uint64_t n) {
    for (unsigned i = 0; i < 8; ++i) p[7-i] = uint8_t(n >> (8*i));
}

void Session::Path::sample(uint64_t ms) {
    timeouts = 0;
    if (!ms) ms = 1;
    if (ms > 60000) return;
    if (!mean) {
        mean = ms;
        variation = ms / 2;
        return;
    }
    const auto delta = ms > mean ? ms - mean : mean - ms;
    variation = (3 * variation + delta + 2) / 4;
    mean = (7 * mean + ms + 4) / 8;
}

uint64_t Session::Path::timeout() const {
    if (!mean) return 250;
    const auto delay = mean + 4 * variation + 4;
    return delay < 50 ? 50 : delay;
}

bool Session::send(const uint8_t* body, size_t len, uint64_t now, Frame& out) {
    if (!body || !len || len > max_body || next == UINT64_MAX || next-base >= window)
        return false;
    auto& slot = slots[next % window];
    auto& frame = slot.original;
    frame.path = unsigned(next % lanes);
    if (lanes == 2 && paths[frame.path].held(now) && !paths[1-frame.path].held(now))
        frame.path = 1-frame.path;
    frame.size = unsigned(len) + 9;
    frame.data[0] = 1;
    write64(frame.data + 1, next++);
    std::memcpy(frame.data + 9, body, len);
    slot.attempts = 1;
    slot.sent = now;
    slot.wait = paths[frame.path].timeout();
    ++count;
    out = frame;
    return true;
}

void Session::finish(Slot& slot) {
    slot.attempts = 0;
    --count;
    while (base < next && !slots[base % window].attempts) ++base;
}

bool Session::receive(const uint8_t* data, size_t len, unsigned path, uint64_t now) {
    if (!data || len < 10 || len > max_body+9 || path >= lanes) return false;
    const auto seq = read64(data+1);
    if (data[0] == 2) {
        if (len != 17 || seq >= next || seq < base) return false;
        const auto mask = read64(data+9);
        if (!(mask & 1) || (seq < 63 && (mask >> (seq+1)))) return false;
        const auto oldest = seq - base;
        bool sampled = false;
        for (unsigned age = 0; age <= oldest; ++age) {
            if (!(mask & (uint64_t{1} << age))) continue;
            auto& slot = slots[(seq-age) % window];
            if (!slot.attempts) continue;
            // A cross-path receipt or retransmission gives an ambiguous RTT.
            if (!sampled && slot.attempts == 1 && path == slot.original.path && now >= slot.sent) {
                paths[path].sample(now-slot.sent);
                sampled = true;
            }
            finish(slot);
        }
        return false;
    }
    if (data[0] != 1 || seq == UINT64_MAX) return false;
    if (seq > high) {
        auto shift = seq-high;
        seen = shift >= window ? 0 : seen << shift;
        high = seq;
    }
    if (high-seq >= window) return false;
    if (!dirty) ack_time = now;
    if (dirty < 8) ++dirty;
    reply_path = path;
    const auto bit = uint64_t{1} << (high-seq);
    bool fresh = !(seen & bit);
    seen |= bit;
    return fresh;
}

bool Session::poll(uint64_t now, Frame& out) {
    if (dirty && (dirty == 8 || (now >= ack_time && now-ack_time >= 4))) {
        out.path = reply_path;
        out.size = 17;
        out.data[0] = 2;
        write64(out.data+1, high);
        write64(out.data+9, seen);
        dirty = 0;
        return true;
    }
    for (auto i = base; i < next; ++i) {
        auto& slot = slots[i % window];
        if (!slot.attempts || now < slot.sent || now-slot.sent < slot.wait) continue;
        if (slot.attempts == 3) {
            ++losses;
            finish(slot);
            continue;
        }
        if (slot.attempts == 1) {
            auto& path = paths[slot.original.path];
            if (path.timeouts < 3) ++path.timeouts;
            path.held_at = now;
        }
        out = slot.original;
        out.path = (out.path + slot.attempts) % lanes;
        ++slot.attempts;
        slot.sent = now;
        slot.wait *= 2;
        return true;
    }
    return false;
}
}
