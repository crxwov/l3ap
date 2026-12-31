#include "l3ap.hpp"
#include <algorithm>
#include <cstring>

namespace l3ap {
namespace {

uint16_t read_be16(const uint8_t* p) { return uint16_t((uint16_t(p[0]) << 8) | p[1]); }
void write_be16(uint8_t* p, uint16_t v) { p[0] = uint8_t(v >> 8); p[1] = uint8_t(v); }

uint32_t read_be32(const uint8_t* p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}
void write_be32(uint8_t* p, uint32_t v) {
    p[0] = uint8_t(v >> 24);
    p[1] = uint8_t(v >> 16);
    p[2] = uint8_t(v >> 8);
    p[3] = uint8_t(v);
}

uint64_t read_be64(const uint8_t* p) {
    uint64_t v = 0;
    for (unsigned i = 0; i < 8; ++i) v = (v << 8) | p[i];
    return v;
}
void write_be64(uint8_t* p, uint64_t v) {
    for (unsigned i = 0; i < 8; ++i) p[7 - i] = uint8_t(v >> (8 * i));
}

// RFC 1624 incremental checksum update for a 16-bit aligned word change.
uint16_t cksum_update16(uint16_t old_sum, uint16_t old_val, uint16_t new_val) {
    uint32_t sum = (~uint32_t(old_sum) & 0xffffu) + (~uint32_t(old_val) & 0xffffu) + uint32_t(new_val);
    sum = (sum & 0xffffu) + (sum >> 16);
    sum = (sum & 0xffffu) + (sum >> 16);
    return uint16_t(~sum & 0xffffu);
}

constexpr unsigned kBuckets[] = {128, 256, 512, 1024, max_frame};
constexpr unsigned kCtrlAckBatch = 8;
constexpr uint64_t kAckDelayMs = 4;
constexpr uint8_t kResumeFlagFin = 1u;
constexpr uint8_t kResumeFlagReplay = 2u;
constexpr uint64_t kDupAckMinGapMs = 50;

unsigned bucket_for(unsigned size) {
    for (unsigned b : kBuckets) {
        if (size <= b) return b;
    }
    return size;
}

}  // namespace

bool clamp_tcp_mss(uint8_t* ip, size_t len, uint16_t path_mtu) {
    if (!ip || len < 40 || path_mtu < 80) return false;
    uint8_t ver = ip[0] >> 4;
    size_t ip_hdr = 0;
    if (ver == 4) {
        ip_hdr = size_t(ip[0] & 0x0f) * 4;
        if (ip_hdr < 20 || len < ip_hdr + 20) return false;
        if (ip[9] != 6) return false;  // TCP
        uint16_t frag = read_be16(ip + 6);
        if (frag & 0x1fffu) return false;  // non-initial IPv4 fragment
    } else if (ver == 6) {
        ip_hdr = 40;
        if (len < ip_hdr + 20) return false;
        if (ip[6] != 6) return false;  // TCP directly after base header
    } else {
        return false;
    }
    if (path_mtu <= ip_hdr + 20) return false;
    uint16_t max_mss = uint16_t(path_mtu - ip_hdr - 20);
    uint8_t* tcp = ip + ip_hdr;
    size_t tcp_hdr = size_t((tcp[12] >> 4) & 0x0f) * 4;
    if (tcp_hdr < 20 || ip_hdr + tcp_hdr > len) return false;
    if (!(tcp[13] & 0x02u)) return false;  // SYN only

    size_t opt = 20;
    while (opt < tcp_hdr) {
        uint8_t kind = tcp[opt];
        if (kind == 0) break;  // EOL
        if (kind == 1) {
            ++opt;  // NOP
            continue;
        }
        if (opt + 1 >= tcp_hdr) break;
        uint8_t olen = tcp[opt + 1];
        if (olen < 2 || opt + olen > tcp_hdr) break;
        if (kind == 2 && olen == 4) {
            uint16_t cur = read_be16(tcp + opt + 2);
            if (cur <= max_mss) return false;
            uint16_t old_ck = read_be16(tcp + 16);
            // An odd offset splits the MSS bytes across checksum words.
            uint16_t old_word = cur;
            uint16_t new_word = max_mss;
            if (opt & 1u) {
                old_word = uint16_t((cur >> 8) | (cur << 8));
                new_word = uint16_t((max_mss >> 8) | (max_mss << 8));
            }
            uint16_t new_ck = cksum_update16(old_ck, old_word, new_word);
            write_be16(tcp + opt + 2, max_mss);
            write_be16(tcp + 16, new_ck);
            return true;
        }
        opt += olen;
    }
    return false;
}

uint64_t Session::Lane::rto() const {
    if (!srtt_ms) return 250;
    uint64_t d = srtt_ms + 4 * rttvar_ms + 4;
    return d < 50 ? 50 : d;
}

uint64_t Session::Lane::stall_timeout() const {
    uint64_t base = srtt_ms ? srtt_ms * 4 : 1200;
    return base < 1200 ? 1200 : (base > 5000 ? 5000 : base);
}

void Session::Lane::sample_rtt(uint64_t ms) {
    timeout_rounds = 0;
    if (!ms) ms = 1;
    if (ms > 60000) return;
    if (!srtt_ms) {
        srtt_ms = ms;
        rttvar_ms = ms / 2;
        return;
    }
    uint64_t delta = ms > srtt_ms ? ms - srtt_ms : srtt_ms - ms;
    rttvar_ms = (3 * rttvar_ms + delta + 2) / 4;
    srtt_ms = (7 * srtt_ms + ms + 4) / 8;
}

Session::Session() : ctrl_slots_(window), tx_queue_(32) {
    lanes_[0].kind = LaneKind::H3Udp;
    lanes_[1].kind = LaneKind::H2Tcp;
    lanes_[2].kind = LaneKind::H3Udp;
    lanes_[3].kind = LaneKind::H2Tcp;
}

void Session::init_auth(const uint8_t psk[psk_len], const uint8_t session_id[session_id_len],
                        bool is_server) {
    std::memcpy(psk_.data(), psk, psk_len);
    std::memcpy(sid_.data(), session_id, session_id_len);
    has_auth_ = true;
    is_server_ = is_server;
}

bool Session::register_lane(unsigned lane, LaneKind kind, uint32_t epoch, uint64_t now) {
    if (!has_auth_ || lane >= max_lanes) return false;
    auto& l = lanes_[lane];
    if (l.bound && epoch <= l.epoch) return false;
    l.kind = kind;
    l.bound = true;
    l.connected = true;
    l.handshake_ok = true;
    l.state = LaneState::Healthy;
    l.epoch = epoch;
    l.last_rx_ms = now;
    l.last_tx_ms = now;
    l.timeout_rounds = 0;
    l.hold_backoff_ms = 1000;
    l.hold_until_ms = 0;
    if (!lanes_[active_lane_].usable(now)) active_lane_ = lane;
    return true;
}

void Session::apply_padding(Frame& f, unsigned min_len) const {
    if (shaping_ == ShapingMode::Off && min_len <= f.size) return;
    unsigned target = shaping_ == ShapingMode::Off ? min_len : bucket_for(std::max(f.size, min_len));
    if (target > max_frame) target = max_frame;
    if (target > f.size) {
        std::memset(f.data + f.size, 0, target - f.size);
        f.size = target;
    }
}

bool Session::enqueue_tx(const Frame& f) {
    if (tx_count_ >= tx_queue_.size()) return false;
    tx_queue_[(tx_head_ + tx_count_) % tx_queue_.size()] = f;
    ++tx_count_;
    return true;
}

bool Session::pop_tx(Frame& out) {
    if (!tx_count_) return false;
    out = tx_queue_[tx_head_];
    tx_head_ = (tx_head_ + 1) % tx_queue_.size();
    --tx_count_;
    return true;
}

void Session::finish_ctrl(CtrlSlot& slot) {
    slot.attempts = 0;
    while (ctrl_base_ < ctrl_next_ && !ctrl_slots_[ctrl_base_ % window].attempts) ++ctrl_base_;
}

unsigned Session::inflight_ctrl() const {
    unsigned n = 0;
    for (auto i = ctrl_base_; i < ctrl_next_; ++i) {
        if (ctrl_slots_[i % window].attempts) ++n;
    }
    return n;
}

bool Session::queue_control(const uint8_t* payload, size_t len, uint64_t now, bool dup_all,
                            Frame* direct_out) {
    if (!payload || !len || len > max_chunk || ctrl_next_ == UINT64_MAX ||
        ctrl_next_ - ctrl_base_ >= window) {
        return false;
    }
    unsigned lane = active_lane_;
    if (!lanes_[lane].bound) {
        for (unsigned i = 0; i < max_lanes; ++i) {
            if (lanes_[i].bound) { lane = i; break; }
        }
    }
    auto& slot = ctrl_slots_[ctrl_next_ % window];
    auto& f = slot.original;
    f = {};
    f.path = lane;
    f.duplicate_all_healthy = dup_all;
    f.data[0] = static_cast<uint8_t>(FrameType::Control);
    write_be64(f.data + 1, ctrl_next_++);
    write_be16(f.data + 9, uint16_t(len));
    std::memcpy(f.data + 11, payload, len);
    f.size = unsigned(11 + len);
    apply_padding(f, 0);
    slot.attempts = 1;
    slot.sent = now;
    slot.wait = lanes_[lane].rto();
    if (dup_all) ++dup_ctrl_sent_;
    lanes_[lane].bytes_tx += f.size;
    lanes_[lane].last_tx_ms = now;
    wire_bytes_tx_ += f.size;
    if (direct_out) {
        *direct_out = f;
        return true;
    }
    return enqueue_tx(f);
}

bool Session::start_path_bind(unsigned lane, uint32_t epoch, uint64_t now, Frame& out) {
    if (!has_auth_ || lane >= max_lanes) return false;
    auto& l = lanes_[lane];
    if (l.bound && epoch <= l.epoch) return false;
    l.bound = true;
    l.connected = true;
    l.epoch = epoch;
    l.handshake_ok = false;
    l.state = LaneState::HandshakePending;
    l.last_tx_ms = now;

    uint8_t msg[22]{};
    msg[0] = static_cast<uint8_t>(CtrlType::PathBind);
    msg[1] = uint8_t(lane);
    write_be32(msg + 2, epoch);
    derive_bind_proof(psk_.data(), sid_.data(), uint8_t(lane), epoch, msg + 6);
    bool ok = queue_control(msg, sizeof(msg), now, false, &out);
    if (ok) out.path = lane;
    return ok;
}

bool Session::start_bulk_probe(unsigned lane, uint32_t total_bytes, uint64_t now, Frame& out) {
    if (!has_auth_ || lane >= max_lanes || !lanes_[lane].bound) return false;
    uint32_t target = total_bytes < bulk_probe_min ? bulk_probe_min : total_bytes;
    auto& l = lanes_[lane];
    l.probe_active = true;
    l.probe_expected = target;
    l.probe_rx = 0;
    l.probe_rx_mask = 0;
    l.probe_id++;
    if (!l.probe_id) l.probe_id = 1;
    l.last_rx_ms = now;
    l.last_tx_ms = now;

    uint8_t msg[10]{};
    msg[0] = static_cast<uint8_t>(CtrlType::BulkProbeReq);
    msg[1] = uint8_t(lane);
    write_be32(msg + 2, l.probe_id);
    write_be32(msg + 6, target);
    bool ok = queue_control(msg, sizeof(msg), now, false, &out);
    if (ok) out.path = lane;
    return ok;
}

void Session::update_carrier(unsigned lane, const CarrierFeedback& fb) {
    if (lane >= max_lanes) return;
    auto& l = lanes_[lane];
    l.connected = fb.connected;
    l.cwnd_bytes = fb.cwnd_bytes;
    l.bytes_in_flight = fb.bytes_in_flight;
    l.pacing_bps = fb.pacing_bps;
    l.mtu = fb.mtu ? std::min<uint16_t>(fb.mtu, max_chunk) : uint16_t(max_chunk);
    if (fb.srtt_ms) {
        l.srtt_ms = fb.srtt_ms;
        l.rttvar_ms = fb.rttvar_ms ? fb.rttvar_ms : fb.srtt_ms / 2;
    }
}

bool Session::can_send_bytes(unsigned lane, unsigned bytes) const {
    if (lane >= max_lanes) return false;
    const auto& l = lanes_[lane];
    if (!l.bound || !l.connected) return false;
    if (l.cwnd_bytes == 0) return true;
    return uint64_t(l.bytes_in_flight) + uint64_t(bytes) <= uint64_t(l.cwnd_bytes);
}

int Session::find_stream(uint32_t id, bool create) {
    int free_idx = -1;
    for (unsigned i = 0; i < max_streams; ++i) {
        if (streams_[i].active && streams_[i].id == id) return int(i);
        if (!streams_[i].active && free_idx < 0) free_idx = int(i);
    }
    if (!create || free_idx < 0) return -1;
    auto& st = streams_[free_idx];
    st = {};
    st.active = true;
    st.id = id;
    return free_idx;
}

void Session::store_stream_replay(StreamState& st, const uint8_t* data, size_t len) {
    if (!len) return;
    if (len >= stream_replay_cap) {
        st.replay.assign(data + (len - stream_replay_cap), data + len);
        st.replay_base = st.tx_next - stream_replay_cap;
        st.replay_len = st.replay.size();
        return;
    }
    uint64_t end = st.tx_next;
    uint64_t start = end - len;
    if (start > st.replay_base + st.replay.size()) {
        st.replay_base = start;
        st.replay.clear();
    }
    if (st.replay.size() + len > stream_replay_cap) {
        size_t drop = (st.replay.size() + len) - stream_replay_cap;
        st.replay.erase(st.replay.begin(), st.replay.begin() + ptrdiff_t(drop));
        st.replay_base += drop;
    }
    st.replay.insert(st.replay.end(), data, data + len);
    st.replay_len = st.replay.size();
}

void Session::schedule_stream_replay() {
    for (auto& st : streams_) {
        if (!st.active) continue;
        uint64_t from = std::max(st.tx_acked, st.replay_base);
        if (from < st.tx_next || st.tx_fin_pending) {
            st.replay_pending = true;
            st.replay_cursor = from;
        }
    }
}

bool Session::open_stream(uint32_t stream_id, uint64_t now, Frame& out) {
    if (!lanes_[active_lane_].usable(now)) {
        unsigned alt = active_lane_;
        if (!choose_reserve_lane(active_lane_, now, alt)) return false;
        active_lane_ = alt;
    }
    if (find_stream(stream_id, false) < 0 && is_tombstoned(stream_id, now)) return false;
    int idx = find_stream(stream_id, true);
    if (idx < 0) return false;
    out = {};
    out.path = active_lane_;
    out.data[0] = static_cast<uint8_t>(FrameType::StreamData);
    write_be32(out.data + 1, stream_id);
    write_be64(out.data + 5, 0);
    out.data[13] = static_cast<uint8_t>(StreamFlag::Open);
    write_be16(out.data + 14, 0);
    out.size = 16;
    apply_padding(out, 0);
    lanes_[active_lane_].bytes_tx += out.size;
    lanes_[active_lane_].last_tx_ms = now;
    wire_bytes_tx_ += out.size;
    return true;
}

bool Session::send_stream(uint32_t stream_id, const uint8_t* data, size_t len, uint8_t flags,
                          uint64_t now, Frame& out) {
    if (len > max_chunk || (len && !data)) return false;
    if (!lanes_[active_lane_].usable(now)) {
        unsigned alt = active_lane_;
        if (!choose_reserve_lane(active_lane_, now, alt)) return false;
        active_lane_ = alt;
    }
    unsigned lane = active_lane_;
    unsigned frame_len = unsigned(16 + len);
    if (!can_send_bytes(lane, frame_len)) return false;
    if (find_stream(stream_id, false) < 0 && is_tombstoned(stream_id, now)) return false;
    int idx = find_stream(stream_id, true);
    if (idx < 0) return false;
    auto& st = streams_[idx];
    // Prevent silently overrunning the 64 KB replay buffer when more than 64 KB is unacked.
    if (st.tx_next - st.tx_acked + len > stream_replay_cap) return false;
    uint64_t off = st.tx_next;
    out = {};
    out.path = lane;
    out.data[0] = static_cast<uint8_t>(FrameType::StreamData);
    write_be32(out.data + 1, stream_id);
    write_be64(out.data + 5, off);
    out.data[13] = flags;
    write_be16(out.data + 14, uint16_t(len));
    if (len) std::memcpy(out.data + 16, data, len);
    out.size = frame_len;
    apply_padding(out, 0);
    st.tx_next += len;
    st.last_tx_ms = now;
    if (len) store_stream_replay(st, data, len);
    if (flags & static_cast<uint8_t>(StreamFlag::Fin)) {
        st.tx_fin_pending = 1;
        st.tx_fin_sent = true;
    }
    if (flags & static_cast<uint8_t>(StreamFlag::Reset)) {
        close_stream(st, now);
    }
    lanes_[lane].bytes_tx += out.size;
    lanes_[lane].last_tx_ms = now;
    data_bytes_tx_ += len;
    wire_bytes_tx_ += out.size;
    return true;
}

bool Session::send_stream_resume(uint32_t stream_id, uint64_t now, Frame& out) {
    int idx = find_stream(stream_id, false);
    if (idx < 0) return false;
    auto& st = streams_[idx];
    uint8_t msg[18]{};
    msg[0] = static_cast<uint8_t>(CtrlType::StreamResume);
    write_be32(msg + 1, stream_id);
    write_be64(msg + 5, st.rx_next);
    write_be32(msg + 13, lanes_[active_lane_].epoch);
    msg[17] = uint8_t((st.rx_fin_seen ? kResumeFlagFin : 0u) | kResumeFlagReplay);
    bool ok = queue_control(msg, sizeof(msg), now, true, &out);
    if (ok) {
        st.rx_acked_sent = st.rx_next;
        st.rx_fin_acked_sent = st.rx_fin_seen;
        st.rx_ack_dirty = false;
        st.rx_ack_due_ms = 0;
        maybe_release_stream(st, now);
    }
    return ok;
}

bool Session::send_udp(uint32_t flow_id, const uint8_t* data, size_t len, uint64_t now, Frame& out) {
    if (!data || !len || len > max_chunk) return false;
    unsigned lane = active_lane_;
    if (!lanes_[lane].usable(now)) {
        if (!choose_reserve_lane(lane, now, lane)) return false;
        active_lane_ = lane;
    }
    unsigned frame_len = unsigned(7 + len);
    if (!can_send_bytes(lane, frame_len)) return false;
    out = {};
    out.path = lane;
    out.data[0] = static_cast<uint8_t>(FrameType::UdpDatagram);
    write_be32(out.data + 1, flow_id);
    write_be16(out.data + 5, uint16_t(len));
    std::memcpy(out.data + 7, data, len);
    out.size = frame_len;
    apply_padding(out, 0);
    lanes_[lane].bytes_tx += out.size;
    lanes_[lane].last_tx_ms = now;
    data_bytes_tx_ += len;
    wire_bytes_tx_ += out.size;
    return true;
}

unsigned Session::send_ip(const uint8_t* ip_packet, size_t len, uint64_t now, Frame out_frames[2]) {
    if (!ip_packet || !len || len > max_ip_packet) return 0;
    unsigned lane = active_lane_;
    if (!lanes_[lane].usable(now)) {
        if (!choose_reserve_lane(lane, now, lane)) return 0;
        active_lane_ = lane;
    }
    uint8_t clamped[max_ip_packet]{};
    std::memcpy(clamped, ip_packet, len);
    uint16_t mtu = lanes_[lane].mtu ? lanes_[lane].mtu : uint16_t(max_chunk);
    clamp_tcp_mss(clamped, len, mtu);

    if (len <= mtu) {
        Frame f{};
        f.path = lane;
        if (shaping_ == ShapingMode::Off) {
            f.data[0] = static_cast<uint8_t>(FrameType::IpWhole);
            std::memcpy(f.data + 1, clamped, len);
            f.size = unsigned(1 + len);
        } else {
            f.data[0] = static_cast<uint8_t>(FrameType::IpPadded);
            write_be16(f.data + 1, uint16_t(len));
            std::memcpy(f.data + 3, clamped, len);
            f.size = unsigned(3 + len);
            apply_padding(f, 0);
        }
        if (!can_send_bytes(lane, f.size)) return 0;
        out_frames[0] = f;
        lanes_[lane].bytes_tx += f.size;
        lanes_[lane].last_tx_ms = now;
        data_bytes_tx_ += len;
        wire_bytes_tx_ += f.size;
        return 1;
    }

    size_t first_len = std::min<size_t>(mtu, len);
    size_t second_len = len - first_len;
    if (second_len > mtu) return 0;  // mtu too small for 2-fragment max_ip_packet
    if (!can_send_bytes(lane, unsigned(first_len + second_len + 18))) return 0;
    uint32_t mid = next_msg_id_++;
    if (!next_msg_id_) next_msg_id_ = 1;
    const size_t parts[2] = {first_len, second_len};
    const size_t offs[2] = {0, first_len};
    for (unsigned i = 0; i < 2; ++i) {
        Frame f{};
        f.path = lane;
        f.data[0] = static_cast<uint8_t>(FrameType::IpFrag);
        write_be32(f.data + 1, mid);
        f.data[5] = uint8_t(i);
        f.data[6] = 2;
        write_be16(f.data + 7, uint16_t(parts[i]));
        std::memcpy(f.data + 9, clamped + offs[i], parts[i]);
        f.size = unsigned(9 + parts[i]);
        apply_padding(f, 0);
        out_frames[i] = f;
        lanes_[lane].bytes_tx += f.size;
        wire_bytes_tx_ += f.size;
    }
    lanes_[lane].last_tx_ms = now;
    data_bytes_tx_ += len;
    return 2;
}

bool Session::send_chaff(unsigned target_bytes, uint64_t now, Frame& out) {
    if (shaping_ == ShapingMode::Off || !lanes_[active_lane_].usable(now)) return false;
    unsigned total = std::clamp(target_bytes, 3u, max_frame);
    out = {};
    out.path = active_lane_;
    out.data[0] = static_cast<uint8_t>(FrameType::Chaff);
    write_be16(out.data + 1, uint16_t(total - 3));
    out.size = total;
    lanes_[active_lane_].bytes_tx += out.size;
    lanes_[active_lane_].last_tx_ms = now;
    wire_bytes_tx_ += out.size;
    return true;
}

bool Session::choose_reserve_lane(unsigned avoid, uint64_t now, unsigned& out_lane) const {
    // Prefer healthy bulk-verified lane, then any usable lane; sticky order keeps paths calm.
    int best = -1;
    for (unsigned pass = 0; pass < 2 && best < 0; ++pass) {
        for (unsigned i = 0; i < max_lanes; ++i) {
            if (i == avoid || !lanes_[i].usable(now)) continue;
            if (pass == 0 && !lanes_[i].bulk_32k_ok) continue;
            best = int(i);
            break;
        }
    }
    if (best < 0) return false;
    out_lane = unsigned(best);
    return true;
}

bool Session::migrate_to(unsigned new_lane, MigrateReason reason, uint64_t now) {
    if (new_lane >= max_lanes || !lanes_[new_lane].bound || new_lane == active_lane_) return false;
    active_lane_ = new_lane;
    ++migrations_;
    uint8_t msg[7]{static_cast<uint8_t>(CtrlType::Migrate), uint8_t(new_lane),
                   static_cast<uint8_t>(reason), 0, 0, 0, 0};
    write_be32(msg + 3, lanes_[new_lane].epoch);
    queue_control(msg, sizeof(msg), now, true);
    schedule_stream_replay();
    return true;
}

bool Session::force_migrate(unsigned new_lane, MigrateReason reason, uint64_t now) {
    return migrate_to(new_lane, reason, now);
}

void Session::record_timeout_round(unsigned lane, uint64_t now) {
    auto& l = lanes_[lane];
    uint64_t gap = l.srtt_ms ? std::max<uint64_t>(50, l.srtt_ms / 2) : 50;
    if (l.timeout_rounds && now < l.last_timeout_round_ms + gap) return;  // same burst round
    l.last_timeout_round_ms = now;
    if (l.timeout_rounds < 3) ++l.timeout_rounds;
    if (l.timeout_rounds >= 3) {
        l.state = LaneState::Held;
        l.hold_until_ms = now + l.hold_backoff_ms;
        l.hold_backoff_ms = std::min<uint64_t>(l.hold_backoff_ms * 2, 16000);
        unsigned alt = lane;
        if (lane == active_lane_ && choose_reserve_lane(lane, now, alt)) {
            migrate_to(alt, l.handshake_ok ? MigrateReason::Degraded : MigrateReason::HandshakeFail, now);
        }
    }
}

Frame Session::build_stream_ack(uint32_t sid, uint64_t rx_next, bool fin_acked, unsigned lane) const {
    Frame f{};
    f.path = lane;
    f.data[0] = static_cast<uint8_t>(FrameType::StreamAck);
    write_be32(f.data + 1, sid);
    write_be64(f.data + 5, rx_next);
    f.data[13] = fin_acked ? kResumeFlagFin : 0u;
    f.size = 14;
    apply_padding(f, 0);
    return f;
}

void Session::handle_stream_ack(uint32_t sid, uint64_t acked, bool fin_acked, bool need_replay,
                                uint64_t now) {
    int idx = find_stream(sid, false);
    if (idx < 0) return;
    auto& st = streams_[idx];
    bool progress = false;
    if (acked > st.tx_acked && acked <= st.tx_next) {
        st.tx_acked = acked;
        progress = true;
        if (acked > st.replay_base) {
            size_t trim = size_t(std::min<uint64_t>(acked - st.replay_base, st.replay.size()));
            if (trim) st.replay.erase(st.replay.begin(), st.replay.begin() + ptrdiff_t(trim));
            st.replay_base = acked;
            st.replay_len = st.replay.size();
        }
    }
    if (st.tx_acked == st.tx_next && (!st.tx_fin_sent || fin_acked)) {
        if (st.tx_fin_pending) progress = true;
        st.tx_fin_pending = 0;
        st.replay_pending = false;
    } else if (need_replay) {
        // shortcut: Go-back-N stream replay; native h3/h2 STREAM handles bulk recovery in production.
        st.replay_pending = true;
        st.replay_cursor = std::max(st.tx_acked, st.replay_base);
    }
    if (progress) {
        st.tail_wait_ms = 0;
        st.tail_retries = 0;
        st.last_tx_ms = now;
    }
    maybe_release_stream(st, now);
}

bool Session::is_tombstoned(uint32_t id, uint64_t now) const {
    if (uint64_t(id) < tombstone_watermark_) return true;
    for (const auto& t : tombstones_) {
        if (t.used && t.id == id && now < t.expires_ms) return true;
    }
    return false;
}

void Session::advance_tombstone_watermark() {
    uint32_t min_active = UINT32_MAX;
    for (const auto& st : streams_) {
        if (st.active && st.id < min_active) min_active = st.id;
    }
    if (min_active == UINT32_MAX) {
        uint64_t next = uint64_t(max_tombstoned_id_) + 1;
        if (next > tombstone_watermark_) tombstone_watermark_ = next;
        return;
    }
    if (min_active == 0) return;
    uint32_t limit = min_active - 1;
    uint32_t best = 0;
    bool have_best = false;
    if (max_tombstoned_id_ <= limit) {
        best = max_tombstoned_id_;
        have_best = true;
    }
    for (const auto& t : tombstones_) {
        if (t.used && t.id <= limit && (!have_best || t.id > best)) {
            best = t.id;
            have_best = true;
        }
    }
    if (have_best) {
        uint64_t next = uint64_t(best) + 1;
        if (next > tombstone_watermark_) tombstone_watermark_ = next;
    }
}

void Session::record_tombstone(uint32_t id, uint64_t rx_next, bool fin_acked, uint64_t now) {
    if (tombstones_.empty()) tombstones_.resize(tombstone_cap);
    Tombstone* slot = nullptr;
    for (auto& t : tombstones_) {
        if (t.used && t.id == id) { slot = &t; break; }
    }
    if (!slot) {
        slot = &tombstones_[tombstone_cursor_ % tombstone_cap];
        tombstone_cursor_ = (tombstone_cursor_ + 1) % tombstone_cap;
    }
    slot->id = id;
    slot->rx_next = rx_next;
    slot->fin_acked = fin_acked;
    slot->expires_ms = now + tombstone_ttl_ms;
    slot->last_ack_ms = 0;
    slot->used = true;
    if (id > max_tombstoned_id_) max_tombstoned_id_ = id;
    advance_tombstone_watermark();
}

void Session::maybe_enqueue_tombstone_ack(uint32_t sid, uint64_t pkt_end, bool has_fin,
                                          unsigned lane, uint64_t now) {
    for (auto& t : tombstones_) {
        if (!t.used || t.id != sid || now >= t.expires_ms) continue;
        if ((t.fin_acked || pkt_end <= t.rx_next) &&
            (!t.last_ack_ms || now >= t.last_ack_ms + kDupAckMinGapMs)) {
            Frame f = build_stream_ack(sid, t.rx_next, t.fin_acked, lane);
            if (enqueue_tx(f)) {
                t.last_ack_ms = now ? now : 1;
                lanes_[lane].bytes_tx += f.size;
                lanes_[lane].last_tx_ms = now;
                wire_bytes_tx_ += f.size;
            }
        }
        return;
    }
    if (uint64_t(sid) < tombstone_watermark_ && has_fin &&
        (!last_watermark_ack_ms_ || now >= last_watermark_ack_ms_ + kDupAckMinGapMs)) {
        Frame f = build_stream_ack(sid, pkt_end, true, lane);
        if (enqueue_tx(f)) {
            last_watermark_ack_ms_ = now ? now : 1;
            lanes_[lane].bytes_tx += f.size;
            lanes_[lane].last_tx_ms = now;
            wire_bytes_tx_ += f.size;
        }
    }
}

void Session::close_stream(StreamState& st, uint64_t now) {
    uint32_t id = st.id;
    uint64_t rx_next = st.rx_next;
    bool fin_acked = st.rx_fin_seen;
    st = {};
    record_tombstone(id, rx_next, fin_acked, now);
}

void Session::maybe_release_stream(StreamState& st, uint64_t now) {
    if (!st.active || st.rx_ack_dirty) return;
    bool tx_done = st.tx_fin_sent && !st.tx_fin_pending && st.tx_acked == st.tx_next;
    bool rx_done = st.rx_fin_seen;
    bool uni_tx_done = tx_done && !st.remote_open && st.rx_next == 0;
    // Never release on rx_fin_seen alone: peer may half-close while waiting for our response + FIN.
    if ((tx_done && rx_done) || uni_tx_done) {
        close_stream(st, now);
    }
}

void Session::check_lane_health(uint64_t now) {
    for (unsigned i = 0; i < max_lanes; ++i) {
        auto& l = lanes_[i];
        if (!l.bound) continue;
        if (l.held(now)) continue;
        if (l.state == LaneState::Held || l.state == LaneState::Stalled16K) {
            if (l.handshake_ok) l.state = LaneState::Healthy;
        }
        bool probe_stalled = l.probe_active && l.probe_rx >= 8192 &&
                             l.probe_rx < l.probe_expected &&
                             now >= l.last_rx_ms && now - l.last_rx_ms >= l.stall_timeout();
        bool stream_stalled = false;
        if (i == active_lane_ && now >= l.last_rx_ms && now - l.last_rx_ms >= l.stall_timeout()) {
            // Only flag a stream stall when there is active unacked traffic AND rx stopped in the 12-28 KB zone.
            for (const auto& st : streams_) {
                if (st.active && !st.rx_fin_seen && st.tx_next > st.tx_acked &&
                    st.rx_bytes_since_open >= stall_low_bytes &&
                    st.rx_bytes_since_open <= stall_high_bytes) {
                    stream_stalled = true;
                    break;
                }
            }
        }
        if (probe_stalled || stream_stalled) {
            l.state = LaneState::Stalled16K;
            l.probe_active = false;
            ++l.stall_16k_count;
            l.hold_until_ms = now + std::max<uint64_t>(2000, l.hold_backoff_ms);
            l.hold_backoff_ms = std::min<uint64_t>(l.hold_backoff_ms * 2, 32000);
            unsigned alt = i;
            if (i == active_lane_ && choose_reserve_lane(i, now, alt)) {
                migrate_to(alt, MigrateReason::Stall16K, now);
            }
        }
    }
}

void Session::expire_frags(uint64_t now) {
    for (auto& f : frags_) {
        if (f.used && now >= f.started_ms && now - f.started_ms >= frag_timeout_ms) {
            f = {};
            ++frag_drops_;
        }
    }
}

void Session::handle_frag(const uint8_t* data, size_t len, unsigned path, uint64_t now,
                          DeliveredEvent& ev) {
    if (len < 9) return;
    if (frags_.empty()) frags_.resize(max_frags);
    uint32_t msg_id = read_be32(data + 1);
    uint8_t idx = data[5];
    uint8_t cnt = data[6];
    uint16_t plen = read_be16(data + 7);
    if (cnt < 2 || cnt > 4 || idx >= cnt || plen == 0 || plen > max_chunk || size_t(9) + plen > len) return;

    FragSlot* slot = nullptr;
    FragSlot* free_slot = nullptr;
    for (auto& s : frags_) {
        if (s.used && s.msg_id == msg_id) { slot = &s; break; }
        if (!s.used && !free_slot) free_slot = &s;
    }
    if (!slot) {
        if (!free_slot) { ++frag_drops_; return; }
        slot = free_slot;
        *slot = {};
        slot->used = true;
        slot->msg_id = msg_id;
        slot->frag_cnt = cnt;
        slot->started_ms = now;
    } else if (slot->frag_cnt != cnt) {
        *slot = {};
        ++frag_drops_;
        return;
    }
    uint8_t bit = uint8_t(1u << idx);
    if (slot->seen_mask & bit) return;
    std::memcpy(slot->buf[idx], data + 9, plen);
    slot->frag_len[idx] = plen;
    slot->seen_mask |= bit;

    uint8_t need = uint8_t((1u << cnt) - 1u);
    if (slot->seen_mask != need) return;

    unsigned total = 0;
    for (unsigned i = 0; i < cnt; ++i) total += slot->frag_len[i];
    if (total > max_ip_packet) {
        *slot = {};
        ++frag_drops_;
        return;
    }
    unsigned off = 0;
    for (unsigned i = 0; i < cnt; ++i) {
        std::memcpy(ev.data + off, slot->buf[i], slot->frag_len[i]);
        off += slot->frag_len[i];
    }
    *slot = {};
    ev.kind = DeliveredEvent::Kind::IpPacket;
    ev.path = path;
    ev.size = total;
}

void Session::handle_control(const uint8_t* payload, size_t len, unsigned path, uint64_t now,
                             DeliveredEvent& ev) {
    if (!len) return;
    CtrlType type = static_cast<CtrlType>(payload[0]);
    ev.kind = DeliveredEvent::Kind::Control;
    ev.path = path;
    ev.flags = payload[0];
    ev.size = unsigned(std::min<size_t>(len, max_ip_packet));
    std::memcpy(ev.data, payload, ev.size);

    switch (type) {
        case CtrlType::PathBind: {
            // Only the server accepts PATH_BIND; prevents reflection marking a client lane healthy.
            if (!is_server_ || len != 22 || !has_auth_) {
                if (!is_server_) ++rejected_unbound_;
                ev.kind = DeliveredEvent::Kind::None;
                return;
            }
            uint8_t lane = payload[1];
            uint32_t epoch = read_be32(payload + 2);
            if (lane >= max_lanes) { ++rejected_unbound_; ev.kind = DeliveredEvent::Kind::None; return; }
            uint8_t expected[token_tag_len]{};
            derive_bind_proof(psk_.data(), sid_.data(), lane, epoch, expected);
            if (!ct_equal(expected, payload + 6, token_tag_len)) {
                ++rejected_unbound_;
                ev.kind = DeliveredEvent::Kind::None;
                return;
            }
            if (lanes_[lane].bound && epoch < lanes_[lane].epoch) {
                ++rejected_unbound_;
                ev.kind = DeliveredEvent::Kind::None;
                return;
            }
            lanes_[lane].bound = true;
            lanes_[lane].handshake_ok = true;
            lanes_[lane].epoch = epoch;
            lanes_[lane].state = LaneState::Healthy;
            lanes_[lane].last_rx_ms = now;
            uint8_t ack[6]{static_cast<uint8_t>(CtrlType::PathAck), lane, 0, 0, 0, 0};
            write_be32(ack + 2, epoch);
            queue_control(ack, sizeof(ack), now, false);
            break;
        }
        case CtrlType::PathAck: {
            if (len != 6) { ev.kind = DeliveredEvent::Kind::None; return; }
            uint8_t lane = payload[1];
            uint32_t epoch = read_be32(payload + 2);
            if (lane < max_lanes && lanes_[lane].bound && lanes_[lane].epoch == epoch) {
                lanes_[lane].handshake_ok = true;
                lanes_[lane].state = LaneState::Healthy;
                lanes_[lane].timeout_rounds = 0;
                lanes_[lane].hold_backoff_ms = 1000;
                lanes_[lane].last_rx_ms = now;
                if (!lanes_[active_lane_].usable(now)) active_lane_ = lane;
            }
            break;
        }
        case CtrlType::BulkProbeReq: {
            if (len != 10) { ev.kind = DeliveredEvent::Kind::None; return; }
            uint8_t lane = payload[1];
            uint32_t pid = read_be32(payload + 2);
            uint32_t total = read_be32(payload + 6);
            if (lane < max_lanes && lanes_[lane].bound && total >= 1 && total <= max_probe_bytes) {
                auto& pl = lanes_[lane];
                pl.probe_tx_active = true;
                pl.probe_tx_id = pid;
                pl.probe_tx_offset = 0;
                pl.probe_tx_total = total;
                pl.probe_tx_next_ms = now;
                pl.probe_tx_burst = 0;
            }
            break;
        }
        case CtrlType::BulkProbeAck: {
            if (len != 10) { ev.kind = DeliveredEvent::Kind::None; return; }
            uint8_t lane = payload[1];
            uint32_t pid = read_be32(payload + 2);
            uint32_t rx_bytes = read_be32(payload + 6);
            if (lane < max_lanes && lanes_[lane].bound && rx_bytes >= 32768) {
                lanes_[lane].bulk_32k_ok = true;
                lanes_[lane].probe_active = false;
                lanes_[lane].state = LaneState::Healthy;
                ev.kind = DeliveredEvent::Kind::BulkProbeDone;
                ev.id = pid;
                ev.path = lane;
            }
            break;
        }
        case CtrlType::StreamResume: {
            if (len != 18) { ev.kind = DeliveredEvent::Kind::None; return; }
            uint32_t sid = read_be32(payload + 1);
            uint64_t acked = read_be64(payload + 5);
            bool fin_acked = (payload[17] & kResumeFlagFin) != 0;
            bool need_replay = (payload[17] & kResumeFlagReplay) != 0;
            handle_stream_ack(sid, acked, fin_acked, need_replay, now);
            break;
        }
        case CtrlType::Migrate: {
            if (len != 7) { ev.kind = DeliveredEvent::Kind::None; return; }
            uint8_t new_lane = payload[1];
            uint8_t reason = payload[2];
            uint32_t epoch = read_be32(payload + 3);
            if (new_lane < max_lanes && lanes_[new_lane].bound && epoch >= lanes_[new_lane].epoch) {
                active_lane_ = new_lane;
                ++migrations_;
                ev.kind = DeliveredEvent::Kind::Migrated;
                ev.path = new_lane;
                ev.flags = reason;
            }
            break;
        }
        case CtrlType::Close: {
            closed_ = true;
            ev.kind = DeliveredEvent::Kind::Closed;
            break;
        }
        default:
            ev.kind = DeliveredEvent::Kind::None;
            break;
    }
}

bool Session::receive(const uint8_t* data, size_t len, unsigned lane, uint64_t now, DeliveredEvent& ev) {
    ev = {};
    if (!data || !len || len > max_frame || lane >= max_lanes) return false;
    auto& l = lanes_[lane];
    if (!l.bound) {
        ++rejected_unbound_;
        return false;
    }
    l.bytes_rx += len;
    l.last_rx_ms = now;
    l.timeout_rounds = 0;

    FrameType type = static_cast<FrameType>(data[0]);
    switch (type) {
        case FrameType::IpWhole: {
            if (len < 2 || len - 1 > max_ip_packet) return false;
            ev.kind = DeliveredEvent::Kind::IpPacket;
            ev.path = lane;
            ev.size = unsigned(len - 1);
            std::memcpy(ev.data, data + 1, ev.size);
            return true;
        }
        case FrameType::IpPadded: {
            if (len < 4) return false;
            uint16_t plen = read_be16(data + 1);
            if (!plen || plen > max_ip_packet || size_t(3) + plen > len) return false;
            ev.kind = DeliveredEvent::Kind::IpPacket;
            ev.path = lane;
            ev.size = plen;
            std::memcpy(ev.data, data + 3, plen);
            return true;
        }
        case FrameType::IpFrag: {
            handle_frag(data, len, lane, now, ev);
            return ev.kind != DeliveredEvent::Kind::None;
        }
        case FrameType::Ack: {
            if (len < 18) return false;
            uint64_t seq = read_be64(data + 1);
            if (seq >= ctrl_next_ || seq < ctrl_base_) return false;
            uint64_t mask = read_be64(data + 9);
            if (!(mask & 1u) || (seq < 63 && (mask >> (seq + 1)))) return false;
            uint64_t oldest = seq - ctrl_base_;
            bool sampled = false;
            for (unsigned age = 0; age <= oldest; ++age) {
                if (!(mask & (uint64_t{1} << age))) continue;
                auto& slot = ctrl_slots_[(seq - age) % window];
                if (!slot.attempts) continue;
                if (!sampled && slot.attempts == 1 && lane == slot.original.path && now >= slot.sent) {
                    lanes_[lane].sample_rtt(now - slot.sent);
                    sampled = true;
                }
                finish_ctrl(slot);
            }
            return false;
        }
        case FrameType::Control: {
            if (len < 12) return false;
            uint64_t seq = read_be64(data + 1);
            uint16_t plen = read_be16(data + 9);
            if (seq == UINT64_MAX || !plen || plen > max_chunk || size_t(11) + plen > len) return false;
            // Reject invalid or reflected PATH_BIND before touching ctrl_high_/ctrl_seen_.
            if (static_cast<CtrlType>(data[11]) == CtrlType::PathBind) {
                if (!is_server_ || plen != 22 || !has_auth_) {
                    ++rejected_unbound_;
                    return false;
                }
                uint8_t p_lane = data[12];
                uint32_t p_epoch = read_be32(data + 13);
                uint8_t expected[token_tag_len]{};
                derive_bind_proof(psk_.data(), sid_.data(), p_lane, p_epoch, expected);
                if (p_lane >= max_lanes || !ct_equal(expected, data + 17, token_tag_len) ||
                    (lanes_[p_lane].bound && p_epoch < lanes_[p_lane].epoch)) {
                    ++rejected_unbound_;
                    return false;
                }
            }
            if (seq > ctrl_high_) {
                uint64_t shift = seq - ctrl_high_;
                ctrl_seen_ = shift >= window ? 0 : (ctrl_seen_ << shift);
                ctrl_high_ = seq;
            }
            if (ctrl_high_ - seq >= window) return false;
            if (!ack_dirty_) ack_time_ = now;
            if (ack_dirty_ < kCtrlAckBatch) ++ack_dirty_;
            ack_reply_path_ = lane;
            uint64_t bit = uint64_t{1} << (ctrl_high_ - seq);
            bool fresh = !(ctrl_seen_ & bit);
            ctrl_seen_ |= bit;
            if (!fresh) return false;
            handle_control(data + 11, plen, lane, now, ev);
            return ev.kind != DeliveredEvent::Kind::None;
        }
        case FrameType::StreamAck: {
            if (len < 14) return false;
            uint32_t sid = read_be32(data + 1);
            uint64_t acked = read_be64(data + 5);
            bool fin_acked = (data[13] & kResumeFlagFin) != 0;
            handle_stream_ack(sid, acked, fin_acked, false, now);
            return false;
        }
        case FrameType::StreamData: {
            if (len < 16) return false;
            uint32_t sid = read_be32(data + 1);
            uint64_t off = read_be64(data + 5);
            uint8_t flags = data[13];
            uint16_t plen = read_be16(data + 14);
            if (plen > max_chunk || size_t(16) + plen > len) return false;
            if (find_stream(sid, false) < 0 && is_tombstoned(sid, now)) {
                if (!(flags & static_cast<uint8_t>(StreamFlag::Reset))) {
                    maybe_enqueue_tombstone_ack(sid, off + plen,
                                                (flags & static_cast<uint8_t>(StreamFlag::Fin)) != 0,
                                                lane, now);
                }
                return false;
            }
            int idx = find_stream(sid, true);
            if (idx < 0) return false;
            auto& st = streams_[idx];
            if (flags & static_cast<uint8_t>(StreamFlag::Open)) {
                st.remote_open = true;
                st.rx_bytes_since_open = 0;
            }
            if (flags & static_cast<uint8_t>(StreamFlag::Reset)) {
                close_stream(st, now);
                ev.kind = DeliveredEvent::Kind::StreamData;
                ev.id = sid;
                ev.offset = off;
                ev.flags = flags;
                ev.path = lane;
                return true;
            }
            auto mark_rx_ack = [&](bool immediate) {
                st.rx_ack_dirty = true;
                if (immediate || (st.rx_fin_seen && !st.rx_fin_acked_sent) ||
                    (st.rx_next - st.rx_acked_sent >= 16384)) {
                    st.rx_ack_due_ms = now;
                } else if (!st.rx_ack_due_ms) {
                    st.rx_ack_due_ms = now + 20;
                }
            };
            // Deduplicate overlapping bytes from seamless migration replays.
            if (off < st.rx_next) {
                uint64_t overlap = st.rx_next - off;
                if (overlap >= plen && !(flags & static_cast<uint8_t>(StreamFlag::Fin))) {
                    if (!st.last_dup_ack_ms || now >= st.last_dup_ack_ms + kDupAckMinGapMs) {
                        st.last_dup_ack_ms = now ? now : 1;
                        mark_rx_ack(true);
                    }
                    return false;
                }
                bool new_fin = (flags & static_cast<uint8_t>(StreamFlag::Fin)) && !st.rx_fin_seen;
                if (new_fin) {
                    st.rx_fin_seen = true;
                    st.rx_fin_ms = now;
                }
                if (overlap >= plen) {
                    if (new_fin || !st.rx_fin_acked_sent) {
                        mark_rx_ack(true);
                    } else if (!st.last_dup_ack_ms || now >= st.last_dup_ack_ms + kDupAckMinGapMs) {
                        st.last_dup_ack_ms = now ? now : 1;
                        mark_rx_ack(true);
                    }
                    if (!new_fin) return false;
                    ev.kind = DeliveredEvent::Kind::StreamData;
                    ev.id = sid;
                    ev.offset = st.rx_next;
                    ev.flags = flags;
                    ev.path = lane;
                    return true;
                }
                size_t keep = size_t(plen - overlap);
                std::memcpy(ev.data, data + 16 + overlap, keep);
                st.rx_next += keep;
                // The stall detector only needs to know whether the stream passed its upper bound.
                st.rx_bytes_since_open = uint32_t(std::min<uint64_t>(
                    uint64_t(st.rx_bytes_since_open) + keep, uint64_t(stall_high_bytes) + 1));
                ev.kind = DeliveredEvent::Kind::StreamData;
                ev.id = sid;
                ev.offset = off + overlap;
                ev.flags = flags;
                ev.path = lane;
                ev.size = unsigned(keep);
                mark_rx_ack(new_fin);
                return true;
            }
            if (off > st.rx_next) {
                // Gap detected: request replay from st.rx_next (rate-limited to 1 per 50 ms per stream).
                if (now >= st.last_resume_ms + 50 || st.last_resume_ms == 0) {
                    st.last_resume_ms = now ? now : 1;
                    uint8_t msg[18]{};
                    msg[0] = static_cast<uint8_t>(CtrlType::StreamResume);
                    write_be32(msg + 1, sid);
                    write_be64(msg + 5, st.rx_next);
                    write_be32(msg + 13, lanes_[lane].epoch);
                    msg[17] = uint8_t((st.rx_fin_seen ? kResumeFlagFin : 0u) | kResumeFlagReplay);
                    if (queue_control(msg, sizeof(msg), now, false)) {
                        st.rx_acked_sent = st.rx_next;
                        st.rx_fin_acked_sent = st.rx_fin_seen;
                        st.rx_ack_dirty = false;
                        st.rx_ack_due_ms = 0;
                    }
                }
                return false;
            }
            if (plen) std::memcpy(ev.data, data + 16, plen);
            st.rx_next += plen;
            st.rx_bytes_since_open = uint32_t(std::min<uint64_t>(
                uint64_t(st.rx_bytes_since_open) + plen, uint64_t(stall_high_bytes) + 1));
            bool new_fin = (flags & static_cast<uint8_t>(StreamFlag::Fin)) && !st.rx_fin_seen;
            if (new_fin) {
                st.rx_fin_seen = true;
                st.rx_fin_ms = now;
            }
            if ((flags & static_cast<uint8_t>(StreamFlag::Fin)) && !new_fin && plen == 0) {
                if (!st.last_dup_ack_ms || now >= st.last_dup_ack_ms + kDupAckMinGapMs) {
                    st.last_dup_ack_ms = now ? now : 1;
                    mark_rx_ack(true);
                }
                return false;
            }
            ev.kind = DeliveredEvent::Kind::StreamData;
            ev.id = sid;
            ev.offset = off;
            ev.flags = flags;
            ev.path = lane;
            ev.size = plen;
            if (plen || new_fin) mark_rx_ack(new_fin);
            return true;
        }
        case FrameType::UdpDatagram: {
            if (len < 7) return false;
            uint32_t fid = read_be32(data + 1);
            uint16_t plen = read_be16(data + 5);
            if (!plen || plen > max_chunk || size_t(7) + plen > len) return false;
            ev.kind = DeliveredEvent::Kind::UdpDatagram;
            ev.id = fid;
            ev.path = lane;
            ev.size = plen;
            std::memcpy(ev.data, data + 7, plen);
            return true;
        }
        case FrameType::BulkProbe: {
            if (len < 16) return false;
            uint8_t pl = data[1];
            uint32_t pid = read_be32(data + 2);
            uint32_t off = read_be32(data + 6);
            uint32_t total = read_be32(data + 10);
            uint16_t plen = read_be16(data + 14);
            if (pl != lane || size_t(16) + plen > len || !total || total > max_probe_bytes ||
                off >= total || size_t(off) + plen > total) return false;
            if (l.probe_id != pid) {
                l.probe_id = pid;
                l.probe_rx = 0;
                l.probe_rx_mask = 0;
                l.probe_expected = total;
                l.probe_active = true;
            } else if (total != l.probe_expected) {
                return false;
            }
            unsigned cidx = off / max_chunk;
            if (cidx >= 64) return false;
            uint64_t bit = uint64_t{1} << cidx;
            if (l.probe_rx_mask & bit) return false;  // duplicate chunk
            l.probe_rx_mask |= bit;
            l.probe_rx += plen;
            if (l.probe_rx >= total) {
                l.probe_active = false;
                if (total >= 32768) l.bulk_32k_ok = true;
                l.state = LaneState::Healthy;
                uint8_t ack[10]{static_cast<uint8_t>(CtrlType::BulkProbeAck), uint8_t(lane),
                                0, 0, 0, 0, 0, 0, 0, 0};
                write_be32(ack + 2, pid);
                write_be32(ack + 6, l.probe_rx);
                queue_control(ack, sizeof(ack), now, false);
                ev.kind = DeliveredEvent::Kind::BulkProbeDone;
                ev.id = pid;
                ev.path = lane;
                ev.offset = l.probe_rx;
                ev.size = 0;
                return true;
            }
            return false;
        }
        case FrameType::Chaff:
            return false;
        default:
            return false;
    }
}

void Session::emit_replay_chunk(uint64_t now, Frame& out, bool& emitted) {
    emitted = false;
    if (now < replay_tx_next_ms_) return;
    for (auto& st : streams_) {
        if (!st.active || !st.replay_pending) continue;
        if (st.replay_cursor < st.replay_base) st.replay_cursor = st.replay_base;
        uint64_t avail = st.tx_next > st.replay_cursor ? st.tx_next - st.replay_cursor : 0;
        if (!avail && !st.tx_fin_pending) {
            st.replay_pending = false;
            continue;
        }
        size_t take = size_t(std::min<uint64_t>(avail, max_chunk));
        if (!can_send_bytes(active_lane_, unsigned(16 + take))) continue;
        size_t buf_off = size_t(st.replay_cursor - st.replay_base);
        if (buf_off + take > st.replay.size()) {
            st.replay_pending = false;
            continue;
        }
        // Keep tx_fin_pending set until StreamResume confirms fin_acked.
        uint8_t flags = (avail == take && st.tx_fin_pending) ? static_cast<uint8_t>(StreamFlag::Fin) : 0;
        out = {};
        out.path = active_lane_;
        out.data[0] = static_cast<uint8_t>(FrameType::StreamData);
        write_be32(out.data + 1, st.id);
        write_be64(out.data + 5, st.replay_cursor);
        out.data[13] = flags;
        write_be16(out.data + 14, uint16_t(take));
        if (take) std::memcpy(out.data + 16, st.replay.data() + buf_off, take);
        out.size = unsigned(16 + take);
        apply_padding(out, 0);
        st.replay_cursor += take;
        if (st.replay_cursor >= st.tx_next) {
            st.replay_pending = false;
            st.last_tx_ms = now;
        }
        if (++replay_tx_burst_ >= 6) {
            replay_tx_burst_ = 0;
            replay_tx_next_ms_ = now + 5;
        }
        lanes_[active_lane_].bytes_tx += out.size;
        lanes_[active_lane_].last_tx_ms = now;
        wire_bytes_tx_ += out.size;
        emitted = true;
        return;
    }
}

bool Session::poll(uint64_t now, Frame& out) {
    expire_frags(now);
    check_lane_health(now);

    // Release unidirectional RX streams that have seen and ACKed FIN without sending anything.
    for (auto& st : streams_) {
        if (st.active && st.rx_fin_seen && st.rx_fin_acked_sent && !st.rx_ack_dirty &&
            st.tx_next == 0 && !st.tx_fin_sent && now >= st.rx_fin_ms &&
            now - st.rx_fin_ms >= half_close_timeout_ms) {
            close_stream(st, now);
        }
    }

    if (pop_tx(out)) return true;

    if (ack_dirty_ && (ack_dirty_ == kCtrlAckBatch || (now >= ack_time_ && now - ack_time_ >= kAckDelayMs))) {
        out = {};
        out.path = ack_reply_path_;
        out.data[0] = static_cast<uint8_t>(FrameType::Ack);
        write_be64(out.data + 1, ctrl_high_);
        write_be64(out.data + 9, ctrl_seen_);
        out.data[17] = uint8_t(ack_reply_path_);
        out.size = 18;
        apply_padding(out, 0);
        ack_dirty_ = 0;
        lanes_[out.path].bytes_tx += out.size;
        wire_bytes_tx_ += out.size;
        return true;
    }

    // Auto cumulative StreamAck frames (outside Control ARQ window: 16 KB threshold, 20 ms timer, or immediate FIN).
    for (auto& st : streams_) {
        if (!st.active || !st.rx_ack_dirty || now < st.rx_ack_due_ms) continue;
        unsigned ack_lane = active_lane_;
        if (!lanes_[ack_lane].usable(now)) {
            unsigned alt = ack_lane;
            if (choose_reserve_lane(ack_lane, now, alt)) ack_lane = alt;
        }
        out = build_stream_ack(st.id, st.rx_next, st.rx_fin_seen, ack_lane);
        lanes_[ack_lane].bytes_tx += out.size;
        lanes_[ack_lane].last_tx_ms = now;
        wire_bytes_tx_ += out.size;
        st.rx_acked_sent = st.rx_next;
        st.rx_fin_acked_sent = st.rx_fin_seen;
        st.rx_ack_dirty = false;
        st.rx_ack_due_ms = 0;
        maybe_release_stream(st, now);
        return true;
    }

    // Control retries take priority over stream replays and bulk probes.
    for (auto i = ctrl_base_; i < ctrl_next_; ++i) {
        auto& slot = ctrl_slots_[i % window];
        if (!slot.attempts || now < slot.sent || now - slot.sent < slot.wait) continue;
        if (slot.attempts == 3) {
            ++ctrl_losses_;
            finish_ctrl(slot);
            continue;
        }
        if (slot.attempts == 1) {
            record_timeout_round(slot.original.path, now);
        }
        unsigned retry_lane = slot.original.path;
        if (!lanes_[retry_lane].usable(now)) {
            choose_reserve_lane(retry_lane, now, retry_lane);
        } else {
            unsigned alt = retry_lane;
            if (choose_reserve_lane(retry_lane, now, alt)) retry_lane = alt;
        }
        out = slot.original;
        out.path = retry_lane;
        ++slot.attempts;
        slot.sent = now;
        slot.wait *= 2;
        lanes_[retry_lane].bytes_tx += out.size;
        wire_bytes_tx_ += out.size;
        return true;
    }

    // Tail-loss & lost-FIN recovery timer: arm replay when unacked data or FIN sits idle past RTO.
    for (auto& st : streams_) {
        if (!st.active || st.replay_pending) continue;
        if (st.tx_next <= st.tx_acked && !st.tx_fin_pending) continue;
        uint64_t wait = st.tail_wait_ms ? st.tail_wait_ms : lanes_[active_lane_].rto();
        if (now >= st.last_tx_ms && now - st.last_tx_ms >= wait) {
            if (st.tail_retries >= max_stream_tail_retries) {
                unsigned rst_lane = active_lane_;
                if (!lanes_[rst_lane].usable(now)) {
                    unsigned alt = rst_lane;
                    if (choose_reserve_lane(rst_lane, now, alt)) rst_lane = alt;
                }
                out = {};
                out.path = rst_lane;
                out.data[0] = static_cast<uint8_t>(FrameType::StreamData);
                write_be32(out.data + 1, st.id);
                write_be64(out.data + 5, st.tx_next);
                out.data[13] = static_cast<uint8_t>(StreamFlag::Reset);
                write_be16(out.data + 14, 0);
                out.size = 16;
                apply_padding(out, 0);
                lanes_[rst_lane].bytes_tx += out.size;
                lanes_[rst_lane].last_tx_ms = now;
                wire_bytes_tx_ += out.size;
                close_stream(st, now);
                return true;
            }
            ++st.tail_retries;
            st.replay_pending = true;
            st.replay_cursor = std::max(st.tx_acked, st.replay_base);
            st.tail_wait_ms = std::min<uint64_t>(wait * 2, 2000);
        }
    }

    bool replayed = false;
    emit_replay_chunk(now, out, replayed);
    if (replayed) return true;

    // Per-lane paced bulk probe emission (max 6 chunks per 5 ms window, respects cwnd).
    for (unsigned lane = 0; lane < max_lanes; ++lane) {
        auto& l = lanes_[lane];
        if (!l.probe_tx_active || now < l.probe_tx_next_ms) continue;
        uint32_t rem = l.probe_tx_total > l.probe_tx_offset ? l.probe_tx_total - l.probe_tx_offset : 0;
        if (!rem) {
            l.probe_tx_active = false;
            continue;
        }
        uint16_t chunk = uint16_t(std::min<uint32_t>(rem, max_chunk));
        if (!can_send_bytes(lane, unsigned(16 + chunk))) continue;
        out = {};
        out.path = lane;
        out.data[0] = static_cast<uint8_t>(FrameType::BulkProbe);
        out.data[1] = uint8_t(lane);
        write_be32(out.data + 2, l.probe_tx_id);
        write_be32(out.data + 6, l.probe_tx_offset);
        write_be32(out.data + 10, l.probe_tx_total);
        write_be16(out.data + 14, chunk);
        out.size = unsigned(16 + chunk);
        l.probe_tx_offset += chunk;
        if (++l.probe_tx_burst >= 6) {
            l.probe_tx_burst = 0;
            l.probe_tx_next_ms = now + 5;
        }
        if (l.probe_tx_offset >= l.probe_tx_total) l.probe_tx_active = false;
        l.bytes_tx += out.size;
        wire_bytes_tx_ += out.size;
        return true;
    }
    return false;
}

LaneStats Session::lane_stats(unsigned lane) const {
    LaneStats s{};
    if (lane >= max_lanes) return s;
    const auto& l = lanes_[lane];
    s.kind = l.kind;
    s.state = l.state;
    s.bound = l.bound;
    s.handshake_ok = l.handshake_ok;
    s.bulk_32k_ok = l.bulk_32k_ok;
    s.epoch = l.epoch;
    s.stall_16k_count = l.stall_16k_count;
    s.timeout_rounds = l.timeout_rounds;
    s.srtt_ms = l.srtt_ms;
    s.bytes_tx = l.bytes_tx;
    s.bytes_rx = l.bytes_rx;
    s.cwnd_bytes = l.cwnd_bytes;
    s.bytes_in_flight = l.bytes_in_flight;
    return s;
}

uint64_t Session::stream_rx_offset(uint32_t stream_id) const {
    for (const auto& st : streams_) {
        if (st.active && st.id == stream_id) return st.rx_next;
    }
    return 0;
}

uint64_t Session::stream_tx_acked(uint32_t stream_id) const {
    for (const auto& st : streams_) {
        if (st.active && st.id == stream_id) return st.tx_acked;
    }
    return 0;
}

unsigned Session::active_streams() const {
    unsigned n = 0;
    for (const auto& st : streams_) {
        if (st.active) ++n;
    }
    return n;
}

}  // namespace l3ap
