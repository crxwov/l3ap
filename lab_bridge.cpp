// C ABI bridge for Windows/Linux test harnesses and future mobile/desktop bindings.
// The v2 exports replace lengthless native symbols; direct C clients must migrate.
#include "crypto.hpp"
#include "decoy.hpp"
#include "l3ap.hpp"
#include "tun_linux.hpp"
#include <cstring>
#include <new>

using namespace l3ap;

#ifdef _WIN32
#define EXPORT extern "C" __declspec(dllexport)
#else
#define EXPORT extern "C"
#endif

struct LaneStatsC {
    uint8_t kind;
    uint8_t state;
    uint8_t bound;
    uint8_t handshake_ok;
    uint8_t bulk_32k_ok;
    uint8_t pad[3];
    uint32_t epoch;
    uint32_t stall_16k_count;
    uint32_t timeout_rounds;
    uint32_t cwnd_bytes;
    uint32_t bytes_in_flight;
    uint64_t srtt_ms;
    uint64_t bytes_tx;
    uint64_t bytes_rx;
};

struct EventC {
    uint8_t kind;
    uint8_t flags;
    uint16_t reserved;
    uint32_t path;
    uint32_t id;
    uint32_t size;
    uint64_t offset;
    uint8_t data[max_ip_packet];
};

EXPORT Session* l3ap2_session_create() { return new (std::nothrow) Session(); }
EXPORT void l3ap2_session_close(Session* s) { delete s; }
EXPORT int l3ap2_session_init_auth_v2(Session* s, const uint8_t* psk, size_t psk_size,
                                      const uint8_t* sid, size_t sid_size, int is_server) {
    if (!s || !psk || psk_size != psk_len || !sid || sid_size != session_id_len) return 0;
    s->init_auth(psk, sid, is_server != 0);
    return 1;
}
EXPORT void l3ap2_session_set_shaping(Session* s, uint8_t mode) {
    if (s && mode <= 2) s->set_shaping(static_cast<ShapingMode>(mode));
}
EXPORT int l3ap2_register_lane(Session* s, unsigned lane, uint8_t kind, uint32_t epoch, uint64_t now) {
    return (s && s->register_lane(lane, static_cast<LaneKind>(kind), epoch, now)) ? 1 : 0;
}
EXPORT int l3ap2_start_path_bind(Session* s, unsigned lane, uint32_t epoch, uint64_t now, Frame* out) {
    return (s && out && s->start_path_bind(lane, epoch, now, *out)) ? 1 : 0;
}
EXPORT int l3ap2_start_bulk_probe(Session* s, unsigned lane, uint32_t total_bytes, uint64_t now, Frame* out) {
    return (s && out && s->start_bulk_probe(lane, total_bytes, now, *out)) ? 1 : 0;
}
EXPORT void l3ap2_update_carrier(Session* s, unsigned lane, uint64_t srtt_ms, uint64_t rttvar_ms,
                                 uint32_t cwnd, uint32_t inflight, uint32_t pacing_bps,
                                 uint16_t mtu, int connected) {
    if (!s) return;
    CarrierFeedback fb{srtt_ms, rttvar_ms, cwnd, inflight, pacing_bps, mtu, connected != 0};
    s->update_carrier(lane, fb);
}
EXPORT int l3ap2_open_stream(Session* s, uint32_t stream_id, uint64_t now, Frame* out) {
    return (s && out && s->open_stream(stream_id, now, *out)) ? 1 : 0;
}
EXPORT int l3ap2_send_stream(Session* s, uint32_t stream_id, const uint8_t* data, size_t len,
                             uint8_t flags, uint64_t now, Frame* out) {
    return (s && out && s->send_stream(stream_id, data, len, flags, now, *out)) ? 1 : 0;
}
EXPORT int l3ap2_send_stream_resume(Session* s, uint32_t stream_id, uint64_t now, Frame* out) {
    return (s && out && s->send_stream_resume(stream_id, now, *out)) ? 1 : 0;
}
EXPORT int l3ap2_send_udp(Session* s, uint32_t flow_id, const uint8_t* data, size_t len,
                          uint64_t now, Frame* out) {
    return (s && out && s->send_udp(flow_id, data, len, now, *out)) ? 1 : 0;
}
EXPORT unsigned l3ap2_send_ip_v2(Session* s, const uint8_t* ip, size_t len, uint64_t now,
                               Frame* out2, size_t out_count) {
    return (s && out2 && out_count >= 2) ? s->send_ip(ip, len, now, out2) : 0;
}
EXPORT int l3ap2_receive(Session* s, const uint8_t* data, size_t len, unsigned lane,
                         uint64_t now, EventC* out_ev) {
    if (!s || !out_ev) return 0;
    DeliveredEvent ev{};
    bool ok = s->receive(data, len, lane, now, ev);
    if (!ok) return 0;
    out_ev->kind = static_cast<uint8_t>(ev.kind);
    out_ev->flags = ev.flags;
    out_ev->reserved = 0;
    out_ev->path = ev.path;
    out_ev->id = ev.id;
    const unsigned copy_len = ev.size <= max_ip_packet ? ev.size : max_ip_packet;
    out_ev->size = copy_len;
    out_ev->offset = ev.offset;
    if (copy_len) std::memcpy(out_ev->data, ev.data, copy_len);
    return 1;
}
EXPORT int l3ap2_poll(Session* s, uint64_t now, Frame* out) {
    return (s && out && s->poll(now, *out)) ? 1 : 0;
}
EXPORT int l3ap2_force_migrate(Session* s, unsigned lane, uint8_t reason, uint64_t now) {
    return (s && s->force_migrate(lane, static_cast<MigrateReason>(reason), now)) ? 1 : 0;
}
EXPORT unsigned l3ap2_active_lane(Session* s) { return s ? s->active_lane() : 0; }
EXPORT uint64_t l3ap2_migrations(Session* s) { return s ? s->migrations() : 0; }
EXPORT uint64_t l3ap2_rejected_unbound(Session* s) { return s ? s->rejected_unbound() : 0; }
EXPORT uint64_t l3ap2_frag_drops(Session* s) { return s ? s->frag_drops() : 0; }
EXPORT uint64_t l3ap2_data_bytes_tx(Session* s) { return s ? s->data_bytes_tx() : 0; }
EXPORT uint64_t l3ap2_wire_bytes_tx(Session* s) { return s ? s->wire_bytes_tx() : 0; }
EXPORT uint64_t l3ap2_stream_rx_offset(Session* s, uint32_t sid) { return s ? s->stream_rx_offset(sid) : 0; }
EXPORT uint64_t l3ap2_stream_tx_acked(Session* s, uint32_t sid) { return s ? s->stream_tx_acked(sid) : 0; }
EXPORT void l3ap2_lane_stats(Session* s, unsigned lane, LaneStatsC* out) {
    if (!s || !out) return;
    LaneStats st = s->lane_stats(lane);
    out->kind = static_cast<uint8_t>(st.kind);
    out->state = static_cast<uint8_t>(st.state);
    out->bound = st.bound ? 1 : 0;
    out->handshake_ok = st.handshake_ok ? 1 : 0;
    out->bulk_32k_ok = st.bulk_32k_ok ? 1 : 0;
    out->pad[0] = out->pad[1] = out->pad[2] = 0;
    out->epoch = st.epoch;
    out->stall_16k_count = st.stall_16k_count;
    out->timeout_rounds = st.timeout_rounds;
    out->cwnd_bytes = st.cwnd_bytes;
    out->bytes_in_flight = st.bytes_in_flight;
    out->srtt_ms = st.srtt_ms;
    out->bytes_tx = st.bytes_tx;
    out->bytes_rx = st.bytes_rx;
}

EXPORT DecoyGate* l3ap2_gate_create_v2(const uint8_t* psk, size_t psk_size, const char* tunnel_path) {
    if (!psk || psk_size != psk_len || !tunnel_path) return nullptr;
    auto* g = new (std::nothrow) DecoyGate();
    if (g) g->configure(psk, tunnel_path);
    return g;
}
EXPORT void l3ap2_gate_close(DecoyGate* g) { delete g; }
EXPORT int l3ap2_gate_inspect_v2(DecoyGate* g, const char* method, const char* protocol, const char* path,
                                 const char* cookie, uint32_t now_sec, uint8_t* out_sid16,
                                 size_t sid_capacity, uint8_t* out_lane, uint32_t* out_epoch,
                                 uint8_t* out_is_new) {
    if (!g || (out_sid16 && sid_capacity < session_id_len)) return 0;
    GateResult r = g->inspect_request(method, protocol, path, cookie, now_sec);
    if (r.action != GateAction::AcceptTunnel) return 0;
    if (out_sid16) std::memcpy(out_sid16, r.session_id.data(), session_id_len);
    if (out_lane) *out_lane = r.lane;
    if (out_epoch) *out_epoch = r.epoch;
    if (out_is_new) *out_is_new = r.new_session ? 1 : 0;
    return 1;
}
EXPORT uint64_t l3ap2_gate_rejected(DecoyGate* g) { return g ? g->rejected_count() : 0; }

EXPORT int l3ap2_issue_cookie_v2(const uint8_t* psk, size_t psk_size,
                                 const uint8_t* sid16, size_t sid_size, uint8_t lane,
                                 uint32_t epoch, uint32_t ts_sec, const uint8_t* nonce8,
                                 size_t nonce_size, char* out_buf, size_t max_len) {
    if (!psk || psk_size != psk_len || !sid16 || sid_size != session_id_len ||
        !nonce8 || nonce_size != token_nonce_len || !out_buf || max_len < 67) return 0;
    KeyRing kr;
    kr.init(psk);
    BindToken tok{};
    std::memcpy(tok.session_id.data(), sid16, session_id_len);
    tok.lane = lane;
    tok.epoch = epoch;
    tok.ts_sec = ts_sec;
    std::memcpy(tok.nonce.data(), nonce8, token_nonce_len);
    std::string val = kr.issue_cookie_value(tok);
    if (val.size() + 1 > max_len) return 0;
    std::memcpy(out_buf, val.c_str(), val.size() + 1);
    return int(val.size());
}

EXPORT int l3ap2_random_bytes(uint8_t* out, size_t len) { return random_bytes(out, len) ? 1 : 0; }
EXPORT int l3ap2_tun_open_v2(const char* hint, char* out_name, size_t name_capacity) {
    if (out_name && name_capacity < 16) return -1;
    return tun_open(hint, out_name);
}
EXPORT int l3ap2_tun_read(int fd, uint8_t* buf, size_t max_len) { return tun_read(fd, buf, max_len); }
EXPORT int l3ap2_tun_write(int fd, const uint8_t* buf, size_t len) { return tun_write(fd, buf, len); }
EXPORT void l3ap2_tun_close(int fd) { tun_close(fd); }
