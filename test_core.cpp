#undef NDEBUG
#include "crypto.hpp"
#include "decoy.hpp"
#include "l3ap.hpp"
#include <algorithm>
#include <array>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

using namespace l3ap;

namespace {

std::string to_hex(const uint8_t* p, size_t n) {
    static constexpr char d[] = "0123456789abcdef";
    std::string s;
    s.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) {
        s.push_back(d[p[i] >> 4]);
        s.push_back(d[p[i] & 15]);
    }
    return s;
}

uint16_t inet_checksum(const uint8_t* p, size_t len) {
    uint32_t sum = 0;
    for (size_t i = 0; i + 1 < len; i += 2) {
        sum += (uint32_t(p[i]) << 8) | p[i + 1];
    }
    if (len & 1) sum += uint32_t(p[len - 1]) << 8;
    while (sum >> 16) sum = (sum & 0xffffu) + (sum >> 16);
    return uint16_t(~sum & 0xffffu);
}

void test_crypto_vectors() {
    // FIPS 180-4 SHA-256("abc")
    uint8_t digest[sha256_len]{};
    sha256(reinterpret_cast<const uint8_t*>("abc"), 3, digest);
    assert(to_hex(digest, 32) ==
           "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    // RFC 4231 Test Case 2: key="Jefe", data="what do ya want for nothing?"
    const char* k2 = "Jefe";
    const char* d2 = "what do ya want for nothing?";
    hmac_sha256(reinterpret_cast<const uint8_t*>(k2), 4,
                reinterpret_cast<const uint8_t*>(d2), std::strlen(d2), digest);
    assert(to_hex(digest, 32) ==
           "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");

    // RFC 5869 Test Case 1
    uint8_t ikm[22]; std::memset(ikm, 0x0b, sizeof(ikm));
    uint8_t salt[13]{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c};
    uint8_t info[10]{0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9};
    uint8_t okm[42]{};
    assert(hkdf_sha256(salt, sizeof(salt), ikm, sizeof(ikm), info, sizeof(info), okm, sizeof(okm)));
    assert(to_hex(okm, 42) ==
           "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");

    // Base64url round trip & strict rejection.
    uint8_t src[49]{};
    assert(random_bytes(src, sizeof(src)));
    std::string b64 = b64url_encode(src, sizeof(src));
    assert(b64.size() == 66);
    uint8_t back[49]{};
    size_t written = 0;
    assert(b64url_decode(b64.c_str(), b64.size(), back, sizeof(back), written));
    assert(written == 49 && ct_equal(src, back, 49));
    assert(!b64url_decode("abc+", 4, back, sizeof(back), written));
    assert(!b64url_decode("a", 1, back, sizeof(back), written));
    // Raw base64url must reject non-zero unused bits in a partial final quantum.
    assert(!b64url_decode("AB", 2, back, sizeof(back), written));
    assert(!b64url_decode("AAB", 3, back, sizeof(back), written));
}

void test_decoy_gate() {
    uint8_t psk[psk_len]{};
    for (unsigned i = 0; i < psk_len; ++i) psk[i] = uint8_t(i + 1);
    std::array<uint8_t, session_id_len> sid{};
    for (unsigned i = 0; i < session_id_len; ++i) sid[i] = uint8_t(0x80 + i);

    KeyRing kr;
    kr.init(psk);
    DecoyGate gate;
    gate.configure(psk, "/api/v1/sync");

    const uint32_t now = 1700000000u;
    BindToken t0{sid, 0, 1, now, {1, 2, 3, 4, 5, 6, 7, 8}};
    std::string c0 = "__Host-sid=" + kr.issue_cookie_value(t0);

    // A non-canonical final base64url sextet aliases the same decoded bytes but must fail.
    static constexpr char b64url_alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string noncanonical = c0;
    const size_t last_value = std::string(b64url_alphabet).find(noncanonical.back());
    assert(last_value != std::string::npos && (last_value & 0x0f) == 0);
    noncanonical.back() = b64url_alphabet[(last_value & 0x30) | 1];
    assert(gate.inspect_request("CONNECT", "connect-ip", "/api/v1/sync", noncanonical.c_str(), now).action ==
           GateAction::ProxyDecoy);

    // Active probes ALWAYS get ProxyDecoy.
    assert(gate.inspect_request("GET", "", "/", nullptr, now).action == GateAction::ProxyDecoy);
    assert(gate.inspect_request("GET", "", "/api/v1/sync", c0.c_str(), now).action == GateAction::ProxyDecoy);
    assert(gate.inspect_request("CONNECT", "connect-ip", "/wrong", c0.c_str(), now).action == GateAction::ProxyDecoy);
    assert(gate.inspect_request("CONNECT", "connect-ip", "/api/v1/sync", "__Host-sid=bad", now).action == GateAction::ProxyDecoy);

    // Secondary lane cannot bootstrap a session before lane 0.
    BindToken orphan{sid, 1, 1, now, {9, 9, 9, 9, 9, 9, 9, 9}};
    std::string corph = "__Host-sid=" + kr.issue_cookie_value(orphan);
    assert(gate.inspect_request("CONNECT", "connect-ip", "/api/v1/sync", corph.c_str(), now).action == GateAction::ProxyDecoy);

    // Expired token rejected.
    BindToken stale{sid, 0, 1, now - 120, {2, 2, 2, 2, 2, 2, 2, 2}};
    std::string cstale = "__Host-sid=" + kr.issue_cookie_value(stale);
    assert(gate.inspect_request("CONNECT", "connect-ip", "/api/v1/sync", cstale.c_str(), now).action == GateAction::ProxyDecoy);

    // Valid lane 0 accepted once; replay rejected.
    std::string multi_cookie = "theme=dark; " + c0 + "; lang=ru";
    auto r0 = gate.inspect_request("CONNECT", "connect-ip", "/api/v1/sync", multi_cookie.c_str(), now);
    assert(r0.action == GateAction::AcceptTunnel && r0.new_session && r0.lane == 0 && r0.epoch == 1);
    assert(gate.inspect_request("CONNECT", "connect-ip", "/api/v1/sync", multi_cookie.c_str(), now).action == GateAction::ProxyDecoy);

    // Tampered token rejected.
    std::string bad = c0;
    bad.back() = bad.back() == 'A' ? 'B' : 'A';
    assert(gate.inspect_request("CONNECT", "connect-ip", "/api/v1/sync", bad.c_str(), now).action == GateAction::ProxyDecoy);

    // Warm reserve lane 1 binds to existing session; duplicate epoch rejected; newer epoch accepted.
    BindToken t1{sid, 1, 1, now, {3, 3, 3, 3, 3, 3, 3, 3}};
    std::string c1 = "__Host-sid=" + kr.issue_cookie_value(t1);
    auto r1 = gate.inspect_request("CONNECT", "connect-ip", "/api/v1/sync", c1.c_str(), now);
    assert(r1.action == GateAction::AcceptTunnel && !r1.new_session && r1.lane == 1);

    BindToken t1_old{sid, 1, 1, now, {4, 4, 4, 4, 4, 4, 4, 4}};
    std::string c1_old = "__Host-sid=" + kr.issue_cookie_value(t1_old);
    assert(gate.inspect_request("CONNECT", "connect-ip", "/api/v1/sync", c1_old.c_str(), now).action == GateAction::ProxyDecoy);

    BindToken t1_new{sid, 1, 2, now, {5, 5, 5, 5, 5, 5, 5, 5}};
    std::string c1_new = "__Host-sid=" + kr.issue_cookie_value(t1_new);
    assert(gate.inspect_request("CONNECT", "connect-ip", "/api/v1/sync", c1_new.c_str(), now).action == GateAction::AcceptTunnel);

    // Authenticated POST native h3/h2 STREAM accepted; unauthenticated POST proxied to decoy.
    assert(gate.inspect_request("POST", "", "/api/v1/sync", nullptr, now).action == GateAction::ProxyDecoy);
    BindToken t_post{sid, 0, 2, now, {6, 6, 6, 6, 6, 6, 6, 6}};
    std::string c_post = "__Host-sid=" + kr.issue_cookie_value(t_post);
    auto rp = gate.inspect_request("POST", "", "/api/v1/sync", c_post.c_str(), now);
    assert(rp.action == GateAction::AcceptTunnel && !rp.new_session && rp.lane == 0 && rp.epoch == 2);

    // Match Go's per-lane 64-epoch sliding window: tolerate concurrent reordering,
    // reject duplicate epochs, and reject epochs 64 or more behind the high-water mark.
    BindToken t_high{sid, 0, 100, now, {7, 1, 1, 1, 1, 1, 1, 1}};
    std::string c_high = "__Host-sid=" + kr.issue_cookie_value(t_high);
    auto r_high = gate.inspect_request("CONNECT", "connect-ip", "/api/v1/sync", c_high.c_str(), now);
    assert(r_high.action == GateAction::AcceptTunnel && r_high.epoch == 100);

    BindToken t_recent{sid, 0, 99, now, {7, 2, 2, 2, 2, 2, 2, 2}};
    std::string c_recent = "__Host-sid=" + kr.issue_cookie_value(t_recent);
    auto r_recent = gate.inspect_request("CONNECT", "connect-ip", "/api/v1/sync", c_recent.c_str(), now);
    assert(r_recent.action == GateAction::AcceptTunnel && r_recent.epoch == 99);

    BindToken t_edge{sid, 0, 37, now, {7, 3, 3, 3, 3, 3, 3, 3}};
    std::string c_edge = "__Host-sid=" + kr.issue_cookie_value(t_edge);
    assert(gate.inspect_request("CONNECT", "connect-ip", "/api/v1/sync", c_edge.c_str(), now).action ==
           GateAction::AcceptTunnel);

    BindToken t_too_old{sid, 0, 36, now, {7, 4, 4, 4, 4, 4, 4, 4}};
    std::string c_too_old = "__Host-sid=" + kr.issue_cookie_value(t_too_old);
    assert(gate.inspect_request("CONNECT", "connect-ip", "/api/v1/sync", c_too_old.c_str(), now).action ==
           GateAction::ProxyDecoy);

    BindToken t_duplicate{sid, 0, 99, now, {7, 5, 5, 5, 5, 5, 5, 5}};
    std::string c_duplicate = "__Host-sid=" + kr.issue_cookie_value(t_duplicate);
    assert(gate.inspect_request("CONNECT", "connect-ip", "/api/v1/sync", c_duplicate.c_str(), now).action ==
           GateAction::ProxyDecoy);
}

void test_mss_clamp() {
    // Minimal IPv4 TCP SYN with MSS=1460.
    uint8_t pkt4[44]{};
    pkt4[0] = 0x45;  // IPv4, IHL=20
    pkt4[3] = 44;
    pkt4[9] = 6;     // TCP
    pkt4[20 + 12] = 0x60;  // TCP hdr = 24 bytes
    pkt4[20 + 13] = 0x02;  // SYN
    pkt4[20 + 20] = 2;     // MSS kind
    pkt4[20 + 21] = 4;     // MSS len
    pkt4[20 + 22] = 0x05; pkt4[20 + 23] = 0xb4;  // 1460
    uint16_t ck = inet_checksum(pkt4 + 20, 24);
    pkt4[20 + 16] = uint8_t(ck >> 8); pkt4[20 + 17] = uint8_t(ck & 0xff);
    assert(clamp_tcp_mss(pkt4, sizeof(pkt4), 1100));
    uint16_t mss = uint16_t((uint16_t(pkt4[42]) << 8) | pkt4[43]);
    assert(mss == 1060);
    assert(inet_checksum(pkt4 + 20, 24) == 0);
    assert(!clamp_tcp_mss(pkt4, sizeof(pkt4), 1100));  // idempotent

    // Minimal IPv6 TCP SYN with MSS=1440.
    uint8_t pkt6[64]{};
    pkt6[0] = 0x60;  // IPv6
    pkt6[5] = 24;
    pkt6[6] = 6;     // TCP
    pkt6[40 + 12] = 0x60;
    pkt6[40 + 13] = 0x02;
    pkt6[40 + 20] = 2; pkt6[40 + 21] = 4;
    pkt6[40 + 22] = 0x05; pkt6[40 + 23] = 0xa0;  // 1440
    ck = inet_checksum(pkt6 + 40, 24);
    pkt6[40 + 16] = uint8_t(ck >> 8); pkt6[40 + 17] = uint8_t(ck & 0xff);
    assert(clamp_tcp_mss(pkt6, sizeof(pkt6), 1100));
    mss = uint16_t((uint16_t(pkt6[62]) << 8) | pkt6[63]);
    assert(mss == 1040);
    assert(inet_checksum(pkt6 + 40, 24) == 0);

    // A NOP before MSS places its value at an odd TCP offset. Check both IP
    // versions with nonzero neighboring bytes so checksum word order matters.
    for (const size_t ip_hdr : {size_t(20), size_t(40)}) {
        uint8_t pkt[68]{};
        pkt[0] = ip_hdr == 20 ? 0x45 : 0x60;
        pkt[ip_hdr == 20 ? 9 : 6] = 6;
        uint8_t* tcp = pkt + ip_hdr;
        tcp[12] = 0x70;
        tcp[13] = 0x02;
        tcp[20] = 1;
        tcp[21] = 2;
        tcp[22] = 4;
        tcp[23] = 0x05;
        tcp[24] = 0xb4;
        tcp[25] = 1;
        tcp[26] = 1;
        ck = inet_checksum(tcp, 28);
        tcp[16] = uint8_t(ck >> 8);
        tcp[17] = uint8_t(ck);
        assert(inet_checksum(tcp, 28) == 0);
        assert(clamp_tcp_mss(pkt, ip_hdr + 28, 1100));
        mss = uint16_t((uint16_t(tcp[23]) << 8) | tcp[24]);
        assert(mss == 1100 - ip_hdr - 20);
        assert(tcp[22] == 4 && tcp[25] == 1);
        assert(inet_checksum(tcp, 28) == 0);
        assert(!clamp_tcp_mss(pkt, ip_hdr + 28, 1100));
    }
}

void pump_pair(Session& a, Session& b, uint64_t now, std::vector<DeliveredEvent>& ev_b,
               std::vector<DeliveredEvent>& ev_a, bool drop_lane0 = false,
               bool drop_lane0_after_16k = false, size_t* lane0_bytes = nullptr) {
    Frame f{};
    DeliveredEvent ev{};
    for (int step = 0; step < 8; ++step) {
        while (a.poll(now, f)) {
            if (drop_lane0 && f.path == 0) continue;
            if (drop_lane0_after_16k && f.path == 0 && lane0_bytes) {
                if (*lane0_bytes >= 16384) continue;
                *lane0_bytes += f.size;
            }
            if (b.receive(f.data, f.size, f.path, now, ev)) ev_b.push_back(ev);
        }
        while (b.poll(now, f)) {
            if (drop_lane0 && f.path == 0) continue;
            if (a.receive(f.data, f.size, f.path, now, ev)) ev_a.push_back(ev);
        }
    }
}

void test_sticky_auth_bulk_and_16k_migration() {
    uint8_t psk[psk_len]{};
    uint8_t sid[session_id_len]{};
    for (unsigned i = 0; i < psk_len; ++i) psk[i] = uint8_t(0x31 + i);
    for (unsigned i = 0; i < session_id_len; ++i) sid[i] = uint8_t(0xa0 + i);

    Session client, server;
    client.init_auth(psk, sid, false);
    server.init_auth(psk, sid, true);

    // Unbound lane MUST be rejected immediately.
    Frame junk{}; junk.size = 10; junk.data[0] = 0;
    DeliveredEvent ev{};
    assert(!server.receive(junk.data, junk.size, 0, 0, ev));
    assert(server.rejected_unbound() == 1);

    // Server registers accepted lanes from DecoyGate; client binds both lane 0 (h3) and lane 1 (h2 warm reserve).
    assert(server.register_lane(0, LaneKind::H3Udp, 1, 0));
    assert(server.register_lane(1, LaneKind::H2Tcp, 1, 0));
    Frame bind0{}, bind1{};
    assert(client.start_path_bind(0, 1, 0, bind0));
    assert(client.receive(bind0.data, bind0.size, 0, 0, ev) == false); // reflection rejected
    assert(!client.lane_stats(0).handshake_ok);
    assert(server.receive(bind0.data, bind0.size, 0, 10, ev));
    assert(client.start_path_bind(1, 1, 0, bind1));
    assert(server.receive(bind1.data, bind1.size, 1, 10, ev));

    std::vector<DeliveredEvent> ev_s, ev_c;
    pump_pair(client, server, 20, ev_s, ev_c);
    assert(client.lane_stats(0).handshake_ok);
    assert(client.lane_stats(1).handshake_ok);
    assert(client.active_lane() == 0);

    // Forged PATH_BIND proof rejected.
    uint8_t bad_bind[33]{};
    bad_bind[0] = static_cast<uint8_t>(FrameType::Control);
    bad_bind[8] = 99; bad_bind[10] = 22;
    bad_bind[11] = static_cast<uint8_t>(CtrlType::PathBind);
    bad_bind[12] = 2; bad_bind[16] = 1;
    assert(!server.receive(bad_bind, sizeof(bad_bind), 0, 25, ev));
    assert(server.rejected_unbound() == 2);

    // Verify sticky behavior: 10 consecutive stream chunks stay strictly on lane 0 (no round-robin!).
    Frame sf{};
    assert(client.open_stream(1, 30, sf) && sf.path == 0);
    assert(server.receive(sf.data, sf.size, sf.path, 35, ev));
    std::vector<uint8_t> sent_data;
    std::vector<uint8_t> recv_data;
    for (int i = 0; i < 20; ++i) {
        std::vector<uint8_t> chunk(1000, uint8_t(i + 1));
        assert(client.send_stream(1, chunk.data(), chunk.size(), 0, 40 + i, sf));
        assert(sf.path == 0);  // sticky!
        sent_data.insert(sent_data.end(), chunk.begin(), chunk.end());
        if (i < 16) {
            assert(server.receive(sf.data, sf.size, sf.path, 45 + i, ev));
            assert(ev.kind == DeliveredEvent::Kind::StreamData);
            recv_data.insert(recv_data.end(), ev.data, ev.data + ev.size);
        }
        // Chunks 16..19 dropped simulating a 16 KB freeze on lane 0!
    }
    // Server reports progress via StreamResume at 16KB; client still awaits bytes 16KB..20KB.
    Frame res{};
    assert(server.send_stream_resume(1, 70, res));
    assert(client.receive(res.data, res.size, 1, 75, ev) || true);
    assert(client.stream_tx_acked(1) == 16000);

    // Run a >32 KB bulk healthcheck on warm reserve lane 1 (h2/TCP) -> passes!
    Frame probe1{};
    assert(client.start_bulk_probe(1, bulk_probe_min, 80, probe1));
    assert(server.receive(probe1.data, probe1.size, 1, 85, ev));
    ev_s.clear(); ev_c.clear();
    for (uint64_t t = 90; t <= 160; t += 10) pump_pair(client, server, t, ev_s, ev_c, true);
    assert(client.lane_stats(1).bulk_32k_ok);
    bool saw_probe_done = false;
    for (const auto& e : ev_c) {
        if (e.kind == DeliveredEvent::Kind::BulkProbeDone && e.path == 1) {
            assert(e.size == 0 && e.offset >= 32768);
            saw_probe_done = true;
        }
    }
    assert(saw_probe_done);

    // Run a >32 KB bulk healthcheck on lane 0 that stalls right past 16 KB!
    Frame probe0{};
    assert(client.start_bulk_probe(0, bulk_probe_min, 200, probe0));
    assert(server.receive(probe0.data, probe0.size, 0, 205, ev));
    size_t l0_bytes = 0;
    ev_s.clear(); ev_c.clear();
    for (uint64_t t = 210; t <= 260; t += 5) {
        Frame pf{};
        while (server.poll(t, pf)) {
            if (pf.path == 0 && pf.data[0] == static_cast<uint8_t>(FrameType::BulkProbe)) {
                if (l0_bytes >= 16384) continue;  // simulate TSPU 16KB freeze!
                l0_bytes += pf.size;
            }
            if (client.receive(pf.data, pf.size, pf.path, t, ev)) ev_c.push_back(ev);
        }
        while (client.poll(t, pf)) {
            if (pf.path == 0 && pf.data[0] == static_cast<uint8_t>(FrameType::StreamData)) continue;
            if (server.receive(pf.data, pf.size, pf.path, t, ev)) ev_s.push_back(ev);
        }
    }
    assert(client.active_lane() == 0);
    // Wait past stall timeout (1200ms) -> client detects Stalled16K, migrates to lane 1 (h2), and replays missing bytes!
    ev_s.clear(); ev_c.clear();
    pump_pair(client, server, 1600, ev_s, ev_c, true);
    assert(client.lane_stats(0).stall_16k_count == 1);
    assert(client.active_lane() == 1);
    assert(client.migrations() >= 1);
    for (const auto& e : ev_s) {
        if (e.kind == DeliveredEvent::Kind::StreamData && e.id == 1) {
            recv_data.insert(recv_data.end(), e.data, e.data + e.size);
        }
    }
    assert(recv_data == sent_data);  // 100% lossless seamless migration after 16KB freeze!
}

void test_carrier_backpressure_and_burst_guard() {
    uint8_t psk[psk_len]{1};
    uint8_t sid[session_id_len]{2};
    Session c;
    c.init_auth(psk, sid);
    assert(c.register_lane(0, LaneKind::H3Udp, 1, 0));
    assert(c.register_lane(1, LaneKind::H2Tcp, 1, 0));

    // Carrier reports saturated cwnd -> send_stream applies backpressure immediately.
    uint8_t payload128[128]{};
    c.update_carrier(0, CarrierFeedback{40, 10, 4096, 4000, 1000000, 1100, true});
    Frame f{};
    assert(!c.send_stream(7, payload128, sizeof(payload128), 0, 10, f));  // 4000 + 144 > 4096
    c.update_carrier(0, CarrierFeedback{40, 10, 16384, 0, 1000000, 1100, true});
    assert(c.send_stream(7, payload128, sizeof(payload128), 0, 10, f));

    // Burst of 3 control timeouts in the SAME tick counts as ONE timeout round, NOT 3!
    Session cb;
    cb.init_auth(psk, sid);
    assert(cb.register_lane(0, LaneKind::H3Udp, 1, 0));
    assert(cb.register_lane(1, LaneKind::H2Tcp, 1, 0));
    cb.update_carrier(0, CarrierFeedback{40, 10, 16384, 0, 1000000, 1100, true});
    assert(cb.start_path_bind(0, 2, 100, f));
    assert(cb.start_path_bind(0, 3, 100, f));
    assert(cb.start_path_bind(0, 4, 100, f));
    // carrier srtt=40, rttvar=10 -> rto = 84ms
    assert(!cb.poll(183, f));
    assert(cb.poll(184, f));
    assert(cb.poll(184, f));
    assert(cb.poll(184, f));
    assert(cb.lane_stats(0).timeout_rounds == 1);
    assert(cb.active_lane() == 0);  // NOT kicked offline by a single burst!
}

void test_udp_and_l3_fragmentation() {
    uint8_t psk[psk_len]{9};
    uint8_t sid[session_id_len]{8};
    Session tx, rx;
    tx.init_auth(psk, sid);
    rx.init_auth(psk, sid);
    assert(tx.register_lane(0, LaneKind::H3Udp, 1, 0));
    assert(rx.register_lane(0, LaneKind::H3Udp, 1, 0));

    // Unreliable UDP datagram (zero outer ARQ overhead).
    uint8_t udp_msg[64]{};
    for (unsigned i = 0; i < 64; ++i) udp_msg[i] = uint8_t(i);
    Frame f{};
    assert(tx.send_udp(42, udp_msg, sizeof(udp_msg), 10, f));
    DeliveredEvent ev{};
    assert(rx.receive(f.data, f.size, 0, 12, ev));
    assert(ev.kind == DeliveredEvent::Kind::UdpDatagram && ev.id == 42 && ev.size == 64);
    assert(std::memcmp(ev.data, udp_msg, 64) == 0);

    // Bucket shaping mode pads short frames cleanly.
    tx.set_shaping(ShapingMode::Bucket);
    assert(tx.send_udp(42, udp_msg, 20, 15, f));
    assert(f.size == 128);
    assert(rx.receive(f.data, f.size, 0, 16, ev));
    assert(ev.kind == DeliveredEvent::Kind::UdpDatagram && ev.size == 20);

    // L3 fallback: 1500-byte IP packet fragments into 2 frames, reassembles out-of-order.
    uint8_t big_ip[1500]{};
    big_ip[0] = 0x45;
    big_ip[9] = 1;  // ICMP
    for (size_t i = 20; i < sizeof(big_ip); ++i) big_ip[i] = uint8_t(i % 251);
    Frame out2[2]{};
    assert(tx.send_ip(big_ip, sizeof(big_ip), 20, out2) == 2);
    assert(!rx.receive(out2[1].data, out2[1].size, 0, 22, ev));  // second frag arrives first
    assert(rx.receive(out2[0].data, out2[0].size, 0, 23, ev));
    assert(ev.kind == DeliveredEvent::Kind::IpPacket && ev.size == 1500);
    assert(std::memcmp(ev.data, big_ip, 1500) == 0);

    // Incomplete fragment expires cleanly after frag_timeout_ms (250ms).
    assert(tx.send_ip(big_ip, sizeof(big_ip), 50, out2) == 2);
    assert(!rx.receive(out2[0].data, out2[0].size, 0, 52, ev));
    assert(!rx.poll(302, f));
    assert(rx.frag_drops() == 1);
}

}  // namespace

void test_review_defects_1_to_6() {
    uint8_t psk[psk_len]{};
    uint8_t sid[session_id_len]{};
    for (unsigned i = 0; i < psk_len; ++i) psk[i] = uint8_t(0x55 + i);
    for (unsigned i = 0; i < session_id_len; ++i) sid[i] = uint8_t(0xc0 + i);

    Session c, s;
    c.init_auth(psk, sid, false);
    s.init_auth(psk, sid, true);
    assert(c.register_lane(0, LaneKind::H3Udp, 1, 0));
    assert(c.register_lane(1, LaneKind::H2Tcp, 1, 0));
    assert(s.register_lane(0, LaneKind::H3Udp, 1, 0));
    assert(s.register_lane(1, LaneKind::H2Tcp, 1, 0));

    // Defect 1: Lost StreamData recovers on same lane via auto StreamResume (no migration needed).
    Frame f{};
    DeliveredEvent ev{};
    std::vector<uint8_t> sent, recv;
    assert(c.open_stream(10, 10, f));
    assert(s.receive(f.data, f.size, 0, 11, ev));
    for (int i = 0; i < 4; ++i) {
        std::vector<uint8_t> chunk(1000, uint8_t(0x10 + i));
        assert(c.send_stream(10, chunk.data(), chunk.size(), 0, 20 + i, f));
        sent.insert(sent.end(), chunk.begin(), chunk.end());
        if (i == 1) continue;  // drop chunk #1
        if (s.receive(f.data, f.size, 0, 25 + i, ev) && ev.kind == DeliveredEvent::Kind::StreamData) {
            recv.insert(recv.end(), ev.data, ev.data + ev.size);
        }
    }
    std::vector<DeliveredEvent> ev_s, ev_c;
    for (uint64_t t = 30; t <= 120; t += 10) pump_pair(c, s, t, ev_s, ev_c);
    for (const auto& e : ev_s) {
        if (e.kind == DeliveredEvent::Kind::StreamData && e.id == 10) {
            recv.insert(recv.end(), e.data, e.data + e.size);
        }
    }
    assert(recv == sent);
    assert(c.active_lane() == 0);
    assert(c.migrations() == 0);

    // Defect 2: Cannot overrun the 64 KB unacked replay buffer.
    Session c2, s2;
    c2.init_auth(psk, sid, false);
    s2.init_auth(psk, sid, true);
    assert(c2.register_lane(0, LaneKind::H3Udp, 1, 0));
    assert(s2.register_lane(0, LaneKind::H3Udp, 1, 0));
    std::vector<uint8_t> full(1024, 0xAB);
    for (int i = 0; i < 64; ++i) {
        assert(c2.send_stream(1, full.data(), full.size(), 0, 10, f));
        if (i < 32) assert(s2.receive(f.data, f.size, 0, 11, ev));
    }
    assert(!c2.send_stream(1, full.data(), 1, 0, 10, f));  // blocked at 64 KB unacked!
    Frame rf2{};
    assert(s2.send_stream_resume(1, 12, rf2));
    c2.receive(rf2.data, rf2.size, 0, 13, ev);
    assert(c2.stream_tx_acked(1) == 32768);
    assert(c2.send_stream(1, full.data(), 1024, 0, 14, f));  // space freed cleanly!

    // Defect 3: >16 sequential FIN-closed streams reuse slots cleanly (tx_fin_pending cleared).
    Session c3b, s3b;
    c3b.init_auth(psk, sid, false);
    s3b.init_auth(psk, sid, true);
    assert(c3b.register_lane(0, LaneKind::H3Udp, 1, 0));
    assert(s3b.register_lane(0, LaneKind::H3Udp, 1, 0));
    for (uint32_t st_id = 100; st_id < 124; ++st_id) {
        uint8_t msg[32]{uint8_t(st_id)};
        assert(c3b.send_stream(st_id, msg, sizeof(msg), static_cast<uint8_t>(StreamFlag::Open), st_id, f));
        assert(s3b.receive(f.data, f.size, 0, st_id, ev));
        assert(c3b.send_stream(st_id, msg, sizeof(msg), static_cast<uint8_t>(StreamFlag::Fin), st_id, f));
        assert(s3b.receive(f.data, f.size, 0, st_id, ev));
        Frame rf_c{}, rf_s{};
        assert(s3b.send_stream(st_id, msg, sizeof(msg), static_cast<uint8_t>(StreamFlag::Fin), st_id, rf_s));
        assert(c3b.receive(rf_s.data, rf_s.size, 0, st_id, ev));
        assert(c3b.send_stream_resume(st_id, st_id, rf_c));
        assert(s3b.send_stream_resume(st_id, st_id, rf_s));
        c3b.receive(rf_s.data, rf_s.size, 0, st_id, ev);
        s3b.receive(rf_c.data, rf_c.size, 0, st_id, ev);
    }

    // Defect 4: Realistic keep-alive (client sent 200 B request, server auto-ACKed it, sent 16 KB response, then 5 s idle) MUST NOT trigger Stalled16K.
    Session c4, s4;
    c4.init_auth(psk, sid, false);
    s4.init_auth(psk, sid, true);
    assert(c4.register_lane(0, LaneKind::H3Udp, 1, 0));
    assert(c4.register_lane(1, LaneKind::H2Tcp, 1, 0));
    assert(s4.register_lane(0, LaneKind::H3Udp, 1, 0));
    assert(s4.register_lane(1, LaneKind::H2Tcp, 1, 0));
    std::vector<uint8_t> req(200, 0x51);
    assert(c4.send_stream(5, req.data(), req.size(), static_cast<uint8_t>(StreamFlag::Open), 10, f));
    assert(s4.receive(f.data, f.size, 0, 11, ev));
    // Server auto-ACKs request via poll() at t=35 (20 ms timer), client clears tx_next > tx_acked.
    ev_s.clear(); ev_c.clear();
    pump_pair(c4, s4, 35, ev_s, ev_c);
    assert(c4.stream_tx_acked(5) == 200);
    for (int i = 0; i < 16; ++i) {
        std::vector<uint8_t> chunk(1000, uint8_t(i));
        assert(s4.send_stream(5, chunk.data(), chunk.size(), 0, 40 + i, f));
        assert(c4.receive(f.data, f.size, 0, 45 + i, ev));
    }
    // Drain client's auto-ACK for the 16 KB response + server's 4 ms Control ACK, then wait 5000 ms idle.
    pump_pair(c4, s4, 80, ev_s, ev_c);
    pump_pair(c4, s4, 90, ev_s, ev_c);
    assert(!c4.poll(5000, f));
    assert(c4.lane_stats(0).stall_16k_count == 0);
    assert(c4.active_lane() == 0);

    // Defect 5 & 6: cwnd backpressure + pacing + concurrent per-lane BulkProbe + duplicate chunk dedup.
    Session c5, s5;
    c5.init_auth(psk, sid, false);
    s5.init_auth(psk, sid, true);
    assert(c5.register_lane(0, LaneKind::H3Udp, 1, 0));
    assert(c5.register_lane(1, LaneKind::H2Tcp, 1, 0));
    assert(s5.register_lane(0, LaneKind::H3Udp, 1, 0));
    assert(s5.register_lane(1, LaneKind::H2Tcp, 1, 0));

    Frame p0{}, p1{};
    assert(c5.start_bulk_probe(0, bulk_probe_min, 10, p0));
    assert(s5.receive(p0.data, p0.size, 0, 11, ev));
    assert(c5.start_bulk_probe(1, bulk_probe_min, 10, p1));
    assert(s5.receive(p1.data, p1.size, 1, 11, ev));

    // Saturate cwnd on server -> poll emits NO BulkProbe frames on lane 0 while congested.
    s5.update_carrier(0, CarrierFeedback{40, 10, 1000, 1000, 1000000, 1100, true});
    s5.update_carrier(1, CarrierFeedback{40, 10, 1000, 1000, 1000000, 1100, true});
    assert(!s5.poll(12, f));

    // Release cwnd -> verify pacing caps burst at 6 chunks per 5 ms window on each lane.
    s5.update_carrier(0, CarrierFeedback{40, 10, 65536, 0, 1000000, 1100, true});
    s5.update_carrier(1, CarrierFeedback{40, 10, 65536, 0, 1000000, 1100, true});
    unsigned emitted_t12 = 0;
    Frame dup_chunk{};
    while (s5.poll(12, f)) {
        if (f.data[0] == static_cast<uint8_t>(FrameType::BulkProbe)) {
            ++emitted_t12;
            if (f.path == 0 && dup_chunk.size == 0) dup_chunk = f;
            c5.receive(f.data, f.size, f.path, 12, ev);
        }
    }
    assert(emitted_t12 == 12);  // 6 on lane 0 + 6 on lane 1, paced!
    assert(dup_chunk.size > 0);
    // Duplicate chunk must not double-count probe_rx.
    assert(!c5.receive(dup_chunk.data, dup_chunk.size, 0, 13, ev));
    assert(!c5.receive(dup_chunk.data, dup_chunk.size, 0, 14, ev));
    // Finish both concurrent probes cleanly.
    for (uint64_t t = 20; t <= 100; t += 5) {
        while (s5.poll(t, f)) {
            if (c5.receive(f.data, f.size, f.path, t, ev)) {
                if (ev.kind == DeliveredEvent::Kind::BulkProbeDone) {
                    assert(ev.offset == bulk_probe_min);
                }
            }
        }
        while (c5.poll(t, f)) {
            s5.receive(f.data, f.size, f.path, t, ev);
        }
    }
    assert(c5.lane_stats(0).bulk_32k_ok);
    assert(c5.lane_stats(1).bulk_32k_ok);
}

void test_review_items_a_to_d() {
    uint8_t psk[psk_len]{};
    uint8_t sid[session_id_len]{};
    for (unsigned i = 0; i < psk_len; ++i) psk[i] = uint8_t(0x71 + i);
    for (unsigned i = 0; i < session_id_len; ++i) sid[i] = uint8_t(0xd0 + i);
    Frame f{};
    DeliveredEvent ev{};

    // A: Clean 100 KB upload (> 64 KB replay cap) with ZERO manual send_stream_resume and an in-flight tail.
    Session ca, sa;
    ca.init_auth(psk, sid, false);
    sa.init_auth(psk, sid, true);
    assert(ca.register_lane(0, LaneKind::H3Udp, 1, 0));
    assert(sa.register_lane(0, LaneKind::H3Udp, 1, 0));
    std::vector<uint8_t> sent_a, recv_a;
    std::vector<DeliveredEvent> ev_s, ev_c;
    std::vector<Frame> inflight_a;
    unsigned spurious_replays = 0;
    for (int i = 0; i < 100; ++i) {
        std::vector<uint8_t> chunk(1000, uint8_t(i % 251));
        sent_a.insert(sent_a.end(), chunk.begin(), chunk.end());
        assert(ca.send_stream(1, chunk.data(), chunk.size(), 0, uint64_t(10 + i), f));
        inflight_a.push_back(f);
        // Keep an 8-chunk in-flight lead so every 16 KB auto-ACK arrives with acked < tx_next.
        if (inflight_a.size() > 8) {
            Frame df = inflight_a.front();
            inflight_a.erase(inflight_a.begin());
            if (sa.receive(df.data, df.size, 0, uint64_t(10 + i), ev) &&
                ev.kind == DeliveredEvent::Kind::StreamData) {
                recv_a.insert(recv_a.end(), ev.data, ev.data + ev.size);
            }
        }
        for (int step = 0; step < 4; ++step) {
            while (sa.poll(uint64_t(10 + i), f)) {
                if (ca.receive(f.data, f.size, f.path, uint64_t(10 + i), ev)) ev_c.push_back(ev);
            }
            while (ca.poll(uint64_t(10 + i), f)) {
                if (f.data[0] == static_cast<uint8_t>(FrameType::StreamData)) ++spurious_replays;
                if (sa.receive(f.data, f.size, f.path, uint64_t(10 + i), ev)) ev_s.push_back(ev);
            }
        }
    }
    for (const auto& df : inflight_a) {
        if (sa.receive(df.data, df.size, 0, 115, ev) && ev.kind == DeliveredEvent::Kind::StreamData) {
            recv_a.insert(recv_a.end(), ev.data, ev.data + ev.size);
        }
    }
    assert(recv_a == sent_a);
    for (int step = 0; step < 4; ++step) {
        while (sa.poll(140, f)) ca.receive(f.data, f.size, f.path, 140, ev);
        while (ca.poll(140, f)) {
            if (f.data[0] == static_cast<uint8_t>(FrameType::StreamData)) ++spurious_replays;
            sa.receive(f.data, f.size, f.path, 140, ev);
        }
    }
    assert(ca.stream_tx_acked(1) == 100000);
    assert(spurious_replays == 0);
    assert(ca.inflight_ctrl() == 0);

    // B1: Tail loss (drop final chunk #3, no later frames) recovers via tail-loss timer.
    Session cb, sb;
    cb.init_auth(psk, sid, false);
    sb.init_auth(psk, sid, true);
    assert(cb.register_lane(0, LaneKind::H3Udp, 1, 0));
    assert(sb.register_lane(0, LaneKind::H3Udp, 1, 0));
    std::vector<uint8_t> sent_b, recv_b;
    for (int i = 0; i < 4; ++i) {
        std::vector<uint8_t> chunk(500, uint8_t(0x20 + i));
        sent_b.insert(sent_b.end(), chunk.begin(), chunk.end());
        assert(cb.send_stream(2, chunk.data(), chunk.size(), 0, 10, f));
        if (i < 3) {
            assert(sb.receive(f.data, f.size, 0, 11, ev));
            recv_b.insert(recv_b.end(), ev.data, ev.data + ev.size);
        }
        // Chunk #3 (the tail) is silently dropped.
    }
    ev_s.clear(); ev_c.clear();
    for (uint64_t t = 40; t <= 400; t += 20) pump_pair(cb, sb, t, ev_s, ev_c);
    for (const auto& e : ev_s) {
        if (e.kind == DeliveredEvent::Kind::StreamData && e.id == 2) {
            recv_b.insert(recv_b.end(), e.data, e.data + e.size);
        }
    }
    assert(recv_b == sent_b);

    // B2: FIN-only loss (data delivered & ACKed with fin_acked=0, 0-byte FIN dropped) replays FIN.
    Session cf, sf;
    cf.init_auth(psk, sid, false);
    sf.init_auth(psk, sid, true);
    assert(cf.register_lane(0, LaneKind::H3Udp, 1, 0));
    assert(sf.register_lane(0, LaneKind::H3Udp, 1, 0));
    uint8_t body[100]{0x42};
    assert(cf.send_stream(3, body, sizeof(body), 0, 10, f));
    assert(sf.receive(f.data, f.size, 0, 11, ev));
    // Drop the 0-byte FIN-only frame.
    Frame fin_drop{};
    assert(cf.send_stream(3, nullptr, 0, static_cast<uint8_t>(StreamFlag::Fin), 12, fin_drop));
    // First auto-ACK arrives with fin_acked=0 (does not trigger immediate replay); tail-loss timer replays 0-byte FIN -> fin_acked=1.
    bool saw_fin = false;
    ev_s.clear(); ev_c.clear();
    for (uint64_t t = 40; t <= 340; t += 20) pump_pair(cf, sf, t, ev_s, ev_c);
    for (const auto& e : ev_s) {
        if (e.kind == DeliveredEvent::Kind::StreamData && e.id == 3 &&
            (e.flags & static_cast<uint8_t>(StreamFlag::Fin))) {
            saw_fin = true;
        }
    }
    assert(saw_fin);
    assert(cf.active_streams() == 0);
    // Advance past half_close_timeout_ms so unidirectional RX side releases its slot and tombstones sid=3.
    while (sf.poll(2500, f)) {}
    assert(sf.active_streams() == 0);
    // C: Stream resurrection guard — late duplicate off=0 for closed sid=3 MUST be rejected on both sides.
    Frame dup0{};
    dup0.data[0] = static_cast<uint8_t>(FrameType::StreamData);
    dup0.data[4] = 3;  // sid=3
    dup0.data[15] = 10;
    dup0.size = 26;
    assert(!sf.receive(dup0.data, dup0.size, 0, 2600, ev));
    assert(!cf.receive(dup0.data, dup0.size, 0, 2600, ev));

    // D: Replay pacing caps bursts to 6 chunks per 5 ms even when cwnd_bytes == 0.
    Session cd, sd;
    cd.init_auth(psk, sid, false);
    sd.init_auth(psk, sid, true);
    assert(cd.register_lane(0, LaneKind::H3Udp, 1, 0));
    assert(sd.register_lane(0, LaneKind::H3Udp, 1, 0));
    for (int i = 0; i < 12; ++i) {
        std::vector<uint8_t> chunk(1100, uint8_t(i));
        assert(cd.send_stream(7, chunk.data(), chunk.size(), 0, 10, f));
    }
    // Trigger tail-loss replay at t=300 with cwnd_bytes==0 -> at most 6 chunks emitted in one tick.
    unsigned replayed = 0;
    while (cd.poll(300, f)) {
        if (f.data[0] == static_cast<uint8_t>(FrameType::StreamData)) ++replayed;
    }
    assert(replayed == 6);
    replayed = 0;
    while (cd.poll(302, f)) {
        if (f.data[0] == static_cast<uint8_t>(FrameType::StreamData)) ++replayed;
    }
    assert(replayed == 0);
    while (cd.poll(305, f)) {
        if (f.data[0] == static_cast<uint8_t>(FrameType::StreamData)) ++replayed;
    }
    assert(replayed == 6);
}

void test_review_fixes_1_to_5() {
    uint8_t psk[psk_len]{};
    uint8_t sid[session_id_len]{};
    for (unsigned i = 0; i < psk_len; ++i) psk[i] = uint8_t(0x91 + i);
    for (unsigned i = 0; i < session_id_len; ++i) sid[i] = uint8_t(0xe0 + i);
    Frame f{};
    DeliveredEvent ev{};

    // 1) Duplicate data re-ACK on active stream (rate-limited to 50 ms).
    Session c1, s1;
    c1.init_auth(psk, sid, false);
    s1.init_auth(psk, sid, true);
    assert(c1.register_lane(0, LaneKind::H3Udp, 1, 0));
    assert(s1.register_lane(0, LaneKind::H3Udp, 1, 0));
    uint8_t payload[64]{0x5A};
    Frame first_chunk{};
    assert(c1.send_stream(1, payload, sizeof(payload), 0, 10, first_chunk));
    assert(s1.receive(first_chunk.data, first_chunk.size, 0, 11, ev));
    // Drop the initial auto-ACK, then resend duplicate chunk.
    unsigned acks = 0;
    while (s1.poll(35, f)) {
        if (f.data[0] == static_cast<uint8_t>(FrameType::StreamAck)) ++acks;
    }
    assert(acks == 1);
    assert(!s1.receive(first_chunk.data, first_chunk.size, 0, 40, ev));
    acks = 0;
    while (s1.poll(40, f)) {
        if (f.data[0] == static_cast<uint8_t>(FrameType::StreamAck)) ++acks;
    }
    assert(acks == 1);
    // Second duplicate within 50 ms is rate-limited.
    assert(!s1.receive(first_chunk.data, first_chunk.size, 0, 60, ev));
    acks = 0;
    while (s1.poll(60, f)) {
        if (f.data[0] == static_cast<uint8_t>(FrameType::StreamAck)) ++acks;
    }
    assert(acks == 0);

    // 2) Lost FIN ACK -> server closes into TIME_WAIT tombstone -> client tail-loss resends FIN -> tombstone re-ACKs without resurrection.
    Session c2, s2;
    c2.init_auth(psk, sid, false);
    s2.init_auth(psk, sid, true);
    assert(c2.register_lane(0, LaneKind::H3Udp, 1, 0));
    assert(s2.register_lane(0, LaneKind::H3Udp, 1, 0));
    Frame fin_frame{};
    assert(c2.send_stream(5, payload, sizeof(payload), static_cast<uint8_t>(StreamFlag::Fin), 10, fin_frame));
    assert(s2.receive(fin_frame.data, fin_frame.size, 0, 11, ev));
    // Drop server's FIN ACK.
    unsigned fin_ack_dropped = 0;
    while (s2.poll(12, f)) {
        if (f.data[0] == static_cast<uint8_t>(FrameType::StreamAck)) ++fin_ack_dropped;
    }
    assert(fin_ack_dropped == 1);
    // Server releases stream into tombstone after half_close_timeout_ms.
    while (s2.poll(2100, f)) {}
    assert(s2.active_streams() == 0);
    // Client resends duplicate FIN; server MUST re-ACK from tombstone without resurrecting.
    assert(!s2.receive(fin_frame.data, fin_frame.size, 0, 2200, ev));
    assert(s2.active_streams() == 0);
    bool got_tombstone_ack = false;
    while (s2.poll(2200, f)) {
        if (f.data[0] == static_cast<uint8_t>(FrameType::StreamAck)) {
            got_tombstone_ack = true;
            c2.receive(f.data, f.size, 0, 2205, ev);
        }
    }
    assert(got_tombstone_ack);
    assert(c2.active_streams() == 0);

    // 3) Tail-loss retry limit: dead peer drops everything -> sender emits Reset and closes stream.
    Session c3;
    c3.init_auth(psk, sid, false);
    assert(c3.register_lane(0, LaneKind::H3Udp, 1, 0));
    assert(c3.send_stream(9, payload, sizeof(payload), 0, 0, f));
    assert(c3.active_streams() == 1);
    bool saw_reset = false;
    for (uint64_t t = 50; t <= 20000; t += 50) {
        while (c3.poll(t, f)) {
            if (f.data[0] == static_cast<uint8_t>(FrameType::StreamData) &&
                (f.data[13] & static_cast<uint8_t>(StreamFlag::Reset))) {
                saw_reset = true;
            }
        }
        if (saw_reset) break;
    }
    assert(saw_reset);
    assert(c3.active_streams() == 0);
    // Stops retransmitting after Reset.
    assert(!c3.poll(25000, f));

    // 4) Monotonic tombstone watermark: >64 closed streams + past TTL still rejects sid=1; active sid=81 stays alive.
    Session c4, s4;
    c4.init_auth(psk, sid, false);
    s4.init_auth(psk, sid, true);
    assert(c4.register_lane(0, LaneKind::H3Udp, 1, 0));
    assert(s4.register_lane(0, LaneKind::H3Udp, 1, 0));
    for (uint32_t id = 1; id <= 80; ++id) {
        uint64_t t = uint64_t(id) * 10;
        assert(c4.send_stream(id, payload, 8, static_cast<uint8_t>(StreamFlag::Fin), t, f));
        assert(s4.receive(f.data, f.size, 0, t, ev));
        while (s4.poll(t, f)) c4.receive(f.data, f.size, 0, t, ev);
        while (s4.poll(t + half_close_timeout_ms + 10, f)) {}
    }
    assert(s4.active_streams() == 0);
    assert(c4.active_streams() == 0);
    // Advance well past tombstone_ttl_ms; sid=1 MUST still be rejected by watermark.
    uint64_t late_t = 80 * 10 + half_close_timeout_ms + tombstone_ttl_ms + 5000;
    Frame late_dup{};
    late_dup.data[0] = static_cast<uint8_t>(FrameType::StreamData);
    late_dup.data[4] = 1;  // sid=1
    late_dup.data[15] = 4;
    late_dup.size = 20;
    assert(!s4.receive(late_dup.data, late_dup.size, 0, late_t, ev));
    // Keep sid=81 active while 82..90 close; sid=81 must remain active until closed.
    assert(c4.send_stream(81, payload, 8, 0, late_t, f));
    assert(s4.receive(f.data, f.size, 0, late_t, ev));
    for (uint32_t id = 82; id <= 90; ++id) {
        uint64_t t = late_t + uint64_t(id - 81) * 10;
        assert(c4.send_stream(id, payload, 8, static_cast<uint8_t>(StreamFlag::Fin), t, f));
        assert(s4.receive(f.data, f.size, 0, t, ev));
        while (s4.poll(t, f)) c4.receive(f.data, f.size, 0, t, ev);
        while (s4.poll(t + half_close_timeout_ms + 10, f)) {}
    }
    assert(s4.active_streams() == 1);
    assert(c4.active_streams() == 1);
    assert(s4.stream_rx_offset(81) == 8);

    // 5) Unidirectional RX slot reuse: 20 sequential uni-streams (> max_streams = 16).
    Session c5, s5;
    c5.init_auth(psk, sid, false);
    s5.init_auth(psk, sid, true);
    assert(c5.register_lane(0, LaneKind::H3Udp, 1, 0));
    assert(s5.register_lane(0, LaneKind::H3Udp, 1, 0));
    for (uint32_t id = 200; id < 220; ++id) {
        uint64_t t = uint64_t(id) * 10;
        assert(c5.send_stream(id, payload, 16, static_cast<uint8_t>(StreamFlag::Fin), t, f));
        assert(s5.receive(f.data, f.size, 0, t, ev));
        while (s5.poll(t, f)) c5.receive(f.data, f.size, 0, t, ev);
        while (s5.poll(t + half_close_timeout_ms + 10, f)) {}
    }
    assert(s5.active_streams() == 0);
    assert(c5.active_streams() == 0);

    // 6) BulkProbe rejects oversized total (> max_probe_bytes) and out-of-range chunk index (>= 64).
    Session sb_bad;
    sb_bad.init_auth(psk, sid, true);
    assert(sb_bad.register_lane(0, LaneKind::H3Udp, 1, 0));
    uint8_t bad_probe[32]{};
    bad_probe[0] = static_cast<uint8_t>(FrameType::BulkProbe);
    bad_probe[1] = 0;       // lane 0
    bad_probe[5] = 1;       // pid = 1
    bad_probe[10] = 0xFF;   // total = 0xFF000000 > max_probe_bytes
    bad_probe[15] = 16;     // plen = 16
    assert(!sb_bad.receive(bad_probe, sizeof(bad_probe), 0, 10, ev));
}

void test_long_stream_does_not_wrap_stall_counter() {
    // Both contiguous and overlapping data must stay past the stall window
    // after receiving more than 4 GiB, without allocating a 4 GiB buffer.
    for (bool overlapping : {true, false}) {
        uint8_t key[psk_len]{};
        uint8_t sid[session_id_len]{};
        Session session;
        session.init_auth(key, sid, false);
        assert(session.register_lane(0, LaneKind::H3Udp, 1, 0));
        assert(session.register_lane(1, LaneKind::H2Tcp, 1, 0));
        Frame out{};
        assert(session.open_stream(1, 0, out));
        const uint8_t byte = 0;
        assert(session.send_stream(1, &byte, 1, 0, 0, out));

        Frame in{};
        in.data[0] = static_cast<uint8_t>(FrameType::StreamData);
        in.data[4] = 1;
        const uint64_t target = (uint64_t{1} << 32) + 16384;
        uint64_t received = 0;
        DeliveredEvent ev{};
        while (received < target) {
            const unsigned overlap = overlapping && received ? 1 : 0;
            const uint16_t chunk = uint16_t(std::min<uint64_t>(target - received, max_chunk - overlap));
            const uint64_t offset = received - overlap;
            for (unsigned j = 0; j < 8; ++j) in.data[12 - j] = uint8_t(offset >> (j * 8));
            in.data[13] = received ? 0 : static_cast<uint8_t>(StreamFlag::Open);
            in.data[14] = uint8_t((chunk + overlap) >> 8);
            in.data[15] = uint8_t(chunk + overlap);
            assert(session.receive(in.data, 16 + chunk + overlap, 0, 1, ev));
            assert(ev.size == chunk);
            received += chunk;
        }
        assert(session.stream_rx_offset(1) == target);
        session.poll(1201, out);
        assert(session.lane_stats(0).stall_16k_count == 0);
        assert(session.active_lane() == 0);
    }
}

int main() {
    static_assert(sizeof(Session) <= 4096, "Session must stay stack-safe on 1MB Windows stacks");
    test_crypto_vectors();
    test_decoy_gate();
    test_mss_clamp();
    test_sticky_auth_bulk_and_16k_migration();
    test_carrier_backpressure_and_burst_guard();
    test_udp_and_l3_fragmentation();
    test_review_defects_1_to_6();
    test_review_items_a_to_d();
    test_review_fixes_1_to_5();
    test_long_stream_does_not_wrap_stall_counter();
    std::printf("l3ap/2 core OK (sizeof(Session)=%zu)\n", sizeof(Session));
    return 0;
}
