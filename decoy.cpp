#include "decoy.hpp"
#include <algorithm>
#include <cstring>

namespace l3ap {
namespace {

uint32_t read_be32(const uint8_t* p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

void write_be32(uint8_t* p, uint32_t v) {
    p[0] = uint8_t(v >> 24);
    p[1] = uint8_t(v >> 16);
    p[2] = uint8_t(v >> 8);
    p[3] = uint8_t(v);
}

constexpr char kInfoToken[] = "l3ap/2/token-mac";
constexpr char kInfoMask[] = "l3ap/2/token-mask";
constexpr char kInfoBind[] = "l3ap/2/path-bind";
constexpr char kCookiePrefix[] = "__Host-sid=";
constexpr uint32_t kSessionIdleSec = 600;

bool eq_ci_ascii(const char* a, const char* b) {
    if (!a || !b) return false;
    while (*a && *b) {
        unsigned char ca = static_cast<unsigned char>(*a++);
        unsigned char cb = static_cast<unsigned char>(*b++);
        if (ca >= 'A' && ca <= 'Z') ca = static_cast<unsigned char>(ca + 32);
        if (cb >= 'A' && cb <= 'Z') cb = static_cast<unsigned char>(cb + 32);
        if (ca != cb) return false;
    }
    return *a == *b;
}

bool extract_cookie_sid(const char* header, const char*& val, size_t& val_len) {
    val = nullptr;
    val_len = 0;
    if (!header) return false;
    const size_t pfx = sizeof(kCookiePrefix) - 1;
    const char* cur = header;
    while (*cur) {
        while (*cur == ' ' || *cur == '\t' || *cur == ';') ++cur;
        if (!*cur) break;
        const char* end = cur;
        while (*end && *end != ';') ++end;
        if (size_t(end - cur) > pfx && std::memcmp(cur, kCookiePrefix, pfx) == 0) {
            const char* s = cur + pfx;
            const char* e = end;
            while (e > s && (e[-1] == ' ' || e[-1] == '\t')) --e;
            val = s;
            val_len = size_t(e - s);
            return true;
        }
        cur = end;
    }
    return false;
}

bool within_skew(uint32_t now_sec, uint32_t ts_sec) {
    uint32_t diff = now_sec >= ts_sec ? now_sec - ts_sec : ts_sec - now_sec;
    return diff <= auth_skew_sec;
}

bool check_and_mark_epoch(bool& seen, uint32_t& max_epoch, uint64_t& mask, uint32_t epoch) {
    if (!seen) {
        seen = true;
        max_epoch = epoch;
        mask = 1;
        return true;
    }
    if (epoch > max_epoch) {
        uint32_t shift = epoch - max_epoch;
        mask = shift >= 64 ? 1 : (mask << shift) | 1;
        max_epoch = epoch;
        return true;
    }
    uint32_t diff = max_epoch - epoch;
    if (diff >= 64) return false;
    uint64_t bit = uint64_t{1} << diff;
    if (mask & bit) return false;
    mask |= bit;
    return true;
}

}  // namespace

void KeyRing::init(const uint8_t psk[psk_len]) {
    hkdf_sha256(nullptr, 0, psk, psk_len, reinterpret_cast<const uint8_t*>(kInfoToken),
                sizeof(kInfoToken) - 1, token_key_, sha256_len);
    hkdf_sha256(nullptr, 0, psk, psk_len, reinterpret_cast<const uint8_t*>(kInfoMask),
                sizeof(kInfoMask) - 1, mask_key_, sha256_len);
}

std::string KeyRing::issue_cookie_value(const BindToken& tok) const {
    uint8_t plain[token_plain_len]{};
    std::memcpy(plain, tok.session_id.data(), session_id_len);
    plain[session_id_len] = tok.lane;
    write_be32(plain + session_id_len + 1, tok.epoch);
    write_be32(plain + session_id_len + 5, tok.ts_sec);

    uint8_t stream[sha256_len]{};
    hmac_sha256(mask_key_, sha256_len, tok.nonce.data(), token_nonce_len, stream);

    uint8_t bin[token_bin_len]{};
    std::memcpy(bin, tok.nonce.data(), token_nonce_len);
    for (size_t i = 0; i < token_plain_len; ++i) {
        bin[token_nonce_len + i] = uint8_t(plain[i] ^ stream[i]);
    }
    uint8_t mac[sha256_len]{};
    hmac_sha256(token_key_, sha256_len, bin, token_nonce_len + token_plain_len, mac);
    std::memcpy(bin + token_nonce_len + token_plain_len, mac, token_tag_len);
    return b64url_encode(bin, token_bin_len);
}

bool KeyRing::open_cookie_value(const char* b64, size_t len, BindToken& out,
                                uint8_t tag_out[token_tag_len]) const {
    uint8_t bin[token_bin_len]{};
    size_t written = 0;
    bool decoded = b64 && len == 66 && b64url_decode(b64, len, bin, sizeof(bin), written) &&
                   written == token_bin_len;
    // Always evaluate HMAC over a fixed-size buffer to keep rejection timing uniform.
    uint8_t mac[sha256_len]{};
    hmac_sha256(token_key_, sha256_len, bin, token_nonce_len + token_plain_len, mac);
    bool mac_ok = ct_equal(mac, bin + token_nonce_len + token_plain_len, token_tag_len);
    if (!decoded || !mac_ok) return false;

    uint8_t stream[sha256_len]{};
    hmac_sha256(mask_key_, sha256_len, bin, token_nonce_len, stream);
    uint8_t plain[token_plain_len]{};
    for (size_t i = 0; i < token_plain_len; ++i) {
        plain[i] = uint8_t(bin[token_nonce_len + i] ^ stream[i]);
    }
    std::memcpy(out.nonce.data(), bin, token_nonce_len);
    std::memcpy(out.session_id.data(), plain, session_id_len);
    out.lane = plain[session_id_len];
    out.epoch = read_be32(plain + session_id_len + 1);
    out.ts_sec = read_be32(plain + session_id_len + 5);
    std::memcpy(tag_out, bin + token_nonce_len + token_plain_len, token_tag_len);
    return true;
}

void DecoyGate::configure(const uint8_t psk[psk_len], std::string tunnel_path) {
    keys_.init(psk);
    if (!tunnel_path.empty() && tunnel_path[0] == '/') tunnel_path_ = std::move(tunnel_path);
    replay_ = {};
    replay_cursor_ = 0;
    sessions_ = {};
    rejected_ = 0;
}

bool DecoyGate::check_and_record_replay(const uint8_t nonce[token_nonce_len],
                                        const uint8_t tag[token_tag_len], uint32_t now_sec) {
    // shortcut: linear scan of 1024-entry ring cache; swap for time-bucketed hash set under high churn.
    for (const auto& entry : replay_) {
        if (!entry.used || entry.expires_sec < now_sec) continue;
        bool n_eq = ct_equal(entry.nonce, nonce, token_nonce_len);
        bool t_eq = ct_equal(entry.tag, tag, token_tag_len);
        if (n_eq && t_eq) return false;
    }
    auto& slot = replay_[replay_cursor_ % replay_cap];
    replay_cursor_ = (replay_cursor_ + 1) % replay_cap;
    std::memcpy(slot.nonce, nonce, token_nonce_len);
    std::memcpy(slot.tag, tag, token_tag_len);
    slot.expires_sec = now_sec + auth_skew_sec * 2;
    slot.used = true;
    return true;
}

DecoyGate::SessionEntry* DecoyGate::find_session(const std::array<uint8_t, session_id_len>& id,
                                                 uint32_t now_sec) {
    for (auto& s : sessions_) {
        if (!s.used) continue;
        if (now_sec > s.last_seen_sec && now_sec - s.last_seen_sec > kSessionIdleSec) {
            s = {};
            continue;
        }
        if (ct_equal(s.id.data(), id.data(), session_id_len)) return &s;
    }
    return nullptr;
}

DecoyGate::SessionEntry* DecoyGate::alloc_session(const std::array<uint8_t, session_id_len>& id,
                                                  uint32_t now_sec) {
    SessionEntry* oldest = nullptr;
    for (auto& s : sessions_) {
        if (!s.used) {
            s = {};
            s.id = id;
            s.last_seen_sec = now_sec;
            s.used = true;
            return &s;
        }
        if (!oldest || s.last_seen_sec < oldest->last_seen_sec) oldest = &s;
    }
    if (oldest && now_sec > oldest->last_seen_sec && now_sec - oldest->last_seen_sec > kSessionIdleSec) {
        *oldest = {};
        oldest->id = id;
        oldest->last_seen_sec = now_sec;
        oldest->used = true;
        return oldest;
    }
    return nullptr;
}

GateResult DecoyGate::inspect_request(const char* method, const char* protocol, const char* path,
                                      const char* cookie_header, uint32_t now_sec) {
    GateResult res{};
    const char* cookie_val = nullptr;
    size_t cookie_len = 0;
    bool has_cookie = extract_cookie_sid(cookie_header, cookie_val, cookie_len);

    BindToken tok{};
    uint8_t tag[token_tag_len]{};
    // Always invoke open_cookie_value to avoid skipping MAC computation on failed probes.
    bool auth_ok = keys_.open_cookie_value(has_cookie ? cookie_val : "", has_cookie ? cookie_len : 0, tok, tag);

    bool is_connect = method && protocol && eq_ci_ascii(method, "CONNECT") &&
                      eq_ci_ascii(protocol, "connect-ip");
    bool is_stream_post = method && eq_ci_ascii(method, "POST") && (!protocol || !protocol[0]);
    bool route_ok = path && tunnel_path_ == path && (is_connect || is_stream_post);

    if (!route_ok || !auth_ok || tok.lane >= max_auth_lanes || !within_skew(now_sec, tok.ts_sec)) {
        ++rejected_;
        return res;
    }
    if (!check_and_record_replay(tok.nonce.data(), tag, now_sec)) {
        ++rejected_;
        return res;
    }

    SessionEntry* existing = find_session(tok.session_id, now_sec);
    if (!existing) {
        // Secondary lanes may never bootstrap a session (blocks hijack/orphan binds).
        if (tok.lane != 0) {
            ++rejected_;
            return res;
        }
        existing = alloc_session(tok.session_id, now_sec);
        if (!existing) {
            ++rejected_;
            return res;
        }
        res.new_session = true;
    }
    if (!check_and_mark_epoch(existing->lane_bound[tok.lane], existing->lane_epoch[tok.lane],
                              existing->lane_epoch_mask[tok.lane], tok.epoch)) {
        // Match Go's per-lane 64-epoch sliding window for concurrent stream arrival reordering.
        ++rejected_;
        return res;
    }

    existing->last_seen_sec = now_sec;

    res.action = GateAction::AcceptTunnel;
    res.session_id = tok.session_id;
    res.lane = tok.lane;
    res.epoch = tok.epoch;
    return res;
}

void derive_bind_proof(const uint8_t psk[psk_len], const uint8_t session_id[session_id_len],
                       uint8_t lane, uint32_t epoch, uint8_t out[token_tag_len]) {
    uint8_t key[sha256_len]{};
    hkdf_sha256(session_id, session_id_len, psk, psk_len,
                reinterpret_cast<const uint8_t*>(kInfoBind), sizeof(kInfoBind) - 1, key, sha256_len);
    uint8_t msg[5]{lane, 0, 0, 0, 0};
    write_be32(msg + 1, epoch);
    uint8_t mac[sha256_len]{};
    hmac_sha256(key, sha256_len, msg, sizeof(msg), mac);
    std::memcpy(out, mac, token_tag_len);
}

}  // namespace l3ap
