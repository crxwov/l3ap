#pragma once
#include "crypto.hpp"
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

namespace l3ap {

constexpr size_t session_id_len = 16;
constexpr size_t psk_len = 32;
constexpr size_t token_nonce_len = 8;
constexpr size_t token_plain_len = session_id_len + 1 + 4 + 4;  // sid(16) + lane(1) + epoch(4) + ts(4) = 25
constexpr size_t token_tag_len = 16;
constexpr size_t token_bin_len = token_nonce_len + token_plain_len + token_tag_len;  // 49 bytes -> 66 b64url chars
constexpr uint32_t auth_skew_sec = 30;
constexpr unsigned max_auth_lanes = 4;
constexpr size_t replay_cap = 1024;
constexpr size_t max_gate_sessions = 256;

struct BindToken {
    std::array<uint8_t, session_id_len> session_id{};
    uint8_t lane{};
    uint32_t epoch{};
    uint32_t ts_sec{};
    std::array<uint8_t, token_nonce_len> nonce{};
};

enum class GateAction : uint8_t {
    ProxyDecoy = 0,   // Forward unchanged to real live HTTP upstream (active-probe defense).
    AcceptTunnel = 1, // Authenticated CONNECT-IP/split-L4 tunnel request.
};

struct GateResult {
    GateAction action{GateAction::ProxyDecoy};
    std::array<uint8_t, session_id_len> session_id{};
    uint8_t lane{};
    uint32_t epoch{};
    bool new_session{};
};

// Derives per-purpose keys from a 32-byte PSK (never transmits PSK or plaintext session_id).
class KeyRing {
    uint8_t token_key_[sha256_len]{};
    uint8_t mask_key_[sha256_len]{};
public:
    void init(const uint8_t psk[psk_len]);
    std::string issue_cookie_value(const BindToken& tok) const;
    bool open_cookie_value(const char* b64, size_t len, BindToken& out,
                           uint8_t tag_out[token_tag_len]) const;
};

// Server-side constant-time authenticator + replay cache + lane-epoch binder.
// Unauthenticated, expired, replayed, hijacked, or malformed requests ALWAYS return ProxyDecoy.
class DecoyGate {
    struct ReplayEntry {
        uint8_t nonce[token_nonce_len]{};
        uint8_t tag[token_tag_len]{};
        uint32_t expires_sec{};
        bool used{};
    };
    struct SessionEntry {
        std::array<uint8_t, session_id_len> id{};
        uint32_t last_seen_sec{};
        uint32_t lane_epoch[max_auth_lanes]{};
        uint64_t lane_epoch_mask[max_auth_lanes]{};
        bool lane_bound[max_auth_lanes]{};
        bool used{};
    };
    KeyRing keys_{};
    std::string tunnel_path_{"/api/v1/sync"};
    std::array<ReplayEntry, replay_cap> replay_{};
    size_t replay_cursor_{};
    std::array<SessionEntry, max_gate_sessions> sessions_{};
    uint64_t rejected_{};

    bool check_and_record_replay(const uint8_t nonce[token_nonce_len],
                                 const uint8_t tag[token_tag_len], uint32_t now_sec);
    SessionEntry* find_session(const std::array<uint8_t, session_id_len>& id, uint32_t now_sec);
    SessionEntry* alloc_session(const std::array<uint8_t, session_id_len>& id, uint32_t now_sec);

public:
    DecoyGate() = default;
    void configure(const uint8_t psk[psk_len], std::string tunnel_path);
    const std::string& tunnel_path() const { return tunnel_path_; }
    uint64_t rejected_count() const { return rejected_; }

    // Extracts __Host-sid from a Cookie header and authenticates a tunnel request.
    // Fails closed to GateAction::ProxyDecoy with constant-time MAC evaluation.
    GateResult inspect_request(const char* method, const char* protocol, const char* path,
                               const char* cookie_header, uint32_t now_sec);
};

// Utility to derive a per-lane HMAC proof for in-tunnel PATH_BIND verification.
void derive_bind_proof(const uint8_t psk[psk_len], const uint8_t session_id[session_id_len],
                       uint8_t lane, uint32_t epoch, uint8_t out[token_tag_len]);

}  // namespace l3ap
