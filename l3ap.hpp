#pragma once
#include "decoy.hpp"
#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace l3ap {

constexpr uint8_t protocol_version = 2;
constexpr unsigned window = 64;
constexpr unsigned max_chunk = 1100;
constexpr unsigned max_frame = 1136;
constexpr unsigned max_ip_packet = 1500;
constexpr unsigned max_lanes = 4;  // 0: primary h3, 1: warm h2, 2: backup h3, 3: backup h2
constexpr unsigned max_streams = 16;
constexpr size_t stream_replay_cap = 65536;
constexpr size_t tombstone_cap = 64;
constexpr uint64_t tombstone_ttl_ms = 10000;
constexpr unsigned max_stream_tail_retries = 6;
constexpr uint64_t half_close_timeout_ms = 2000;
constexpr uint32_t max_probe_bytes = 64 * max_chunk;
constexpr unsigned max_frags = 64;
constexpr uint64_t frag_timeout_ms = 250;
constexpr uint32_t stall_low_bytes = 12288;   // 12 KB
constexpr uint32_t stall_high_bytes = 28672;  // 28 KB (covers ~16 KB freeze zone)
constexpr uint32_t bulk_probe_min = 36864;    // 36 KB (> 32 KB bulk healthcheck)

enum class LaneKind : uint8_t {
    H3Udp = 0,
    H2Tcp = 1,
};

enum class LaneState : uint8_t {
    Unbound = 0,
    HandshakePending = 1,
    Healthy = 2,
    Stalled16K = 3,
    Held = 4,
};

enum class ShapingMode : uint8_t {
    Off = 0,
    Bucket = 1,
    Adaptive = 2,
};

enum class FrameType : uint8_t {
    IpWhole = 0x00,      // RFC 9484 context ID 0 compatible unfragmented IP packet
    IpFrag = 0x01,       // Fragmented L3 fallback packet (max 1500 B -> 2 frames)
    IpPadded = 0x02,     // Single L3 packet with explicit length and bucket padding
    Control = 0x03,      // Reliable SACK-protected control plane message
    Ack = 0x04,          // Selective ACK for Control messages only (no IP double-ARQ)
    StreamData = 0x05,   // Split-L4 TCP stream payload (no inner TCP headers/ACKs)
    UdpDatagram = 0x06,  // Unreliable UDP datagram (no double-ARQ)
    Chaff = 0x07,        // Optional bounded cover frame
    BulkProbe = 0x08,    // >32 KB bulk healthcheck payload (separate from control ARQ)
    StreamAck = 0x09,    // Unreliable cumulative stream ACK (outside Control ARQ window)
};

enum class CtrlType : uint8_t {
    PathBind = 1,
    PathAck = 2,
    BulkProbeReq = 3,
    StreamResume = 4,
    Migrate = 5,
    Close = 6,
    BulkProbeAck = 7,
};

enum class MigrateReason : uint8_t {
    None = 0,
    HandshakeFail = 1,
    Stall16K = 2,
    Degraded = 3,
    Manual = 4,
};

enum class StreamFlag : uint8_t {
    None = 0,
    Fin = 1,
    Reset = 2,
    Open = 4,
};

struct Frame {
    uint8_t data[max_frame]{};
    unsigned size{};
    unsigned path{};
    bool duplicate_all_healthy{};  // True only for small control/migration frames.
};

struct CarrierFeedback {
    uint64_t srtt_ms{};
    uint64_t rttvar_ms{};
    uint32_t cwnd_bytes{};
    uint32_t bytes_in_flight{};
    uint32_t pacing_bps{};
    uint16_t mtu{max_chunk};
    bool connected{true};
};

struct DeliveredEvent {
    enum class Kind : uint8_t {
        None = 0,
        IpPacket = 1,
        StreamData = 2,
        UdpDatagram = 3,
        Control = 4,
        BulkProbeDone = 5,
        Migrated = 6,
        Closed = 7,
    };
    Kind kind{Kind::None};
    unsigned path{};
    uint32_t id{};       // stream_id, flow_id, or probe_id
    uint64_t offset{};   // stream byte offset
    uint8_t flags{};     // StreamFlag or MigrateReason or CtrlType
    uint8_t data[max_ip_packet]{};
    unsigned size{};
};

struct LaneStats {
    LaneKind kind{LaneKind::H3Udp};
    LaneState state{LaneState::Unbound};
    bool bound{};
    bool handshake_ok{};
    bool bulk_32k_ok{};
    uint32_t epoch{};
    uint32_t stall_16k_count{};
    uint32_t timeout_rounds{};
    uint64_t srtt_ms{};
    uint64_t bytes_tx{};
    uint64_t bytes_rx{};
    uint32_t cwnd_bytes{};
    uint32_t bytes_in_flight{};
};

// Rewrites TCP SYN MSS option (IPv4 or IPv6) with RFC 1624 incremental checksum update.
// Returns true if MSS was clamped.
bool clamp_tcp_mss(uint8_t* ip_packet, size_t len, uint16_t path_mtu);

// One session per authenticated peer. Single-threaded event loop with monotonic ms clock.
class Session {
    struct Lane {
        LaneKind kind{LaneKind::H3Udp};
        LaneState state{LaneState::Unbound};
        bool bound{};
        bool handshake_ok{};
        bool bulk_32k_ok{};
        bool probe_active{};
        bool connected{true};
        bool probe_tx_active{};
        uint32_t epoch{};
        uint32_t probe_id{};
        uint32_t probe_expected{};
        uint32_t probe_rx{};
        uint64_t probe_rx_mask{};
        uint32_t probe_tx_id{};
        uint32_t probe_tx_offset{};
        uint32_t probe_tx_total{};
        uint64_t probe_tx_next_ms{};
        unsigned probe_tx_burst{};
        uint32_t timeout_rounds{};
        uint32_t stall_16k_count{};
        uint64_t last_timeout_round_ms{};
        uint64_t hold_until_ms{};
        uint64_t hold_backoff_ms{1000};
        uint64_t last_rx_ms{};
        uint64_t last_tx_ms{};
        uint64_t srtt_ms{};
        uint64_t rttvar_ms{};
        uint32_t cwnd_bytes{};
        uint32_t bytes_in_flight{};
        uint32_t pacing_bps{};
        uint16_t mtu{max_chunk};
        uint64_t bytes_tx{};
        uint64_t bytes_rx{};

        bool held(uint64_t now) const { return state == LaneState::Held || state == LaneState::Stalled16K ? now < hold_until_ms : false; }
        bool usable(uint64_t now) const { return bound && connected && handshake_ok && !held(now); }
        uint64_t rto() const;
        uint64_t stall_timeout() const;
        void sample_rtt(uint64_t ms);
    };

    struct CtrlSlot {
        Frame original;
        uint64_t sent{};
        uint64_t wait{};
        unsigned attempts{};
    };

    struct FragSlot {
        bool used{};
        uint32_t msg_id{};
        uint8_t frag_cnt{};
        uint8_t seen_mask{};
        uint16_t frag_len[4]{};
        uint64_t started_ms{};
        uint8_t buf[4][max_chunk]{};
    };

    struct StreamState {
        bool active{};
        bool remote_open{};
        uint32_t id{};
        uint64_t tx_next{};
        uint64_t tx_acked{};
        uint64_t rx_next{};
        std::vector<uint8_t> replay;
        uint64_t replay_base{};
        size_t replay_len{};
        bool replay_pending{};
        uint64_t replay_cursor{};
        uint8_t tx_fin_pending{};
        bool tx_fin_sent{};
        bool rx_fin_seen{};
        uint32_t rx_bytes_since_open{};
        uint64_t last_resume_ms{};
        uint64_t rx_acked_sent{};
        bool rx_fin_acked_sent{};
        bool rx_ack_dirty{};
        uint64_t rx_ack_due_ms{};
        uint64_t last_tx_ms{};
        uint64_t tail_wait_ms{};
        uint64_t rx_fin_ms{};
        uint64_t last_dup_ack_ms{};
        uint8_t tail_retries{};
    };

    struct Tombstone {
        uint32_t id{};
        uint64_t expires_ms{};
        uint64_t rx_next{};
        uint64_t last_ack_ms{};
        bool fin_acked{};
        bool used{};
    };

    std::array<uint8_t, psk_len> psk_{};
    std::array<uint8_t, session_id_len> sid_{};
    bool has_auth_{};
    bool is_server_{};
    Lane lanes_[max_lanes]{};
    unsigned active_lane_{};
    ShapingMode shaping_{ShapingMode::Off};

    std::vector<CtrlSlot> ctrl_slots_;
    uint64_t ctrl_next_{};
    uint64_t ctrl_base_{};
    uint64_t ctrl_high_{};
    uint64_t ctrl_seen_{};
    uint64_t ack_time_{};
    unsigned ack_dirty_{};
    unsigned ack_reply_path_{};

    std::vector<FragSlot> frags_;
    uint32_t next_msg_id_{1};

    StreamState streams_[max_streams]{};
    std::vector<Tombstone> tombstones_;
    size_t tombstone_cursor_{};
    uint64_t tombstone_watermark_{};  // All stream_id < tombstone_watermark_ are tombstoned.
    uint32_t max_tombstoned_id_{};
    uint64_t last_watermark_ack_ms_{};
    uint64_t replay_tx_next_ms_{};
    unsigned replay_tx_burst_{};
    std::vector<Frame> tx_queue_;
    unsigned tx_head_{};
    unsigned tx_count_{};

    uint64_t ctrl_losses_{};
    uint64_t rejected_unbound_{};
    uint64_t frag_drops_{};
    uint64_t migrations_{};
    uint64_t dup_ctrl_sent_{};
    uint64_t data_bytes_tx_{};
    uint64_t wire_bytes_tx_{};
    bool closed_{};

    void finish_ctrl(CtrlSlot& slot);
    bool enqueue_tx(const Frame& f);
    bool pop_tx(Frame& out);
    void apply_padding(Frame& f, unsigned min_len) const;
    bool queue_control(const uint8_t* payload, size_t len, uint64_t now, bool dup_all, Frame* direct_out = nullptr);
    int find_stream(uint32_t id, bool create);
    bool choose_reserve_lane(unsigned avoid, uint64_t now, unsigned& out_lane) const;
    bool migrate_to(unsigned new_lane, MigrateReason reason, uint64_t now);
    void record_timeout_round(unsigned lane, uint64_t now);
    void check_lane_health(uint64_t now);
    void handle_control(const uint8_t* payload, size_t len, unsigned path, uint64_t now, DeliveredEvent& ev);
    void handle_frag(const uint8_t* data, size_t len, unsigned path, uint64_t now, DeliveredEvent& ev);
    void expire_frags(uint64_t now);
    void store_stream_replay(StreamState& st, const uint8_t* data, size_t len);
    void schedule_stream_replay();
    void emit_replay_chunk(uint64_t now, Frame& out, bool& emitted);
    Frame build_stream_ack(uint32_t sid, uint64_t rx_next, bool fin_acked, unsigned lane) const;
    void handle_stream_ack(uint32_t sid, uint64_t acked, bool fin_acked, bool need_replay, uint64_t now);
    void close_stream(StreamState& st, uint64_t now);
    void maybe_release_stream(StreamState& st, uint64_t now);
    bool is_tombstoned(uint32_t id, uint64_t now) const;
    void advance_tombstone_watermark();
    void record_tombstone(uint32_t id, uint64_t rx_next, bool fin_acked, uint64_t now);
    void maybe_enqueue_tombstone_ack(uint32_t sid, uint64_t pkt_end, bool has_fin, unsigned lane, uint64_t now);

public:
    Session();

    // Configures session cryptographic identity (required before remote lanes can bind).
    void init_auth(const uint8_t psk[psk_len], const uint8_t session_id[session_id_len],
                   bool is_server = false);
    void set_shaping(ShapingMode mode) { shaping_ = mode; }
    ShapingMode shaping() const { return shaping_; }

    // Binds a transport lane locally (call after DecoyGate accepted the authenticated request).
    bool register_lane(unsigned lane, LaneKind kind, uint32_t epoch, uint64_t now);
    // Produces a cryptographically signed PATH_BIND control frame for a lane.
    bool start_path_bind(unsigned lane, uint32_t epoch, uint64_t now, Frame& out);
    // Starts a >32 KB bulk healthcheck on a lane to catch ~16 KB TSPU freezes.
    bool start_bulk_probe(unsigned lane, uint32_t total_bytes, uint64_t now, Frame& out);

    // Feeds carrier congestion/RTT/MTU state so l3ap never double-controls congestion.
    void update_carrier(unsigned lane, const CarrierFeedback& fb);
    bool can_send_bytes(unsigned lane, unsigned bytes) const;

    // Split-L4 stream API (primary mode: no inner TCP handshake/ACK traffic on the wire).
    bool open_stream(uint32_t stream_id, uint64_t now, Frame& out);
    bool send_stream(uint32_t stream_id, const uint8_t* data, size_t len, uint8_t flags,
                     uint64_t now, Frame& out);
    bool send_stream_resume(uint32_t stream_id, uint64_t now, Frame& out);

    // Unreliable UDP datagram passthrough (no outer ARQ).
    bool send_udp(uint32_t flow_id, const uint8_t* data, size_t len, uint64_t now, Frame& out);

    // L3 IP fallback (ICMP / non-TCP/UDP; auto-clamps TCP SYN MSS and fragments <=1500 B).
    // Returns number of frames emitted into out_frames (0, 1, or 2).
    unsigned send_ip(const uint8_t* ip_packet, size_t len, uint64_t now, Frame out_frames[2]);

    // Optional bounded chaff frame (returns false if ShapingMode::Off).
    bool send_chaff(unsigned target_bytes, uint64_t now, Frame& out);

    // Receives one wire frame on an authenticated lane and emits at most one DeliveredEvent.
    bool receive(const uint8_t* data, size_t len, unsigned lane, uint64_t now, DeliveredEvent& ev);

    // Drain until false on every tick and after receive() (handles ACKs, retries, probes, 16KB stall migration).
    bool poll(uint64_t now, Frame& out);

    // Explicit sticky switch (e.g. from external probe or operator test).
    bool force_migrate(unsigned new_lane, MigrateReason reason, uint64_t now);

    // Observability.
    unsigned active_lane() const { return active_lane_; }
    unsigned pending_ctrl() const { return ack_dirty_ ? 1u : 0u; }
    unsigned inflight_ctrl() const;
    uint64_t ctrl_failed() const { return ctrl_losses_; }
    uint64_t rejected_unbound() const { return rejected_unbound_; }
    uint64_t frag_drops() const { return frag_drops_; }
    uint64_t migrations() const { return migrations_; }
    uint64_t data_bytes_tx() const { return data_bytes_tx_; }
    uint64_t wire_bytes_tx() const { return wire_bytes_tx_; }
    bool closed() const { return closed_; }
    LaneStats lane_stats(unsigned lane) const;
    uint64_t stream_rx_offset(uint32_t stream_id) const;
    uint64_t stream_tx_acked(uint32_t stream_id) const;
    unsigned active_streams() const;
};

}  // namespace l3ap
