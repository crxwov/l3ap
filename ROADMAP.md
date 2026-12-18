# L3AP

- [x] Build an offline byte-level fork of the lab XOR model with interleaved repair groups.
- [x] Verify round trips, corruption, reordering and burst loss against sequential groups at equal byte cost.
- [x] Audit size leakage before any transport decision.

Decision: keep as offline recovery benchmark only. Exact file length exposed in 600/600 checks.

## Privacy and transport checks, 2026-12-17

- [x] Recompute the public REALITY pairs, require comparable controls, and check clustering by date. Distinguish evidence of availability from detection.
- [x] Audit previous offline HTTP/3 results for observation bias, workload holdout and counterexamples.
- [x] Evaluate candidate privacy assumptions on independent, held-out data. Check robustness to observer, label, and population changes.
- [x] Verify artifacts, assumptions and decision criteria. No production changes, no live probing.
- [x] Evaluate late server-side processing vs an extra round trip and packet accounting on a virtual access link.
- [x] Audit the volume/boundary contrast, client-side timestamp model, overlapping feedback, USBVPN2022 and residential arrival checks.
- [x] Prototype L3AP/0 over QUIC DATAGRAM and L3AP/1 in C++17. Identified plaintext `ALPN: l3ap/1` leak in RFC 9001 Initial.

## L3AP/2 pivot, 2026-12-18

Architecture pivoted from standalone custom UDP/Chrome-mimicry toward a carrier-agnostic C++17 core with standard `h3` + warm `h2`/TCP cover, live reverse-proxy decoy, Split-L4-first multiplexing (L3 fallback), sticky primary + warm reserve, dual health check (`Handshake` + `>32 KB` bulk probe), and `16 KB` stall migration.

- [x] Implement zero-dependency C++17 crypto & auth primitives (`crypto.cpp`, `decoy.cpp`): FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, RFC 5869 HKDF-SHA256, constant-time compare, OS CSPRNG, masked `__Host-sid` cookie tokens, replay ring cache, strictly advancing per-lane epochs, reflection & window-poisoning guards.
- [x] Upgrade C++17 core (`l3ap.cpp`) to `l3ap/2`: remove round-robin and double ARQ on bulk/IP traffic, add carrier feedback (`cwnd`/`srtt`/`mtu`), 4-lane sticky + warm reserve, `StreamData` 64 KB resume buffer, unreliable `UdpDatagram`, L3 fallback fragmentation (1500 B) + RFC 1624 TCP SYN MSS clamping, burst-timeout guard, `BulkProbe` (>32 KB) and `16 KB` stall detector.
- [x] Fix real-socket `BulkProbeDone` overflow (`ev.size = l.probe_rx` -> `ev.offset`, clamped `memcpy` in `lab_bridge.cpp`).
- [x] Cross-compile `libl3ap.so` (`x86_64-linux-gnu.2.35`) and Linux `/dev/net/tun` wrapper (`tun_linux.cpp`) with Zig 0.14.1 (`-Wall -Wextra -Wpedantic`).
- [x] Build real-socket `h3` (UDP) + `h2` (TLS/TCP) reverse-proxy decoy adapter (`transport/l3ap_node.py`) with native `h3`/`h2` `POST` STREAM Split-L4 (`--test-echo`, H2 flow-control window aware) and verify RFC 9001 Initial (`ALPN == ["h3"]`, zero `l3ap` bytes), byte-identical active probing over both `h3` and `h2`, replay rejection, UDP/1500B L3 delivery, and seamless lossless `16 KB` freeze migration (`0 -> 1` in ~1.26 s).
- [x] Run honest matched-chunking A/B benchmark (`lab/v2/bench_ab.py` on 600 sessions from `profiles.jsonl`). Finding: even a constant 16 B datagram header (`AUC = 1.0000`, `+1.52%`) and discrete bucket padding (`AUC = 1.0000`, `+5.66%`) are trivially separable; `connect_ip_l3` costs `+7.07%` and `+46%` packets. Split-L4 should ride directly on native `h3`/`h2` `STREAM` frames (`0.00%` framing overhead).
- [x] Add MIT `LICENSE` and GitHub Actions CI (`.github/workflows/ci.yml`: Linux `g++ -Werror` + `lab/check.py` + `test_h3_h2_e2e.py`, Windows CMake/CTest).
- [x] Deploy isolated test server (`l3ap-server` + `l3ap-decoy` on `18443/tcp,udp` and `127.0.0.1:18080`, zero production services touched) on Ubuntu 24.04 VPS in Poland and run Linux `netem` benchmarks (`lo_clean`, `netem_fixed` 45ms±8ms 1% loss, `netem_lte` 75ms±20ms 3% loss + 2% reorder). Findings: pure-Python `aioquic` drops to `0.31 Mbps` vs kernel TCP `h2` `3.52 Mbps` under 3% loss; unreliable QUIC DATAGRAM `BulkProbe` drops chunks (`null`) while `h2` finishes in `419.7 ms`. External `18443/tcp,udp` was filtered upstream of VM `nftables`, so the external Windows -> VPS test was skipped after restoring temporary runtime `nft` rules.
- [x] Move `Session` replay/control/fragment buffers (`ctrl_slots_`, `tx_queue_`, `frags_`, `StreamState::replay`) to heap-backed `std::vector` (`sizeof(Session)` reduced from ~1.4 MB to 2,568 B with `static_assert(sizeof(Session) <= 4096)` for Windows MSVC 1 MB stack safety).
- [x] Fix 6 code-review defects in `l3ap.cpp`/`l3ap.hpp` with TDD regression tests in `test_core.cpp`: auto `StreamResume` replay on lost `StreamData` without migration, 64 KB unacked replay-buffer overrun guard, stream slot release on bidirectional/uni-TX `FIN` (preserving half-close) + clearing `tx_fin_pending`, per-stream `16 KB` stall check (no idle keep-alive false positives), `Control` retry priority + `can_send_bytes`/pacing in `poll()`, per-lane `BulkProbe` TX state and offset deduplication. Re-run `netem_lte_paced`: `h3_bulk36k` completed in `859.2 ms` (previously `null`), `h2_bulk36k` `350.0 ms`, `h2_stream_64k` `3.75 Mbps`, `h3_stream_64k` `0.31 Mbps`.
- [x] Fix follow-up review items A–D (`test_review_items_a_to_d` + realistic keep-alive test, `sizeof(Session)=3256` with heap-backed `tombstones_`): auto cumulative 18-byte `StreamResume` ACKs (16 KB / 20 ms / immediate `FIN` with `fin_acked` bit), tail-loss & lost-`FIN`-only replay timer, 64-entry 10 s stream tombstones against resurrection, replay burst pacing (6 chunks / 5 ms even at `cwnd == 0`), and `max_probe_bytes = 64 * max_chunk` cap.
- [ ] Run native Split-L4 over `h3`/`h2` `STREAM` with nested TLS 1.3 and realistic timing traces in the privacy lab.
- [ ] Integrate client-side TCP termination (`lwIP`/`smoltcp`) over OS TUN/VpnService/Wintun and replace `aioquic` with a native C++/Chromium (`Cronet`/`net/`) carrier.
- [ ] Run live field A/B benchmark on an externally reachable test port against `CONNECT-IP`, `TrustTunnel`, and `VLESS+REALITY` across Russian fixed and LTE ISPs (handshake, >32 KB bulk, full session, active scan).
