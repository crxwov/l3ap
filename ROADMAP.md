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
- [x] Fix 5 review defects in `l3ap.hpp`/`l3ap.cpp`: separate unreliable `StreamAck` (`0x09`, outside 64-slot Control ARQ window) from replay-requesting `StreamResume` (`kResumeFlagReplay`), rate-limited (50 ms) re-ACK for duplicate data, repeated `FIN`, and `TIME_WAIT` tombstones, `max_stream_tail_retries = 6` with dead-stream `Reset`, monotonic `tombstone_watermark_` above closed IDs below active streams, and `half_close_timeout_ms = 2000` release for unidirectional RX streams (`test_review_fixes_1_to_5` + `spurious_replays == 0` in test A).
- [x] Build native Go `l3ap/2` v1 carrier (`go/`, `quic-go` v0.67 `h3` + `h2`/TLS 1.3) with wire-compatible `decoy.cpp` auth/anti-replay (`auth`), TLS ClientHello fragmentation + RFC 9000 `InitialPacketSize` randomization (`1200..1350`) + first-32KB variable stream shaping (`frag`), active-probe decoy, 16KB stall failover, SOCKS5 proxy (`socks5`), and live benchmark CLI (`bench`). All unit & loopback E2E tests pass (`go test -v ./...`: probes 8/8, `h3` 351/507 Mbps, `h2` 1598/1341 Mbps, SOCKS5 `h3` + `h2` failover).
- [x] Deploy isolated `l3ap-server` on `fl-vpn` (`fl.deytt.space:18443/tcp,udp`, prod containers untouched) and run live Windows -> Finland field benchmark (`50` echo pkts, `16 MiB` down, `8 MiB` up, `frag=true` vs `frag=false`). Findings: both `h3` and `h2` reachable, probes `8/8 ok`, `64k` freeze zone passed on all lanes, SOCKS5 egress verified (`loc=FI`, `colo=ARN`). With `frag=true`: `h2` `hs=136.5ms`, `rtt p50=106.1ms`, `jitter=1.14ms`, `73.64/13.16 Mbps` (TCP BBR); `h3` `hs=145.0ms`, `rtt p50=108.7ms`, `jitter=2.57ms`, `5.29/6.26 Mbps`. With `frag=false`: `h2` `77.62/12.38 Mbps`, `jitter=11.27ms`; `h3` `5.96/6.70 Mbps`, `jitter=21.31ms`. `h3` throughput is bottlenecked by `quic-go` congestion control vs kernel TCP BBR (server `rmem_max`/`wmem_max` already `32 MiB`).
- [x] Upgrade Go `l3ap/2` v1 for anti-TSPU stealth & reliability: `uTLS` Chrome TLS 1.3 fingerprint (`HelloChrome_Auto`) with fragmented ClientHello records on `h2`, realistic Chrome request headers (zero `Go-http-client`), 64-epoch sliding window for concurrent streams + strict canonical base64url decoding, tuned `quic-go` flow-control windows (`4/16/8/32 MiB`) + `7 MiB` UDP socket buffers, 16 KB `StallGuardReader`, active 64 KB `ProbeAndSelectLane`, and live HTTPS reverse-proxy decoy (`https://deytt.space`) on `fl-vpn:18443` (valid LE cert, `Server: nginx`, `Alt-Svc: h3=":18443"`). Verified `go test -count=1 ./...` (including `TestDialChromeH2SplitsClientHelloAndNegotiatesH2` and `TestStallGuardDetects16KFreeze`).
- [x] Run upgraded Windows -> Finland field benchmark (`50` echo pkts, `16 MiB` down, `8 MiB` up, `4` concurrent streams) + real-site SOCKS5 checks. `probes: 8/8 ok` (decoy parity against live `https://deytt.space` + replay rejected). With `frag=true` (`~105 ms` RTT): `h2` `65.36` down / `12.49` up / `75.28` multi-stream Mbps (`64k=true`); `h3` `5.52` down / `7.20` up / `7.42` multi-stream Mbps (`64k=true`). With `frag=false` (`~57 ms` RTT): `h2` `61.54` / `11.44` / `73.43` Mbps; `h3` `7.44` / `12.63` / `10.77` Mbps. Live SOCKS5 (`--lane auto --frag=true`): `1.1.1.1/cdn-cgi/trace` -> `loc=FI`, `google_204=204`, `youtube_204=204`. Remaining gap: `h3` congestion control in `quic-go` still trails kernel TCP BBR on `h2` by ~7x.
- [x] Add Lane 2 CDN-safe Split-HTTP (`GET` stream-down + sequenced `POST` chunk-up with `syncBuf` reorder buffer) in `go/internal/{server,client}/split.go`, fix `handleUpload` early `200 OK` flush, and verify all 3 lanes (`h3`, `h2`, `split`) in `go test -v -count=1 ./internal/server` (`split` `1620.61/570.53/1124.78` Mbps loopback, `probes 8/8`).
- [x] Run REAL Russian **MTS LTE** (`ccmni1`, bypassing Wi-Fi and VPN) field benchmark from connected Android phone (`A001`, `arm64-v8a`) to `fl.deytt.space:18443` (`frag=true`, `30` echo pkts, `8 MiB` down, `4 MiB` up, `4` concurrent streams, full LE cert verification). Results: `probes: 8/8 ok`, `loss=0/30` and `64k=true` on ALL 3 lanes:
  - `h3`: `hs=76.8ms`, `rtt p50=65.8ms`, `jitter=8.04ms`, `50.58` down / `7.82` up / `53.16` multi-stream Mbps
  - `h2` (`uTLS` Chrome + frag): `hs=68.3ms`, `rtt p50=72.1ms`, `jitter=11.00ms`, `45.82` down / `13.36` up / `49.05` multi-stream Mbps
  - `split` (CDN-safe `GET`+`POST` over `uTLS` Chrome): `hs=148.7ms`, `rtt p50=69.6ms`, `jitter=7.96ms`, `44.30` down / `2.69` up / `52.19` multi-stream Mbps (upload is sequential 32 KB POSTs; pipeline later to boost upload).
  (Previous `5.5 Mbps` `h3` cap was on the Windows/home ISP path, not `quic-go` itself; earlier LTE timeout was caused by testing an old management IP instead of `fl.deytt.space`'s DNS IP.)
- [x] Ship `l3ap/2` v1.1 upgrades in `go/`: pipelined concurrent upload in `split` (`6` in-flight `POST`s), full UDP relay (`ModeUDPRelay = 0x05` + RFC 1928 `SOCKS5 UDP ASSOCIATE`), `h3` UDP port hopping (`hop_ports` + `PortHopper`), mid-stream seamless resumption (`ModeDownloadResumable = 0x06`, `ModeResume = 0x07`, `256 KiB` ring buffer, `ResumeReader` migrating `h3 -> h2` with zero dropped bytes), and embeddable `go/pkg/l3aplib` (`Start`/`SocksAddr`/`StatsJSON`/`Close`). Verified `go test -v -count=1 ./...` (`TestEndToEndH3H2AndSOCKS5`, `TestStallGuardDetects16KFreeze`, `TestMidStreamResumeFrom16KFreeze`, `TestSOCKS5UDPRelay`, `TestHopPortRotation`, `TestStartStatsClose`).
- [x] Deploy v1.1 to `fl-vpn` (`18443/tcp` + UDP hop pool `18443,18450..18453`, prod containers untouched) and re-benchmark on real **MTS LTE** (`ccmni1`, `frag=true`, `30` echo pkts, `8 MiB` down, `4 MiB` up, `4` concurrent streams): `probes: 8/8 ok`, `loss=0/30`, `64k=true` on all 3 lanes:
  - `h3` (hop ports): `hs=206.3ms`, `rtt p50=67.2ms`, `jitter=7.98ms`, `57.37` down / `11.65` up / `78.54` multi-stream Mbps
  - `h2` (`uTLS` Chrome + frag): `hs=74.0ms`, `rtt p50=64.6ms`, `jitter=9.41ms`, `65.20` down / `11.86` up / `69.34` multi-stream Mbps
  - `split` (CDN-safe + pipelined upload): `hs=144.1ms`, `rtt p50=75.7ms`, `jitter=4.46ms`, `51.74` down / `9.59` up / `58.03` multi-stream Mbps (upload jumped `2.69 -> 9.59 Mbps`, `3.6x`).
  (Optional future step: swap upstream `quic-go` for `apernet/quic-go` if Brutal CC is needed under heavy UDP loss.)
- [x] Ship `l3ap/2` v1.2 hardening in `go/`: randomized `12..44 KiB` `split` upload chunks (`frag.RandRange`), live resumable TCP proxy (`ModeTCPProxyResumable = 0x08`, `OpenResumableTCP`, wired for `h3` in `auto` mode), `EnableDatagrams: true` on `quic-go` (Chrome `h3` parity) + `200 ms` UDP relay write deadline anti-HoL guard, and live EWMA throughput tracking (`512 KiB` `ProbeAndSelectLane`, exposed as `h3_ewma_mbps`/`h2_ewma_mbps` in `pkg/l3aplib`). Verified `go test -v -count=1 ./internal/server ./pkg/l3aplib` (`TestTCPProxyMidStreamResume` passed in `0.01s`).
- [x] Verify v1.2 live on `fl-vpn:18443` (prod untouched): Windows auto-lane `512 KiB` probe caught home UDP throttling (`h3=1472.7ms` vs `h2=525.1ms`) and automatically picked `lane1` (`h2`), SOCKS5 egress `loc=FI`. Direct **MTS LTE** (`ccmni1`, `frag=true`, `probes: 8/8 ok`, `loss=0/30`, `64k=true`): `split` `60.97` down / `9.33` up / `56.03` multi-stream Mbps (`jitter=7.81ms`), `h2` `59.14` / `4.85` / `58.29` Mbps (`hs=66.3ms`), `h3` `11.76` / `7.00` / `17.07` Mbps.
- [x] Add production integration primitives in `go/`: RFC 1929 authenticated SOCKS5 (`SetAuth`, constant-time compare, `BytesSent`/`BytesReceived`/`Port`), Android `VpnService.protect(fd)` hooks (`ProtectControl`, `DialChromeH2WithProtect`, protected `quic.Dial`), background EWMA lane monitor (`StartMonitor`, `TriggerReprobe`), and `l3aplib.StartWithProtector` (`Username`, `Password`, `MonitorIntervalSec`). Verified `go test -v -count=1 ./internal/auth ./internal/server ./pkg/l3aplib`.
- [x] Vendor `l3ap` core into `E:\projects\deytt\connect\third_party\l3ap-core` and add isolated integrations without touching unrelated dirty files:
  - Android `:l3ap-tunnel` module (`L3apProxyBackend.java`, JNI `api_android.go` + `jni_android.c`, `CMakeLists.txt` building `libl3ap_jni.so`), registered in `android/settings.gradle.kts` and `app/build.gradle.kts`, plus `L3apProfileStore.kt`. Verified `:l3ap-tunnel:assembleDebug` (`BUILD SUCCESSFUL in 56s`, `arm64-v8a` `libl3ap_jni.so` + debug AAR built cleanly).
  - Windows `L3apSidecarController.cs` (env-only secrets, ephemeral loopback SOCKS5) + `L3apSidecarConfigTests.cs` (note: .NET SDK not installed in this Windows profile, so `dotnet test` skipped until SDK is available).
- [x] Implement 4-tier "Machinist" failover ladder (`go/internal/client/ladder.go`: `direct-h3` -> `direct-h2` -> `cascade-h2` -> `whitelist-split`) with `400 ms` Happy-Eyeballs racing, CLI flags (`--cascade`, `--whitelist`), `l3aplib` options, `.gitattributes` (marking legacy research Python as `linguist-vendored`), gitignored `FACTORY_BOARD.md`, and updated `README.md`.
- [ ] Run native Split-L4 over `h3`/`h2` `STREAM` with nested TLS 1.3 and realistic timing traces in the privacy lab.
- [ ] Integrate client-side TCP termination (`lwIP`/`smoltcp`) over OS TUN/VpnService/Wintun and replace `aioquic` with a native C++/Chromium (`Cronet`/`net/`) carrier.
- [ ] Run live field A/B benchmark on an externally reachable test port against `CONNECT-IP`, `TrustTunnel`, and `VLESS+REALITY` across Russian fixed and LTE ISPs (handshake, >32 KB bulk, full session, active scan).

## Factory worker batch

- [x] Evaluate isolated QUIC congestion control and record constraints; retain upstream pending a validated controller integration.
- [x] Audit carrier and fix verified defects with regression tests.
- [x] Prepare matched Hysteria 2 comparison and document Android integration findings.
- [x] Verify combined changes and hand off to Director.

## Director wave 2

- [x] Align C++ auth replay and decoding behavior with Go, with regression tests.
- [x] Review Go resume, UDP and SOCKS5 resource and malformed-input handling.
- [x] Document minimal Android service wiring in the existing integration area.
- [x] Bound split buffering and verify the combined changes before handoff.
- [x] Add client-consumed ACKs and bounded ring backpressure for negotiated downstream resume; legacy sessions remain best effort, and upstream writes are not replayed.

## Wave 3 worker batch

- [x] Verify and fix client socket lifecycle, probes, EWMA, and ladder selection.
- [x] Bound auth state and address split sequencing with focused tests; delayed requests on other transports need review.
- [ ] Validate remaining C++ findings; several confirmed defects are fixed, but further review is blocked by automated screening.
- [ ] Test, commit, and push each verified fix separately; hand off outstanding risks.

## Wave 4 worker batch

- [x] Correct resume guarantees in documentation and review acknowledgment-based backpressure.
- [x] Implement negotiated acknowledgments and bounded backpressure for downstream resume; legacy remains best effort and upstream writes are not replayed.
- [ ] Address remaining client lifecycle and resume bugs with focused tests.
- [x] Add live UDP relay verification to the Go benchmark.
- [ ] Handoff remaining C++ and transport risks to Director.

## Wave 5 worker batch

- [x] Record safe probe failure classifications.
- [x] Add negotiated, bounded server-side downstream ACK backpressure while preserving legacy resume.
- [x] Add client capability negotiation and coalesced consumed-byte acknowledgments.
- [x] Verify compatibility and wakeup behavior; retain the bidirectional resume limitation in documentation.
