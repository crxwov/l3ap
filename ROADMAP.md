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


In 22 of 32 comparisons where all other tests passed on both nodes, REALITY differed. This does not isolate a cause.

Original H3 model flagged 600/600 non-forwarding application controls on 600 further tasks. A separately trained control-aware model still separated the synthetic arms.

Full public archive re-evaluated. UDP, TCP and GRE controls matched by family, packets per record audited. The additional non-streaming to other load test had only 42 held-out flows.
- [x] Evaluate late server-side processing vs an extra round trip and packet accounting on a virtual access link.

- [x] Audit the volume/boundary contrast and correct the client-side timestamp model.
- [x] Check whether the aggregate-volume control survives when an IP-only sender cannot see future writes.

- [x] Match the application release clock and audit measurement bias. A full inner exchange remains separable in the serialized model.
- [x] Compare local timing with both directions of ordinary TCP from all five USBVPN2022 non-VPN files.
- [x] Check overlapping feedback and independent residential arrival times.

- [x] Prototype L3AP/0 over QUIC DATAGRAM on two virtual UDP paths. Test delay, outage and redundant copies.

Decision: QUIC over UDP selected. Fixed 25 ms retry is a lab baseline only. Application controls and connectivity observations are insufficient for a field claim about recognition.

- [x] Add portable C11 frame, deduplication, retry and acknowledgment state. Verify parity on the in-memory QUIC fixture.
- [x] Inspect the client Initial flight. ALPN identifies l3ap/0. Field recognition by TSPU remains unknown.
- [x] Replace the C transport prototype with C++17. Validate ACK batching, adaptive retries, bounded loss and real QUIC loopback.

## L3AP/1

QUIC DATAGRAM was selected for the requested UDP prototype because it provides authenticated datagrams without forcing reliable ordered stream delivery. The single-path control uses the same QUIC stack. No comparison establishes that QUIC is optimal. A second QUIC connection cannot recover from network-wide UDP blocking.

- [x] Exercise single and paired localhost paths, ACK loss, loss of both initial attempts, stalled path, timeout expiry and window exhaustion.
- [ ] Authenticate the association of multiple paths before accepting remote clients. The loopback harness shares state only within one controlled test.
- [ ] Evaluate transport alternatives on UDP-restricted networks, application backpressure, MTU and cross-network performance before deployment.
- [ ] Add OS packet interfaces and device integration tests. No production service or field recognition claim.
