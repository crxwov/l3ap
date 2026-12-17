# l3ap offline falsification
- [x] Isolated lab and measurement design. No production config, repo or third-party traffic.
- [x] Record local HTTPS metadata, verify packet and byte invariants.
- [x] Test replay, negative controls and matched-cost comparison.
- [x] Run locked split. Native-vs-simulated HTTPS is distinguishable, so absolute simulator scores are invalid.
- [x] Replay lengths through real TLS connections with randomized within-session order inside isolated namespaces. Validate byte totals for each arm.
- [x] Evaluate and publish reproducible results with limitations.


Decision: reject the current packing hypothesis for transport concealment. Do not start a C implementation.
## Common trace lower bounds
- [x] Verify a causal joint scheduler against brute force, measure delay and cohort sensitivity on held-out traces. No online transport or classifier tuning.

## Coding decision
- [x] Verify systematic XOR bound, compare loss, waiting and cost to raw and plain packing, close with reproducible decision. Reject this version (0.119% saved, no independent metadata benefit from XOR).

## Receiver-driven delivery
- [x] Compare push, pull and first-fragment grants on paired workload leakage and completion time. Reject both variants. All lengths recoverable under strict alternation.

## TLS privacy audit
- [x] Measure generalization on actual nested TLS records with paired controls, held-out workloads and independent certificates.

Reject nested TLS as a privacy assumption in this model. See tls-audit/README.md.

## Independent evaluation
- [x] Check public datasets and test transfer of protocol-level privacy findings across independent sources.

USBVPN2022 six-protocol audit and HTTP/3 controls complete. No validated low-observability result. See external/README.md.

- [x] Audit the protocol-only claim against paired historical REALITY availability reports. 114/144 discordant pairs, failure attribution unavailable.
