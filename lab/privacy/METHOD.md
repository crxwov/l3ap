# Reproduction and limits

Use Python 3.12 from this directory. Install the local requirements.txt in a virtual environment. Leave assertions enabled. Scoring scripts overwrite their corresponding summaries. Regenerating TLS sessions can change results slightly because certificates and connection randomness are fresh. The packaged JSONL observations preserve the measured runs. No weights, user content, IP addresses, or service credentials are required.

## Local checks

~~~sh
python -B -m unittest -q
python -B evidence.py
python -B weekly.py
python -B score.py
python -B service_score.py
python -B robust_score.py
python -B factor_score.py
python -B causal_score.py
~~~

The first two reporting commands use grouped measurements. The five scoring commands require the libraries in requirements.txt. To collect new synthetic observations, run collect.py, service.py, robust.py, factor.py, causal.py and clock_audit.py in order in a separate copy before rescoring. factor_score.py verifies 24 shared result rows against robust.csv. The traffic generators use memory buffers only. No actual relay or IP interface exists.

## Inputs and comparison

The first 600 tasks reproduce the prior model using ../external/traces.json. The next 600 are extra test workloads from ../external/inputs.jsonl. In score.py, reference uses the prior training observations. Model inputs are signed lengths or directions of up to 32 datagrams, zero-filled to a common dimension. The wire view includes setup, post starts after settings, payload starts after the additional datagram exchange if present. The basic model advances a virtual clock in millisecond steps with no physical propagation. The WebTransport-like case only exercises a datagram application. RFC references are [HTTP Datagrams](https://www.rfc-editor.org/rfc/rfc9297.html) and [UDP Proxying](https://www.rfc-editor.org/rfc/rfc9298.html).

service.py uses IDs 1200 through 3199. The baseline uses fixed propagation, instantaneous serialization and a variable processing interval per request. Each task has one certificate for all arms. Both service.py and robust.py timestamp outbound data at the client and inbound data on arrival at that client. The earlier, superseded two-endpoint timing run is excluded. No physical endpoints are measured. Stats stop on receipt of the final response, so closure and trailing packets are outside the observation.

robust.py and factor.py use profiles.jsonl, IDs 3200 through 4799 from ../packing/sessions.jsonl. Each record contains the task ID, workload, application write lengths and the inner IP lengths grouped by consecutive application-data direction. The captured order was from a scripted Linux loopback TLS exchange. Only rows with TCP data and an application-phase marker contributed. Pure acknowledgements and inner setup are excluded. Application turn boundaries are supplied to the model. The IP arm sends inert bytes of the measured sizes. It is not IP forwarding. Each incoming packet length is accounted for separately, with further division when it exceeds the lab transport capacity. A real network would change the inner traffic and feedback.

The sensitivity link uses client-to-service RTTs of 10–80 ms, 5/10/20 Mbps uplink, 20/50/100 Mbps downlink, bounded extra waits of up to 2/6/12 ms, a per-direction FIFO, no loss, no cross-traffic and millisecond resolution. Service time has a task-level scale of 4/10/20/40/80 ms and lognormal variation, capped at 500 ms. The virtual link and in-memory processing times are sensitivity parameters. They do not measure an operator. For first_second only events with client timestamps below 1,000 ms enter the model.

The packet models use a random forest of 120 trees with minimum leaf size six and seed 71. For service and robust, task ID partitions are disjoint between training, calibration and evaluation. Both arms of a task always stay together. Held-out mix is a workload class from the same generator. The joint view adds inter-event gaps, total observation duration and summary turn delays to signed outer lengths, counts and directional totals. It never uses the hidden service time. A score strictly above the calibration order statistic counts as positive, allowing at most 1% empirical false positives on calibration. The thresholds are not adjusted for test populations. In some cases, even identical controls exceed this false-alarm target under distribution shift. Check AUC and negative controls together. The lo/hi columns are paired percentile bootstrap intervals for AUC conditional on the fitted model and evaluated tasks, with 1,000 draws. Each accepted field describes one row of the plan, never the entire experiment.

## Accounting, time and input bias

causal.py reads the same 1,600 captured workloads. Each maximal run of one direction is a flight. The data inputs keep application-phase TCP payload packets, warm keeps all packets in the application phase and whole keeps the full recorded exchange. For each flight, lengths become available at the original offsets from that flight's first arrival. Each length is charged two extra bytes. The next 1 ms tick releases the accumulated amount, using the existing fixture's datagram capacity. Prefix independence is tested for the accounting step. It sees neither application markers nor future arrivals. This is a byte-count simulation. It does not encode or forward traffic.

The workload generator, unlike the accounting step, knows the full trace. It serializes flights and charges one processing interval for each application exchange. Acknowledgment flights and setup may add round trips. Within a flight, measured offsets may already include some local processing time. Original cross-flight gaps are replaced by virtual delivery. Receipt at the destination ends each flight. A final client acknowledgment can reach the virtual service later than the final event observable on the client. The raw costs compare each case against app over all 1,600 tasks. Wire volume is the sum of absolute UDP payload lengths in both directions. The reported medians are paired differences or paired relative changes.

clock_audit.py includes a normal application delayed by one tick, a second such run, and the two oracle comparisons free and fused. The latter use charged data-only lengths with all bytes of a flight available at once, with zero and one tick of waiting respectively. clock-summary.json reports equality of complete observations after both JSONL logs are decoded, including timestamps and cost fields. Separate runs have fresh connection randomness. Only 15 tasks have multiple releases in a data flight. These controls reuse the same tasks and cannot establish generalization. In clock.csv, each row names the negative control and the positive case. The scoring program also emits causal.csv with the original ungated app and post controls.

## Third-party data

- [tiredvpn-measurements](https://github.com/tiredvpn/tiredvpn-measurements/tree/8d206a6cd555604b048f9c5b6c226602b2bda53d), CC BY 4.0. report-pairs.json is a reduced and pseudonymized extract. To rebuild it, pass the local GitHub ZIP for that revision to evidence.py. Matching JSON and Markdown outcomes, version equality and a maximum 600-second report-time difference are required. Two unpaired reports are not included. Timeouts cannot identify the cause of failure.
- [Freedom Checker, Ateo Digital](https://ateo.digital/snapshot/), CC BY 4.0. paired-weekly.csv contains grouped counts. To audit, pass the directory of original [daily CSV files](https://github.com/freedomcomedelivery/ateo.digital/tree/main/data/daily) to weekly.py. Keep original line endings, since weekly-sha.json contains Git blob IDs. An absent direct control is not a successful one. No endpoint or routing lists are retained.
- [Encrypted VPN Dataset, Mohamed Naas and Jan Fesl](https://doi.org/10.5281/zenodo.7301756). The third-party archive is not bundled. To recreate transport.csv and the independent synthetic control, run python dataset.py PATH_TO_ZIP, then python transfer.py and python natural.py. The extractor reads the specific JSON layout by chunks, checks the publisher's MD5 for file identity and uses ZIP CRC checks. Each group is one transport family within a file. It records non-overlapping 32-record windows per flow, never across flow boundaries. Training uses non_streaming, testing uses streaming or meet. Sampling is capped at 2,000 evenly spaced windows per file per comparison. The flow_auc field gives equal weight to represented flows at evaluation only. The model still learns from windows. novel_auc excludes exact signed windows present in training. Failure to repeat a window does not imply statistical independence.
- natural.py takes the first eligible bidirectional window per flow from ordinary UDP data. Inputs are signed lengths only. task-counts.json reports the severe selection. Subtracting a nominal 28 bytes is a sensitivity assumption. The other run uses lengths unchanged. Neither replicates a browser or preserves source timing.

Both CC BY sources were reduced, grouped and analyzed here. [CC BY 4.0 terms](https://creativecommons.org/licenses/by/4.0/). Interpretation follows the distinction between reachability anomalies and confirmed interventions in [OONI's guidance](https://ooni.org/support/interpreting-ooni-data/).
