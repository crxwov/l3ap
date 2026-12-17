# L3AP / interleaved file recovery

Local fork of the XOR routine from the L3AP coding study. This offline model handles complete files in memory. No sockets, encryption, authentication or VPN integration. CRC32 and SHA-256 detect accidental damage only.

Run with Python 3.12 from lab. The first command runs tests, the second reproduces results.json. The last simulates one lost frame, shuffles the rest, verifies the bytes and creates a new file without overwriting existing files.

~~~sh
python -B -m unittest -q
python -B run.py
python -B run.py ../l3ap.svg --drop 1 --out recovered.svg
~~~

Each row contains up to eight 1200-byte data fragments and one XOR repair fragment. Every frame costs 49 extra bytes. The baseline emits rows in order. Interleaving reads columns across eight rows, keeping the final partial row with the previous batch when necessary. With at least eight full rows (76800 input bytes), any eight consecutive frames touch distinct rows. A short last row can remove one position from subsequent columns, leaving at least eight full rows. Separate batches share no rows. Smaller files and multiple bursts lack this guarantee. Longer buffering may increase latency.

| Input bytes | Sent bytes | Eight-frame burst recovery, sequential | Interleaved |
|---:|---:|---:|---:|
| 76800 | 89928 | 0/65 | 65/65 |
| 76801 | 90028 | 0/67 | 67/67 |
| 153600 | 179856 | 0/137 | 137/137 |

Both variants use identical frame sets. The experiment enumerates all start positions for each burst length and verifies reconstruction after shuffling. It measures recovery for one contiguous loss event. It does not measure throughput or network reliability.

## Privacy decision

Reject this standalone format for privacy. Even ignoring the explicit size and repeated digest, all 600 boundary cases disclosed exact input length from frame lengths alone. With N intact frames, N minus ceil(N/9) gives the data count. Only the last data fragment can be short and its size is the minimum body length.

The [Habr overview](https://habr.com/ru/articles/992232/) discusses multiple layers of observation. The [IMC 2022 measurements](https://censoredplanet.org/assets/tspu-imc22.pdf) document historical network observations. Neither provides a current detection rate for this prototype. No live filtering was tested.
