# Measurement

## What was measured (slide 35)

- Client node and gateway/server node were separate machines; the gateway was
  also separate from four Ceph storage nodes (Rook-managed).
- Workload: a **29.61 GiB** Thunderbird log and a **literal `ERROR` filter**,
  repeated **100 trials per condition**.
- The evaluation reports a transfer amount per condition; it does not identify
  a specific link counter. Traffic between the gateway and Ceph, and traffic
  inside Ceph, were **not** reported separately.

Source: Connected Data Lake evaluation topology and workload. Numbers below are
reconstructed from published results.

## Result 1 — transfer (slide 36)

| Condition | Reported transfer amount |
|---|---|
| Client downloads all input | 29.61 GiB |
| Gateway-side filter, result only | 6.64 MiB |

**99.978 % less reported transfer.** This does not claim that Ceph has no
internal traffic; it says the client receives the selective result instead of
the raw dataset.

## Result 2 — elapsed time (slide 37)

Same 29.61 GiB ERROR-filter workload · mean of 100 trials.

| Condition | Mean elapsed |
|---|---|
| Client downloads all input, then filters locally | 46.98 s |
| Gateway-side WebAssembly filter | 25.62 s |
| Gateway-side native Rust filter | 15.45 s |

- Wasm offload is **45.5 % faster** than client-side filtering.
- Wasm remains **65.9 % slower** than native offload — the sandbox has a cost,
  but the end-to-end system still benefits when it avoids the large client
  transfer.
