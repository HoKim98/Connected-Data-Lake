# ePipe stale-descriptor containment — results

Measurements only. Interpretation is in [`ANALYSIS.md`](ANALYSIS.md).

**Source of every number below:** `data/raw/early_contain.csv` and
`data/raw/test-transcript.txt`, produced on 2026-08-25 by
`cargo test --locked -p demo-cxl-guest-runner --profile production early_contain -- --nocapture`
on the host described in `data/raw/ENVIRONMENT.txt`. The binary that produced
them is a `production`-profile build: `release` plus `lto = "fat"`,
`strip = true` and `debug = false`.

**Run identity:** 200 independently seeded trials per arm. Each trial uses a
fresh 4 MiB region, 4 096-byte chunks, ring capacity 64, pool minimum 8 chunks.

## Event counts

| Metric | Events | Trials | Rate |
| --- | ---: | ---: | ---: |
| `poison_emitted_before_detection_bare` | 200 | 200 | 1.000 |
| `poison_emitted_before_detection_epoch` | 0 | 200 | 0.000 |
| `eof_fnv_eventually_detects_bare` | 200 | 200 | 1.000 |
| `bytes_actually_differ` | 200 | 200 | 1.000 |
| `epoch_false_positive_clean` | 0 | 200 | 0.000 |
| `oob_index_rejected` | 200 | 200 | 1.000 |

## What each row counts

| Metric | Counts a trial in which… |
| --- | --- |
| `poison_emitted_before_detection_bare` | the ungated consumer forwarded the recycled buffer downstream before anything detected the corruption |
| `poison_emitted_before_detection_epoch` | the epoch-gated consumer forwarded it |
| `eof_fnv_eventually_detects_bare` | the trailing whole-stream fold diverged, so the corruption was eventually flagged — after forwarding |
| `bytes_actually_differ` | the replayed bytes genuinely differed from the intended bytes (control) |
| `epoch_false_positive_clean` | the epoch gate fired on a stream with correct epochs throughout |
| `oob_index_rejected` | all eight seed-derived out-of-pool descriptor indices were rejected by the point-of-use bounds check |

## Surrounding test outcomes

From `data/raw/test-transcript.txt`. These are pass/fail facts, not
measurements; the lib target reported `14 passed; 0 failed` in 0.02 s.

| Test | Outcome |
| --- | --- |
| `epoch_contains_recycled_slot_before_emit` | ok |
| `capability_wait_budget_accepts_n_and_rejects_n_plus_one` | ok |
| `cancelled_producer_terminal_is_not_success` | ok |
| `capability_windows_are_relative_and_fail_closed` | ok |
| `completed_backing_requires_fresh_run_before_consumer_attach` | ok |
| `layout_is_dynamic_credit_bounded_and_exact` | ok |
| `failed_mapping_still_consumes_region_capability` | ok |
| `region_capability_is_single_use` | ok |
| `success_terminal_recorder_is_single_use_and_role_bound` | ok |
| `retained_run_nonce_collision_is_resampled_before_offer` | ok |
| `success_terminal_requires_exact_final_length` | ok |
| `truncated_read_terminal_is_not_success` | ok |
| `prepared_window_rejects_stale_before_ready_and_cleans_claim` | ok |
| `absent_producer_times_out_promptly_and_releases_mapping` | ok |

## Fixed run parameters

| Parameter | Value |
| --- | ---: |
| region bytes | 4 194 304 |
| chunk bytes | 4 096 |
| ring capacity | 64 |
| pool minimum chunks | 8 |
| trials per arm | 200 |
| hostile indices per out-of-range trial | 8 |
| clean-stream publications per false-positive trial | 6 |
| Cargo profile | `production` (`release` + `lto = "fat"`, `strip = true`, `debug = false`) |
