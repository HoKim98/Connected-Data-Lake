# Resident completion collection

`runtime/driver.rs` publishes each PE batch or DMA command with `ring.submit()`.
It reads completion entries directly for the first1ms after publication.
Each pass consumes the ring's acquired completion tail and releases the head.
The active SQPOLL thread and driver workers continue their independent work.

A completion retains the existing user-data identity and result handling.
PE batches consume every member's completion before returning any saved error.
The caller retains each request buffer and DMA span through completion.
After1ms, the same path uses `submit_and_wait(1)` until every member finishes.
Interrupted submission and wait calls retain the pending command IDs.

This puts short resident calls on the direct completion path and keeps the
existing blocking wait for longer transfers. The own kernel's24-byte DMA
descriptor ABI and PE message format retain their current layouts.

Build the release gateway with `npu,bench-http,tracing`. Its Qwen deployment
uses chip0, PE0–3 and `sq_thread_idle:1000` in the existing VM.
Use `POLYTIME_RESIDENT_TIMING=1` to separate host task duration from PE ticks.
The PE clock advances25 ticks per microsecond.
The single NPU-host HTTP client resides in
`experiments/rngd-gateway-20260929T090842/reproduce.py`.
