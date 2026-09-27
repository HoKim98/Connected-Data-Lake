# RNGD complete acceptance preflight (2026-09-24)

The [local preflight](../../../../../hack/polytime/furiosa-npu/preflight-rngd-end-to-end.py)
is a read-only diagnosis of the inputs to the
[complete validator](../../../../../hack/polytime/furiosa-npu/validate-rngd-end-to-end.py).
It does not run the final VM, accelerator, 240 models, or HTTP serving test and
cannot substitute for that test. Its saved
[JSON result](../../../tests/reference/rngd-acceptance-preflight-2026-09-24.json)
is `passed=false`, `acceptance_percent=0`, with 0 of 4 required gates passing.
Acceptance is atomic: a complete hardware run must pass all four gates before
the percentage can be 100; any missing gate gives 0.

Run the same diagnosis without touching a card:

```sh
python3 -B hack/polytime/furiosa-npu/preflight-rngd-end-to-end.py
```

An exit code of 1 is the expected failed acceptance verdict for the pinned
current inputs. The JSON records SHA-256 hashes of every input and both scripts.
At this snapshot, all 128 opcode rows lack whole-task, legal-operand, and fault
verification; none of the 15 hardware-function rows is complete. All 240
catalog fixtures are synthetic and lack a native PolyASM driver or artifact.
The implementation-backed PolyASM whole-model registry and the model coverage
file both count 0 ready catalog models of 240. A forged readiness row fails
the registry check.
This diagnosis produces no current-run full-model receipts or GPT-OSS gateway
HTTP series. The published performance targets also omit conditions needed for
an exact same-condition comparison. Historical run output is not admitted as
current-run evidence.
