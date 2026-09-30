# Qwen resident HTTP measurements

All rows below used the64vCPU/104GiB/Linux7.0.0-30/Q35/IRQsplit VM,
one npu3 fused PE0–3 group, and the NPU-host HTTP client on port18126.
The prompt asks for integers1 through100; each response contains16 tokens
and the selected token plus five log probabilities at every position.

Artifacts and self-contained client:
`experiments/rngd-gateway-20260929T090842/` contains `reproduce.py`,
`official.json`, `gateway-resident-chain.json`, `gateway-task-data.json`,
and `gateway-small-scatter.json`. Invoke `python3 reproduce.py LABEL
--count 3 --output DIRECTORY` on the NPU host. The script excludes its
initial warmup and reports a log-time normal-approximation interval.

Set `POLYTIME_RESIDENT_TIMING=1` for phase and PE counters every512 calls.
After the final change, calls2560→3072 used18973µs of input preparation,
77808µs of task submission,14370µs of output handling, and6254µs of mutable
downloads. PE counters separate6122µs of program copying and60800µs of work.
