# GPT gateway launch environment

The established VM mounts host `/mnt/build` for reading. Native AOT artifacts
use a VM-local cache and temporary directory. The complete launch is:

```sh
sudo -n env POLYTIME_AOT_PROGRESS=1 \
 POLYTIME_LLVM_AOT_CACHE=/tmp/root-polytime-llvm-cache \
 POLYTIME_RESIDENT_TIMING=1 \
 /mnt/build/polytime-goal3-gpt/wasm-direct-peer-counters gateway \
 --polytime-mode aot --polytime-emitter llvm \
 --polytime-npu-deployment /mnt/build/polytime-goal3-gpt/gateway-prompt-logits.json \
 --watcher-dir /mnt/build/polytime-goal3-gpt/serve-prompt-logits \
 --addr 0.0.0.0:8000 --max-local-threads 1 --log-level warn \
 >/tmp/root-gpt-gateway-prompt-logits.log 2>&1
```

The default LLVM cache directory points into `/mnt/build`. Explicitly select
the writable path above. HTTP8000 can listen while the model route is still
opening; start the benchmark after the AOT allocator messages appear.
The caller on the NPU host uses18126, forwarded to this VM's8000.

The VM's `/tmp` is16GiB. Each GPT preparation stores roughly1.8GiB of
linked EDF and FXB artifacts in its owned temporary directory. After an
owned gateway exits, remove its identified directory to release this space.
Keep directories for active processes and retained capture artifacts.

Attach the standalone gdbserver after AOT allocation starts. PE bootstrap
management commands occupy several minutes and delay early attach handshakes.
A local SSH forward22348→VM2348 carries the debugger protocol.
