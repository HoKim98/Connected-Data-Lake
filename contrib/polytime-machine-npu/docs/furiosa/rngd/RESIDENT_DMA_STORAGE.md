# Resident host DMA storage

`crates/wasm-direct-dylib-polytime/src/offload.rs` owns a `CallScratch`
per compiled stage, containing reusable input-padding and output vectors.
The execution mutex covers preparation, DMA completion and guest copyback.
Ordinary equal-shape immutable inputs borrow their guest bytes directly.
Mutable prefixes retain their leading rows and copy back their active bytes.
Output vectors carry the active leading extent when trailing dimensions match.
Each vector keeps its capacity between invocations, preserving DMA mappings.

`runtime/resident.rs` owns one zero-filled vector for complete mutable-cache
initialization. Growth commits every 4096-byte page with a volatile zero store.
The kernel's long-term pin operation then uses allocated source pages.
The same zero source supplies every compiled cache allocation in the session.
Contiguous input prefixes also use this resident zero source: trailing tensor
dimensions match, padding equals zero, and the active leading extent travels
over host DMA. PE copies initialize the complete physical allocation first.

Input descriptors from every public port form one host-to-device submission
per chip, split at 1 GiB. Output descriptors follow the same grouping.
Mutable downloads form one additional device-to-host submission per chip.
`host_transfers` expands the EDF Copy fragments; `submit_transfers` retains
the host spans through their completion entries. PE execution starts after
input completion and precedes every output download.

CPU sampling uses the VM executable `/usr/lib/linux-tools-6.8.0-136/perf`:
`sudo /usr/lib/linux-tools-6.8.0-136/perf record -e cpu-clock -F 499 -g -p PID -o /tmp/root-gateway.data -- sleep 8`.
Run the NPU-host HTTP client immediately after sampling starts.
Read with `perf report --stdio --no-children -i /tmp/root-gateway.data` using
the same executable. The original hot path reaches `pin_user_pages_fast`,
`wp_page_copy`, and the VM's cross-CPU TLB invalidation through `copy_user`.
