# LLVM data placement for 64-bit guests

GPT retains 65,248,815,744 bytes of encoded model parameters.
The LLVM body reader originally linked every image against the 32-bit stack
base, 4,286,574,592. Its allocator reached that boundary while reading the
first large model tables and entered the Rust allocation-failure handler.
The VM still had space for the complete resident model.

`polytime-backend-jit/src/analysis/steps.rs::Bodies::open` now decodes the
executable pointer width before linking and calls `stack_base_for(width)`.
The 64-bit boundary is 1,099,503,235,072 on the current host geometry.
The runtime reservation and LLVM image linker use this same boundary.

The linker rewrites a data-address instruction above 4 GiB as `Xconst64`.
Both instructions occupy the same eleven wire bytes. The new instruction
carries the entire resolved address in its eight-byte immediate field.
The body reader accepts this linker transition and keeps the wide immediate.
The LLVM emitter then writes that full value into the integer register.
This uses the linker's existing placement and relocation rules.

Generate the native module and its LLVM text:

```sh
POLYTIME_LLVM_AOT_KEEP_IR=/mnt/build/polytime-goal3-gpt/root-wide-data.ll /mnt/build/connected-data-lake/target/release/wasm-direct build --polytime-emitter llvm --emit so --artifact-dir /mnt/build/polytime-goal3-gpt/root-wide-data-aot /mnt/build/polytime-goal3-gpt/gpt-http-resident-entry.poly
```

The allocation path in `dlmalloc::malloc_slow` receives the full heap boundary.
The ordinary Rust allocator and model loader consume these relocated addresses.
The GPT image selects `18gpt_oss_120b_guest13polyasm_entry`, record 572,
and carries 1,860 records in 12,827,188 bytes.

The ordinary GPT module compiled in 6.37 s: 1,853 linked records,
1,045 promoted frames and 122 specialized instances. Its generated allocator
loads the complete 1,099,503,235,072-byte boundary as an i64 constant.

On the same VM, the corrected guest reached 69,140,984 KiB RSS while
retaining the GPT model; the preceding 4 GiB allocation stop was passed.
