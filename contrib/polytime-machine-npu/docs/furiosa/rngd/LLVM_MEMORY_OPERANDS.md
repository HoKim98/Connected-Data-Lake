# LLVM memory operands

`contrib/polytime-frontend-llvm/src/lower.rs` lowers LLVM memory operations.
Each operand enters a PolyASM integer register through `operand`.
Materializing a later operand may spill a previously selected register.
The emitter now holds destination and source until the memory row is emitted.
Move and fill use the same rule; comparison holds all inputs through answer allocation.

## GPT loading case

`Inventory::read_layer_base` returns 13 vectors in a 312-byte aggregate.
LLVM scalarizes the first 9 bytes and copies the remaining 303 bytes.
The affected native sequence was:

```asm
mov %r8, 0x2038(%rsi,%r10)  # save source guest address
mov $303, %r8d             # acquire the same register for count
mov %r8, %rcx
mov %r8, %rsi              # source becomes guest address 303
rep movsb
```

The capacity remained 2880 while pointer and length became zero.
`stage_model::encoded` then reached allocator metadata at guest address −8.

## Inspection procedure

1. Emit the full GPT HTTP entry with `polyasm-llvm-emit` and instantiate it in AOT mode.
2. Send one chat request so checkpoint loading reaches `read_layer_base`.
3. In the generated ELF, locate this function with `objdump -d`.
4. Follow its 303-byte copy after the 13 tensor length comparisons.
5. Track the source address and count separately through the `rep movsb` inputs.
6. The lowering keeps selected addresses in `guarded` while obtaining later operands.
