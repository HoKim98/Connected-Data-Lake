# Packet range contract

`PacketDataRange` is tag **5396** (`0x1514`). It tests one constant prefix of one contiguous packet window. It does not read packet bytes or choose a packet action.

```rust
PacketDataRange {
    answer: Banked<IntegerFile>,
    start: Banked<IntegerFile>,
    end: Banked<IntegerFile>,
    length: u32,
}
```

The `PacketRange` wire schema is the three register bytes `answer`, `start`, `end`, followed by `length` in four little-endian bytes. The two-byte tag is little-endian. The complete instruction occupies nine code bytes. Register fields use the register enum; their byte representation is only a wire encoding.

`start` is the original `PacketDataStart` pointer and `end` its matching `PacketDataEnd` pointer. Both retain the full 64-bit address and one live context's provenance. Their contiguous window excludes separately allocated fragments and headroom preceding data. Missing or mismatched provenance is an invalid packet environment and must never grant a proof.

For that window, the instruction writes **1** exactly when `start <= end`, unsigned `start + length` does not overflow, and the sum is at or before `end`. Otherwise it writes **0**. The answer is canonical across the complete integer register; both operands are read before the answer is written. A zero-length prefix succeeds in a valid empty window. Reversed boundaries, overflowing sums, and insufficient contiguous bytes fail. There is no signed offset or alternate packet origin in this opcode. The existing eighteen ABS/IND instructions retain their signed offsets, fragment access, and whole-invocation zero termination.

Both predicate outcomes continue execution. The caller may select `Drop = 1`, another result, or another path. The opcode's packet effect is `Action::DataRange`, `Reads::StartAndEnd`, `Control::ContinueWithRangeProof`, and `Written::One(Field::Answer)`. It has no linear-memory access, memory run, or intrinsic fault. A machine may reject an invalid environment separately.

A true answer proves exactly `[start, start + length)` readable through the original pointer. This proof follows the precise boolean and the original pointer through branches, moves, spills and calls. False gives no additional range. Replacing the predicate with scalar subtraction, reloading DataStart after the check, speculating a protected load, or dropping the proof-bearing instruction as a pure scalar calculation is invalid. Register allocation must preserve native packet pointer types in spills; scalar serialization is insufficient.

## Rust

The 64-bit PolyASM core API exposes an opaque `PacketContext` and `PacketWindow<'packet>` with private original boundary fields. `PacketContext::window()` borrows that pair. `PacketWindow::prefix::<LENGTH>()` returns `Option<&'packet [u8; LENGTH]>` through the dedicated intrinsic. It never converts the window to a scalar length. Copies keep the original pointers. The reference cannot outlive the borrowed context, and safe code cannot construct a context or forge a window.

```rust
fn filter(header: &[u8; 14]) -> u32 {
    match u16::from_be_bytes([header[12], header[13]]) {
        0x0800 => 1,
        _ => 2,
    }
}

fn polyasm_entry(context: &core::polyasm::PacketContext) -> u32 {
    let Some(header) = context.window().prefix::<14>() else { return 1 };
    filter(header)
}
```

The intrinsic is `packet_data_range::<LENGTH>(PacketDataRange { window }) -> bool`. `LENGTH: usize` must fit `u32`; both direct intrinsic calls and prefix calls reject larger constants at compile time. The prefix method has an inline const assertion, while compiler lowering must enforce the direct-call rule. No ordinary runtime function definition implements the intrinsic.

## Compiler lowering

Core diagnostic items are `polyasm_packet_window` and `polyasm_packet_data_range_operands`. HIR accepts one constant generic parameter, the named operand struct, and a bool result. Lowering obtains the nested `window.start` and `window.end` by field identity and evaluated layout, including randomized Rust layouts. Neither tuple ABI order nor source field offsets may be assumed.

LLVM uses one declaration, `__polyasm_packet_data_range`, with `i1 (ptr start, ptr end, i32 length)`. The final i32 is an **unsigned constant**, including values above `i32::MAX`; reject a wider constant before narrowing. The LLVM frontend consumes that declaration directly as opcode 5396 and canonicalizes the boolean across the PolyASM integer register. There must be no linked helper body. Keep the declaration effectful and non-speculatable: `readnone`, `readonly`, pure memory effects, or transformations into end-minus-start cannot preserve its verifier proof. The true-path pointer must be the exact input pointer. No changes are permitted to the existing packet load termination model.

Cranelift uses the same dedicated symbol contract with two pointer-width arguments, a constant I32 length, and a canonical I8 boolean result. The instruction-carrying call/relocation becomes exactly `PacketDataRange`, not generic comparison opcodes. Preserve the effect and original operands through optimization and register allocation, zero-extending the result to the whole integer file. LLVM and Cranelift symbol lowering are separate subsequent crate tasks.

`Always<XDP, arch::Xdp>` analysis must follow the actual entry/filter function or closure. Recognize the opaque context/window provenance, the fixed unsigned prefix, and byte-array loads dominated by the true proof. Do not grant a blanket proof to arbitrary raw pointers, mixed windows, or integer-derived lengths. The ordinary `filter(&[u8; 14])` can still carry its own actual callable proof. Capability restrictions of a particular machine's encodings must be checked before granting Always. The alias or type alone is not proof of the function body.

## Native Linux verification

The direct instruction experiment on Linux `7.0.0-30-generic` preserves the successful pointer through canonical boolean branches, boolean and pointer spills, boolean inversion, nullable pointer conversion and spill, BPF-to-BPF calls, nullable packet-pointer returns, and caller-stack window returns. All nine positive variants pass verifier load and return the expected result for lengths 14, 15, 16, and 64 with a checked prefix of 16. Reloading the packet start after the check, reading on the false path, and overwriting the predicate to force success are rejected. This establishes the boolean design's viability; it does not replace subsequent compiler and machine integration tests.

The machine emitter may emit a fixed sequence of native conditional instructions; its Rust `emit_PacketDataRange` method must remain a direct, inline, single-opcode implementation without emitter selector arguments or delegation to generic emission helpers. The exact predicate and path-sensitive proof must survive aliases among the answer and operand registers. Other machines must implement the same unsigned overflow and range behavior using their native operations, or make an explicit per-machine capability refusal.
