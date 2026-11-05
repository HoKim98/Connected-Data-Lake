# Packet range

`PacketDataRange` is tag **5396** (`0x1514`). It checks one constant prefix of
one contiguous packet window, and leaves packet bytes and the packet action
to other rows.

```rust
PacketDataRange {
    answer: Banked<IntegerFile>,
    start: Banked<IntegerFile>,
    end: Banked<IntegerFile>,
    length: u32,
}
```

The `PacketRange` wire schema is the three register bytes `answer`, `start`,
`end`, followed by `length` in four little-endian bytes. The two-byte tag is
little-endian, and the complete instruction occupies nine code bytes.
Register fields use the register enum; their byte form is the wire encoding.

`start` is the original `PacketDataStart` pointer and `end` its matching
`PacketDataEnd` pointer. Both keep the full 64-bit address and one live
context's provenance. Their contiguous window covers the packet data alone,
apart from separately allocated fragments and the headroom before it. A
range fact comes from a valid packet environment with matching provenance.

For that window, the instruction writes **1** exactly when `start <= end`,
unsigned `start + length` stays in range, and the sum is at or before `end`;
otherwise it writes **0**. The answer is canonical across the complete
integer register, and both operands are read before the answer is written. A
zero-length prefix succeeds in a valid empty window. The opcode measures from
the original packet origin with an unsigned length; the eighteen ABS/IND
instructions keep their signed offsets, fragment access and whole-invocation
zero termination.

Both predicate outcomes continue execution, and the caller selects
`Drop = 1`, another result or another path. The opcode's packet effect is
`Action::DataRange`, `Reads::StartAndEnd`, `Control::ContinueWithRangeFact`
and `Written::One(Field::Answer)`. It works on registers alone and always
completes.

A true answer establishes exactly `[start, start + length)` readable through the
original pointer. The range fact follows the precise boolean and the original
pointer through branches, moves, spills and calls; a false answer leaves the
known ranges as they were. Register allocation keeps native packet pointer types in spills.

## Rust

The 64-bit PolyASM core API exposes an opaque `PacketContext` and
`PacketWindow<'packet>` with private original boundary fields.
`PacketContext::window()` borrows that pair, and
`PacketWindow::prefix::<LENGTH>()` returns `Option<&'packet [u8; LENGTH]>`
through the dedicated intrinsic. Copies keep the original pointers, the
reference lives within the borrowed context, and safe code reaches a context
and a window through the runtime alone.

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

The intrinsic is `packet_data_range::<LENGTH>(PacketDataRange { window }) -> bool`.
`LENGTH: usize` fits `u32`: the prefix method holds that with an inline const
assertion, and compiler lowering holds it for direct calls.

## Compiler lowering

Core diagnostic items are `polyasm_packet_window` and
`polyasm_packet_data_range_operands`. HIR accepts one constant generic
parameter, the named operand struct, and a bool result. Lowering reads the
nested `window.start` and `window.end` by field identity and evaluated layout,
randomized Rust layouts included.

LLVM uses one declaration, `__polyasm_packet_data_range`, with
`i1 (ptr start, ptr end, i32 length)`. The final `i32` is an **unsigned
constant**, values above `i32::MAX` included. The LLVM frontend reads that
declaration directly as opcode 5396 and canonicalizes the boolean across the
PolyASM integer register. The declaration stays effectful and
non-speculatable, and the true-path pointer is the exact input pointer.

Cranelift uses the same dedicated symbol with two pointer-width arguments, a
constant `I32` length and a canonical `I8` boolean result. The
instruction-carrying call becomes exactly `PacketDataRange`, and optimization
and register allocation keep the effect and the original operands, with the
result zero-extended to the whole integer file.

`Always<XDP, arch::Xdp>` analysis follows the actual entry or filter function
or closure. It recognizes the opaque context and window provenance, the fixed
unsigned prefix, and byte-array loads dominated by the true answer. The
ordinary `filter(&[u8; 14])` carries its own callable range fact, and a machine's
encoding capabilities are checked before `Always` is granted.

## Native lowering

A machine emitter writes a fixed sequence of native conditional instructions
in a direct, inline, single-opcode `emit_PacketDataRange`. The exact predicate
and path-sensitive range fact hold under aliases among the answer and operand
registers. Every other machine implements the same unsigned overflow and range
behaviour with its native operations.
