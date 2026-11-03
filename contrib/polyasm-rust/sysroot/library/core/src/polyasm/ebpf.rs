//! Executes a complete eBPF instruction stream in its encoded order.

mod machine;

/// Encodes one eight-byte eBPF instruction as a little-endian word.
///
/// `opcode` retains the instruction class, ALU width and source kind.
/// `destination` and `source` name physical registers. Branch offsets count
/// instruction slots from the following slot, including both slots of LDDW.
#[stable(feature = "polyasm_ebpf_program", since = "CURRENT_RUSTC_VERSION")]
#[rustc_const_stable(
    feature = "polyasm_ebpf_program",
    since = "CURRENT_RUSTC_VERSION"
)]
pub const fn instruction(
    opcode: u8,
    destination: u8,
    source: u8,
    offset: i16,
    immediate: i32,
) -> u64 {
    assert!(destination < 16 && source < 16);
    opcode as u64
        | (destination as u64) << 8
        | (source as u64) << 12
        | (offset as u16 as u64) << 16
        | (immediate as u32 as u64) << 32
}

/// Executes a self-contained instruction stream and returns register R0.
///
/// The machine starts with a 512-byte stack and its end in R10. Other
/// registers and stack bytes acquire values through executed instructions.
/// Integer ALU, stack loads and stores, LDDW, jumps and EXIT run with their
/// encoded widths and operands. Register division by zero returns zero;
/// remainder by zero retains the dividend.
///
/// # Panics
///
/// Panics for a malformed instruction, an unsupported operation, a read of
/// an unwritten register or stack byte, an invalid memory access, or a run
/// exceeding 65,536 executed instructions. Compiler analysis retains an open
/// result for unsupported operations and exhausted execution budgets.
#[inline(never)]
#[rustc_diagnostic_item = "polyasm_ebpf_execute"]
#[stable(feature = "polyasm_ebpf_program", since = "CURRENT_RUSTC_VERSION")]
pub fn execute<const N: usize>(program: &[u64; N]) -> u64 {
    match machine::run(program).result {
        Ok(value) => value,
        Err(_) => panic!("eBPF instruction execution failed"),
    }
}
