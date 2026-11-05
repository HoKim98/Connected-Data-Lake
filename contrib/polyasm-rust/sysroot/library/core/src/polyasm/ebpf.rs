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
/// Integer ALU, entry-stack loads and stores, LDDW, jumps, local scalar calls
/// and EXIT run with their encoded widths and operands. Local calls preserve
/// caller R6 through R9 and carry the callee's R0 to the continuation. Callee
/// stack accesses retain an open result until their separate frame storage
/// is available. Register division by zero returns zero;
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

/// Executes encoded instructions with a scalar in R0 and one read-only
/// memory allocation. `LDDW` with source 2, immediate 0 and a continuation
/// immediate selects a byte offset into that allocation. R10 starts at the
/// end of the private 512-byte stack; other registers start unwritten.
///
/// `FLAGS` accepts 0 or Linux's state-frequency flag (8). Encoded jumps,
/// including `JA +0`, retain their original checkpoint positions in Linux
/// analysis. Runtime execution follows the scalar input and the actual
/// bytes; Linux analysis separately tracks stack halves at checkpoints.
///
/// # Panics
///
/// Panics for the execution faults documented by `execute`, an unsupported
/// flag, or a write into the read-only input allocation.
#[inline(never)]
#[rustc_diagnostic_item = "polyasm_ebpf_execute_with"]
#[stable(feature = "polyasm_ebpf_program", since = "CURRENT_RUSTC_VERSION")]
pub fn execute_with<const FLAGS: u32, const N: usize, const M: usize>(
    program: &[u64; N],
    scalar: u64,
    memory: &[u8; M],
) -> u64 {
    assert!(FLAGS & !8 == 0);
    match machine::run_input(program, scalar, memory).result {
        Ok(value) => value,
        Err(_) => panic!("eBPF instruction execution failed"),
    }
}

/// Executes one scalar eBPF ALU operation with its encoded width and source
/// kind.
///
/// `OPCODE` holds an ALU32 or ALU64 opcode. Register operations use `source`
/// and require `IMMEDIATE == 0`; immediate operations use `IMMEDIATE` with
/// the instruction's sign extension. ALU32 writes zero-extend to 64 bits.
/// Register shift execution masks the count to the ALU width. Linux analysis
/// separately retains the instruction's scalar range, including an open range
/// for oversized register shifts. Memory bounds remain properties of the
/// surrounding Rust accesses.
///
/// ADD, SUB, MUL, unsigned DIV/MOD, OR, AND, shifts, NEG, XOR and MOV use the
/// same scalar operations as `execute`. DIV by zero returns zero and MOD by
/// zero retains the dividend. Signed DIV/MOD and endian conversion use their
/// full instruction-stream representation.
///
/// # Panics
///
/// Panics for an unsupported opcode or a reserved immediate encoding.
#[inline(never)]
#[rustc_diagnostic_item = "polyasm_ebpf_alu"]
#[stable(feature = "polyasm_ebpf_program", since = "CURRENT_RUSTC_VERSION")]
pub fn alu<const OPCODE: u8, const IMMEDIATE: i32>(
    destination: u64,
    source: u64,
) -> u64 {
    match machine::alu(OPCODE, IMMEDIATE, destination, source) {
        Ok(value) => value,
        Err(_) => panic!("eBPF scalar ALU execution failed"),
    }
}
