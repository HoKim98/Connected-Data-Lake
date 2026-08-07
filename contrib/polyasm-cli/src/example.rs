use polyasm::Module;

/// Bytes transferred by the canonical eDMA/ePipe hello-world module.
pub use polyasm_runtime::HELLO_MESSAGE;

/// Builds a self-contained `.poly` hello-world module.
///
/// The bytecode stores the message in fixed guest memory, writes it to eDMA
/// endpoint `1`, reads it back at a different offset, and sends the result to
/// ePipe channel `1`.
pub fn hello() -> Module {
    polyasm_runtime::edma_epipe_hello()
}

#[cfg(test)]
mod tests {
    use polyasm::{Opcode, decode, encode, verify};

    use super::*;

    #[test]
    fn hello_is_deterministic_verified_poly_bytecode() {
        let module = hello();
        verify(&module).unwrap();
        let first = encode(&module).unwrap();
        let second = encode(&module).unwrap();
        assert_eq!(first, second);
        assert_eq!(decode(&first).unwrap(), module);
        let code = module.functions()[0].code();
        assert_eq!(
            code.iter()
                .filter(|instruction| instruction.opcode == Opcode::Syscall)
                .count(),
            3
        );
    }
}
