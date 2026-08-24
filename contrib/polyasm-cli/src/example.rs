extern crate alloc;

use alloc::vec;

use polyasm::{
    ByteOrder, Function, Instruction, Module, Syscall, ValueType,
};

use crate::{always, error::Result};

/// Bytes transferred by the canonical eDMA/ePipe hello-world module.
pub const HELLO_MESSAGE: &[u8] = b"Hello, PolyASM!\n";

/// Builds a self-contained `.poly` hello-world module.
///
/// The bytecode stores the message in fixed guest memory, writes it to eDMA
/// endpoint `1`, reads it back at a different offset, and sends the result to
/// ePipe channel `1`. Its compiler-issued `Always` evidence is derived and
/// preserved exactly as a compiled source module's is, so every engine can
/// lower the callable root and its statement scopes.
pub fn hello() -> Result<Module> {
    let mut module = Module::new(1);
    let mut function = Function::new(
        "hello",
        vec![],
        None,
        vec![ValueType::U64; 5],
        vec![
            Instruction::constant(ValueType::U64, 0, 0),
            Instruction::constant(
                ValueType::U64,
                1,
                u64::from_le_bytes(*b"Hello, P") as i64,
            ),
            Instruction::store(ByteOrder::Little, ValueType::U64, 0, 1, 0),
            Instruction::constant(
                ValueType::U64,
                1,
                u64::from_le_bytes(*b"olyASM!\n") as i64,
            ),
            Instruction::store(ByteOrder::Little, ValueType::U64, 0, 1, 8),
            Instruction::constant(ValueType::U64, 0, 1),
            Instruction::constant(ValueType::U64, 1, 0),
            Instruction::constant(ValueType::U64, 2, 0),
            Instruction::constant(
                ValueType::U64,
                3,
                HELLO_MESSAGE.len() as i64,
            ),
            Instruction::syscall(4, 0, Syscall::EdmaWrite),
            Instruction::constant(ValueType::U64, 0, 1),
            Instruction::constant(ValueType::U64, 1, 0),
            Instruction::constant(ValueType::U64, 2, 32),
            Instruction::constant(
                ValueType::U64,
                3,
                HELLO_MESSAGE.len() as i64,
            ),
            Instruction::syscall(4, 0, Syscall::EdmaRead),
            Instruction::constant(ValueType::U64, 0, 1),
            Instruction::constant(ValueType::U64, 1, 32),
            Instruction::constant(
                ValueType::U64,
                2,
                HELLO_MESSAGE.len() as i64,
            ),
            Instruction::syscall(3, 0, Syscall::EpipeSend),
            Instruction::return_void(),
        ],
    );
    module.push_function(function);
    always::derive_and_preserve(&mut module)?;
    Ok(module)
}

#[cfg(test)]
mod tests {
    use polyasm::{Opcode, decode, encode, verify};

    use super::*;

    #[test]
    fn hello_is_deterministic_verified_poly_bytecode() {
        let module = hello().unwrap();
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
