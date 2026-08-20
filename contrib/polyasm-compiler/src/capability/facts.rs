extern crate alloc;

use alloc::vec::Vec;

use crate::{
    error::{Error, ErrorKind, Result},
    graph::{
        BinaryOperator, Function, Immediate, Instruction, MemoryAddress,
        Operand, UnaryOperator,
    },
};

use super::{InstructionClass, validate::call_types};

pub(super) const BACKEND_NATIVE: u8 = 1 << 0;
pub(super) const BACKEND_RUST: u8 = 1 << 1;
pub(super) const BACKEND_WASM: u8 = 1 << 2;
const PORTABLE_BACKENDS: u8 = BACKEND_NATIVE | BACKEND_RUST | BACKEND_WASM;

#[derive(Copy, Clone, Debug)]
pub(super) struct InstructionFacts {
    pub(super) accelerator: bool,
    backends: u8,
    pub(super) call: bool,
    pub(super) class: InstructionClass,
    pub(super) dynamic_memory: bool,
    pub(super) ebpf: bool,
    pub(super) float: bool,
    pub(super) heap: bool,
    pub(super) memory_effect: bool,
    pub(super) nonstatic_memory: bool,
    pub(super) syscall: bool,
    pub(super) verilog: bool,
}

impl InstructionFacts {
    pub(super) fn new(function: &Function, instruction: &Instruction) -> Self {
        let mut facts = Self {
            accelerator: false,
            backends: 0,
            call: false,
            class: InstructionClass::Integer,
            dynamic_memory: false,
            ebpf: false,
            float: false,
            heap: false,
            memory_effect: false,
            nonstatic_memory: false,
            syscall: false,
            verilog: false,
        };
        match instruction {
            Instruction::Nop => {
                facts.class = InstructionClass::Constant;
                facts.ebpf = true;
                facts.accelerator = true;
                facts.backends = PORTABLE_BACKENDS;
            }
            Instruction::Const { value, .. } => {
                facts.class = InstructionClass::Constant;
                facts.float = value.value_type().is_float();
                facts.ebpf = !facts.float;
                facts.accelerator = true;
                facts.backends = PORTABLE_BACKENDS;
            }
            Instruction::Move { .. } => {
                facts.ebpf = true;
                facts.accelerator = true;
                facts.backends = PORTABLE_BACKENDS;
            }
            Instruction::Unary { operator, ty, .. } => {
                facts.float = ty.is_float();
                facts.class = if facts.float {
                    InstructionClass::Float
                } else {
                    InstructionClass::Integer
                };
                facts.ebpf = !facts.float
                    && matches!(
                        operator,
                        UnaryOperator::Not | UnaryOperator::Neg
                    );
                facts.accelerator = true;
                if !facts.float || matches!(operator, UnaryOperator::Neg) {
                    facts.backends = PORTABLE_BACKENDS;
                }
            }
            Instruction::Binary { operator, ty, .. } => {
                facts.float = ty.is_float();
                facts.class = if facts.float {
                    InstructionClass::Float
                } else {
                    InstructionClass::Integer
                };
                facts.ebpf = !facts.float
                    && !matches!(
                        operator,
                        BinaryOperator::DivSigned
                            | BinaryOperator::DivUnsigned
                            | BinaryOperator::RemSigned
                            | BinaryOperator::RemUnsigned
                    );
                facts.accelerator = true;
                if !facts.float
                    || matches!(
                        operator,
                        crate::graph::BinaryOperator::Add
                            | crate::graph::BinaryOperator::Sub
                            | crate::graph::BinaryOperator::Mul
                            | crate::graph::BinaryOperator::DivSigned
                    )
                {
                    facts.backends = PORTABLE_BACKENDS;
                }
            }
            Instruction::Compare { ty, .. } => {
                facts.float = ty.is_float();
                facts.class = InstructionClass::Compare;
                facts.ebpf = !facts.float;
                facts.accelerator = true;
                facts.backends = PORTABLE_BACKENDS;
            }
            Instruction::Select { ty, .. } => {
                facts.float = ty.is_float();
                facts.class = InstructionClass::Control;
                facts.accelerator = true;
                facts.backends = PORTABLE_BACKENDS;
            }
            Instruction::Load {
                address, ty, width, ..
            } => {
                facts.class = InstructionClass::Memory;
                facts.dynamic_memory = !address.is_bounded();
                facts.float = ty.is_float();
                facts.memory_effect = true;
                facts.nonstatic_memory =
                    matches!(address, MemoryAddress::Register { .. });
                facts.ebpf = !facts.dynamic_memory && !facts.float;
                facts.backends =
                    memory_backends(*address, width.bytes() == ty.width() / 8);
            }
            Instruction::Store {
                address,
                src,
                width,
                ..
            } => {
                facts.class = InstructionClass::Memory;
                facts.dynamic_memory = !address.is_bounded();
                facts.memory_effect = true;
                facts.nonstatic_memory =
                    matches!(address, MemoryAddress::Register { .. });
                facts.ebpf = !facts.dynamic_memory;
                facts.backends = memory_backends(
                    *address,
                    width.bytes()
                        == function.registers[*src as usize].width() / 8,
                );
            }
            Instruction::Atomic { address, .. } => {
                facts.class = InstructionClass::Atomic;
                facts.dynamic_memory = !address.is_bounded();
                facts.memory_effect = true;
                facts.nonstatic_memory =
                    matches!(address, MemoryAddress::Register { .. });
                facts.ebpf = !facts.dynamic_memory
                    && !matches!(address, MemoryAddress::Fixed(_));
                if !matches!(address, MemoryAddress::Stack(_)) {
                    facts.backends = BACKEND_RUST | BACKEND_WASM;
                }
            }
            Instruction::Call {
                function: callee,
                args,
                results,
            } => {
                facts.call = true;
                facts.class = InstructionClass::Call;
                if call_types(function, *callee, args, results).is_ok() {
                    facts.backends = BACKEND_RUST | BACKEND_WASM;
                }
            }
            Instruction::Syscall { .. } => {
                facts.class = InstructionClass::Call;
                facts.backends = BACKEND_RUST | BACKEND_WASM;
                facts.syscall = true;
            }
            Instruction::MemoryGrow { .. } => {
                facts.class = InstructionClass::Memory;
                facts.dynamic_memory = true;
                facts.memory_effect = true;
                facts.nonstatic_memory = true;
            }
            Instruction::MemorySize { .. } => {
                facts.class = InstructionClass::Memory;
                facts.backends = PORTABLE_BACKENDS;
            }
            Instruction::HeapAlloc { .. } => {
                facts.class = InstructionClass::Memory;
                facts.dynamic_memory = true;
                facts.heap = true;
                facts.memory_effect = true;
                facts.nonstatic_memory = true;
            }
        }
        facts.verilog = facts.accelerator
            && match instruction {
                Instruction::Binary {
                    operator, ty, rhs, ..
                } if !ty.is_float() => legal_integer_divisor(*operator, *rhs),
                _ => true,
            };
        facts
    }

    #[inline]
    pub(super) const fn supports(self, backend: u8) -> bool {
        self.backends & backend != 0
    }
}

fn legal_integer_divisor(operator: BinaryOperator, rhs: Operand) -> bool {
    let signed = matches!(
        operator,
        BinaryOperator::DivSigned | BinaryOperator::RemSigned
    );
    if !signed
        && !matches!(
            operator,
            BinaryOperator::DivUnsigned | BinaryOperator::RemUnsigned
        )
    {
        return true;
    }
    let Operand::Immediate(value) = rhs else {
        return false;
    };
    match value {
        Immediate::I32(value) => value != 0 && (!signed || value != -1),
        Immediate::I64(value) => value != 0 && (!signed || value != -1),
        Immediate::U32(value) => value != 0,
        Immediate::U64(value) => value != 0,
        Immediate::F32(_) | Immediate::F64(_) => true,
    }
}

fn memory_backends(address: MemoryAddress, native_width: bool) -> u8 {
    let backends = match address {
        MemoryAddress::Fixed(_) => PORTABLE_BACKENDS,
        MemoryAddress::Register {
            offset,
            upper_bound: Some(_),
            ..
        } if offset >= 0 => PORTABLE_BACKENDS,
        MemoryAddress::Register { .. } => BACKEND_RUST | BACKEND_WASM,
        MemoryAddress::Stack(_) => 0,
    };
    if native_width {
        backends
    } else {
        backends & !BACKEND_NATIVE
    }
}

pub(super) fn validate_native_memory(
    function: &Function,
    memory_pages: Option<u32>,
) -> Result<()> {
    for (block, source) in function.blocks.iter().enumerate() {
        for (instruction, operation) in source.instructions.iter().enumerate() {
            let (width, address) = match operation {
                Instruction::Load { width, address, .. }
                | Instruction::Store { width, address, .. } => {
                    (*width, *address)
                }
                _ => continue,
            };
            let memory_bytes = u64::from(
                memory_pages
                    .filter(|&pages| pages != 0)
                    .ok_or(Error::new(ErrorKind::InvalidMemory))?,
            ) * polyasm::PAGE_SIZE as u64;
            let upper_bound = match address {
                MemoryAddress::Fixed(address) => u64::from(address),
                MemoryAddress::Register {
                    offset,
                    upper_bound: Some(upper_bound),
                    ..
                } if offset >= 0 => u64::from(upper_bound.get()),
                MemoryAddress::Register { .. } | MemoryAddress::Stack(_) => {
                    return Err(Error::new(ErrorKind::InvalidMemory)
                        .at_block(block as u32)
                        .at_instruction(instruction as u32));
                }
            };
            if upper_bound
                .checked_add(u64::from(width.bytes()))
                .is_none_or(|end| end > memory_bytes)
            {
                return Err(Error::new(ErrorKind::InvalidMemory)
                    .at_block(block as u32)
                    .at_instruction(instruction as u32));
            }
        }
    }
    Ok(())
}

pub(super) fn validate_static_memory_upper(
    function: &Function,
    memory_pages: u32,
) -> Vec<Error> {
    let memory_bytes = u64::from(memory_pages) * polyasm::PAGE_SIZE as u64;
    let mut errors = Vec::new();
    for (block, source) in function.blocks.iter().enumerate() {
        for (instruction, operation) in source.instructions.iter().enumerate() {
            let (width, address) = match operation {
                Instruction::Load { width, address, .. }
                | Instruction::Store { width, address, .. }
                | Instruction::Atomic { width, address, .. } => {
                    (*width, *address)
                }
                _ => continue,
            };
            let upper_bound = match address {
                MemoryAddress::Stack(_) => continue,
                MemoryAddress::Fixed(address) => u64::from(address),
                MemoryAddress::Register {
                    offset,
                    upper_bound: Some(upper_bound),
                    ..
                } if offset >= 0 => u64::from(upper_bound.get()),
                MemoryAddress::Register { .. } => {
                    errors.push(
                        Error::new(ErrorKind::InvalidMemory)
                            .at_block(block as u32)
                            .at_instruction(instruction as u32),
                    );
                    continue;
                }
            };
            if upper_bound
                .checked_add(u64::from(width.bytes()))
                .is_none_or(|end| end > memory_bytes)
            {
                errors.push(
                    Error::new(ErrorKind::InvalidMemory)
                        .at_block(block as u32)
                        .at_instruction(instruction as u32),
                );
            }
        }
    }
    errors
}

#[cfg(test)]
mod tests {
    use super::{
        BACKEND_NATIVE, BACKEND_RUST, BACKEND_WASM, InstructionFacts,
        memory_backends,
    };
    use crate::graph::{
        Function, Instruction, MemoryAddress, MemoryWidth, Signature, ValueType,
    };

    #[test]
    fn fixed_integer_load_store_are_user_ebpf_instruction_facts() {
        let mut function = Function::new("fixed", Signature::default());
        function.registers.push(ValueType::U64);

        let load = Instruction::Load {
            order: polyasm::ByteOrder::Little,
            ty: ValueType::U64,
            width: MemoryWidth::U64,
            dst: 0,
            address: MemoryAddress::Fixed(8),
        };
        let store = Instruction::Store {
            order: polyasm::ByteOrder::Little,
            width: MemoryWidth::U64,
            address: MemoryAddress::Fixed(8),
            src: 0,
        };

        assert!(InstructionFacts::new(&function, &load).ebpf);
        assert!(InstructionFacts::new(&function, &store).ebpf);
    }

    #[test]
    fn narrow_memory_accesses_exclude_only_native() {
        assert_eq!(
            memory_backends(MemoryAddress::Fixed(0), false),
            BACKEND_RUST | BACKEND_WASM
        );
        assert_eq!(
            memory_backends(MemoryAddress::Fixed(0), true),
            BACKEND_NATIVE | BACKEND_RUST | BACKEND_WASM
        );
    }
}
