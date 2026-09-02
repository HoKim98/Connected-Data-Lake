extern crate alloc;

use alloc::vec::Vec;

use crate::{
    capability::{InstructionClass, validate::call_types},
    error::{Error, ErrorKind, Result},
    graph::{
        BinaryOperator, Function, Instruction, MemoryAddress, Operand,
        UnaryOperator, ValueType, integer_division_operators,
        signed_integer_division_operators,
    },
};
use ::wasm_direct_core::primitive::{U64Primitive};
use ::wasm_direct_core::primitive::{ShortPrimitive};

pub(super) const BACKEND_NATIVE: u8 = 1 << 0;
pub(super) const BACKEND_RUST: u8 = 1 << 1;
pub(super) const BACKEND_WASM: u8 = 1 << 2;
/// Machine words the native lane's fixed argument table carries.
const NATIVE_ARGUMENT_WORDS: usize = 8;
const PORTABLE_BACKENDS: u8 = BACKEND_NATIVE | BACKEND_RUST | BACKEND_WASM;

enum MemoryAddressClass {
    Bounded(u64),
    Stack,
    Unbounded,
}

macro_rules! memory_address_class {
    ($address:expr) => {
        match $address {
            MemoryAddress::Fixed(address) => {
                MemoryAddressClass::Bounded(u64::from(address))
            }
            MemoryAddress::Register {
                offset,
                upper_bound: Some(upper_bound),
                ..
            } if offset >= 0 => {
                MemoryAddressClass::Bounded(u64::from(upper_bound.get()))
            }
            MemoryAddress::Register { .. } => MemoryAddressClass::Unbounded,
            MemoryAddress::Stack(_) => MemoryAddressClass::Stack,
        }
    };
}

#[derive(Copy, Clone, Debug)]
pub(super) struct InstructionFacts {
    pub(crate) accelerator: bool,
    backends: u8,
    pub(crate) call: bool,
    pub(crate) class: InstructionClass,
    pub(crate) dynamic_memory: bool,
    pub(crate) ebpf: bool,
    pub(crate) float: bool,
    pub(crate) heap: bool,
    pub(crate) memory_effect: bool,
    pub(crate) nonstatic_memory: bool,
    pub(crate) syscall: bool,
    pub(crate) verilog: bool,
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
                facts.float = ty.is_float()
                    || matches!(operator, UnaryOperator::Reinterpret(_));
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
                facts.accelerator =
                    !matches!(operator, UnaryOperator::Reinterpret(_));
                if matches!(operator, UnaryOperator::Reinterpret(_)) {
                    facts.backends = PORTABLE_BACKENDS;
                } else if !facts.float || matches!(operator, UnaryOperator::Neg)
                {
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
                    && !matches!(operator, integer_division_operators!());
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
                        == function.registers[src.to_usize()].width() / 8,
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
    let signed = matches!(operator, signed_integer_division_operators!());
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
    match value.integer_divisor_flags() {
        Some((zero, negative_one)) => !zero && (!signed || !negative_one),
        None => true,
    }
}

fn memory_backends(address: MemoryAddress, native_width: bool) -> u8 {
    let backends = match memory_address_class!(address) {
        MemoryAddressClass::Bounded(_) => PORTABLE_BACKENDS,
        MemoryAddressClass::Unbounded => BACKEND_RUST | BACKEND_WASM,
        MemoryAddressClass::Stack => 0,
    };
    if native_width {
        backends
    } else {
        backends & !BACKEND_NATIVE
    }
}

/// Returns whether the native lane's fixed platform ABI can enter this
/// function.
///
/// A native region is entered through one immutable argument table: at most
/// eight machine words in, at most one out, every one of them a 64-bit
/// integer, and a memory-bearing region spends its first word on the hidden
/// guest-memory base. A region outside that shape can never complete
/// natively, and a lane offered for a region it cannot enter is compared as
/// an optimum that only ever falls back.
pub fn native_abi_admits(function: &Function) -> bool {
    function.signature.params.len()
        + usize::from(uses_native_guest_memory(function))
        <= NATIVE_ARGUMENT_WORDS
        && function.signature.returns.len() <= 1
        && function
            .signature
            .params
            .iter()
            .chain(&function.signature.returns)
            .all(|ty| matches!(ty, ValueType::I64 | ValueType::U64))
}

/// Returns whether the native ABI spends its first word on the guest base.
fn uses_native_guest_memory(function: &Function) -> bool {
    function.blocks.iter().any(|block| {
        block.instructions.iter().any(|instruction| {
            matches!(
                instruction,
                Instruction::Atomic { .. }
                    | Instruction::Load { .. }
                    | Instruction::Store { .. }
            )
        })
    })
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
            ) * ::polyasm::PAGE_SIZE.to_u64();
            let upper_bound = match memory_address_class!(address) {
                MemoryAddressClass::Bounded(upper_bound) => upper_bound,
                MemoryAddressClass::Stack | MemoryAddressClass::Unbounded => {
                    return Err(Error::new(ErrorKind::InvalidMemory)
                        .at_block_index(block)
                        .at_instruction_index(instruction));
                }
            };
            if upper_bound
                .checked_add(u64::from(width.bytes()))
                .is_none_or(|end| end > memory_bytes)
            {
                return Err(Error::new(ErrorKind::InvalidMemory)
                    .at_block_index(block)
                    .at_instruction_index(instruction));
            }
        }
    }
    Ok(())
}

pub(super) fn validate_static_memory_upper(
    function: &Function,
    memory_pages: u32,
) -> Vec<Error> {
    let memory_bytes = u64::from(memory_pages) * ::polyasm::PAGE_SIZE.to_u64();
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
            let upper_bound = match memory_address_class!(address) {
                MemoryAddressClass::Bounded(upper_bound) => upper_bound,
                MemoryAddressClass::Stack => continue,
                MemoryAddressClass::Unbounded => {
                    errors.push(
                        Error::new(ErrorKind::InvalidMemory)
                            .at_block_index(block)
                            .at_instruction_index(instruction),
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
                        .at_block_index(block)
                        .at_instruction_index(instruction),
                );
            }
        }
    }
    errors
}

#[cfg(test)]
mod tests {
    use crate::{
        capability::facts::{
            BACKEND_NATIVE, BACKEND_RUST, BACKEND_WASM, InstructionFacts,
            memory_backends,
        },
        graph::{
            Function, Instruction, MemoryAddress, MemoryWidth, Signature,
            UnaryOperator, ValueType,
        },
    };

    #[test]
    fn reinterpret_is_portable_but_not_a_hardware_instruction() {
        let mut function = Function::new("reinterpret", Signature::default());
        function.registers.extend([ValueType::F32, ValueType::U32]);
        let facts = InstructionFacts::new(
            &function,
            &Instruction::Unary {
                operator: UnaryOperator::Reinterpret(::polyasm::ByteOrder::Big),
                ty: ValueType::U32,
                dst: 1,
                src: 0,
            },
        );

        assert_eq!(facts.backends, super::PORTABLE_BACKENDS);
        assert!(!facts.ebpf);
        assert!(!facts.accelerator);
        assert!(!facts.verilog);
    }

    #[test]
    fn fixed_integer_load_store_are_user_ebpf_instruction_facts() {
        let mut function = Function::new("fixed", Signature::default());
        function.registers.push(ValueType::U64);

        let load = Instruction::Load {
            order: ::polyasm::ByteOrder::Little,
            ty: ValueType::U64,
            width: MemoryWidth::U64,
            dst: 0,
            address: MemoryAddress::Fixed(8),
        };
        let store = Instruction::Store {
            order: ::polyasm::ByteOrder::Little,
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
