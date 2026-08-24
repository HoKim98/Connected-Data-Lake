//! Fixed-memory execution of linked PolyASM portable executables.

extern crate alloc;

mod container;
mod decode;
mod hostcall;
mod link;
mod machine;
mod memory;
mod work;

use alloc::vec::Vec;
use core::ops::Range;

use polyasm::{Module, Opcode};
use polyasm_format::{Header, SectionKind, executable, syscall::Id};

use crate::{
    error::{Error, ErrorKind, Result},
    fixed::FixedMemory,
    limits::Limits,
};

use self::{
    decode::Program,
    link::LinkedImage,
    memory::{Memory, private_stack_pages},
};

#[cfg(feature = "compiler")]
pub use self::work::{
    WorkDemand, WorkExecutionEvidence, WorkExecutionSummary,
    WorkInvocationEvidence, WorkLaneReceipt, WorkOutputIdentity,
    WorkOutputKind, WorkOutputReceipt, WorkPollDemand,
    WorkSelectedExecutionEngine, WorkSelectedExecutionReceipt,
    WorkSelectedOutputReceipt,
};
pub use self::{
    hostcall::{HostAdapter, PortableHost, UnsupportedPortableHost},
    memory::{
        PORTABLE_MAX_MEMORY_PAGES, PORTABLE_STACK_BASE, PORTABLE_STACK_BYTES,
        PortableGuestMemory,
    },
    work::{PolyasmWork, PolyasmWorkModule, PolyasmWorkTemplate, WorkHost},
};
pub(crate) use self::{
    hostcall::{call_host, supports_host},
    memory::Memory as DomainMemory,
};

/// A verified, numerically linked PolyASM execution image.
#[derive(Clone, Debug)]
pub struct PortableArtifact {
    data: Vec<u8>,
    entry: Option<u32>,
    imports: Vec<Id>,
    lifecycle: Option<polyasm_format::work::Table>,
    pages: u32,
    program: Program,
    read_only: Vec<Range<usize>>,
}

impl PortableArtifact {
    /// Decodes, verifies, links, and predecodes one complete `.poly` artifact.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let container::ExecutableContainer { header, sections } =
            container::decode(bytes)?;
        Self::from_sections(header, &sections)
    }

    pub(crate) fn for_domain(module: &Module) -> Result<Option<Self>> {
        let has_fallback = module.functions().iter().any(|function| {
            function.code().iter().any(|instruction| {
                instruction.opcode == Opcode::PortableFallback
            })
        });
        let has_work = module.sections().iter().any(|section| {
            section.standardized_kind() == Some(SectionKind::WorkLifecycle)
        });
        if !has_fallback && !has_work && !has_initialized_data(module)? {
            return Ok(None);
        }
        let function_count =
            u32::try_from(module.functions().len()).map_err(|_| invalid())?;
        let source_count =
            u32::try_from(module.sources().len()).map_err(|_| invalid())?;
        let header = Header::new(
            module.memory_pages(),
            module.entry(),
            function_count,
            source_count,
        );
        Self::from_sections(header, module.sections()).map(Some)
    }

    fn from_sections(
        header: Header,
        sections: &[polyasm_format::Section],
    ) -> Result<Self> {
        let pages = header.memory_pages();
        if !private_stack_pages(pages) {
            return Err(invalid());
        }
        let LinkedImage {
            data,
            entry,
            functions,
            imports,
            lifecycle,
            read_only,
        } = link::link(sections, header)?;
        let program = decode::decode(&functions)?;
        validate_host_calls(&program, &imports)?;
        Ok(Self {
            data,
            entry,
            imports,
            lifecycle,
            pages,
            program,
            read_only,
        })
    }

    pub(crate) fn attach_preserving<M>(&self, memory: M) -> Result<Memory<M>>
    where
        M: FixedMemory,
    {
        Memory::preserving(
            memory,
            self.pages,
            &self.data,
            &self.read_only,
            true,
        )
    }

    pub(crate) fn invoke_domain_record<M, H>(
        &self,
        memory: &mut Memory<M>,
        host: &mut H,
        record: u32,
        args: &[u64],
        limits: Limits,
    ) -> Result<(u64, u64)>
    where
        M: FixedMemory,
        H: crate::Host,
    {
        let entry = self
            .program
            .function_by_record(record)
            .map(|function| function.start)
            .ok_or_else(invalid)?;
        let mut host = HostAdapter::new(host);
        self.validate_host(&host)?;
        machine::invoke_remaining(
            &self.program,
            memory,
            &mut host,
            entry,
            args,
            limits,
        )
    }

    /// Instantiates the artifact over an exact fixed allocation.
    pub fn instantiate<M, H>(
        &self,
        memory: M,
        host: H,
    ) -> Result<PortableInstance<M, H>>
    where
        M: FixedMemory,
        H: PortableHost,
    {
        self.validate_host(&host)?;
        Ok(PortableInstance {
            entry: self.entry,
            host,
            memory: Memory::new(
                memory,
                self.pages,
                &self.data,
                &self.read_only,
            )?,
            program: self.program.clone(),
        })
    }

    /// Returns the fixed linear-memory page count.
    #[inline]
    pub const fn memory_pages(&self) -> u32 {
        self.pages
    }

    /// Returns the closed numeric host-operation inventory.
    #[inline]
    pub fn imports(&self) -> &[Id] {
        &self.imports
    }

    #[inline]
    fn lifecycle(&self) -> Option<&polyasm_format::work::Table> {
        self.lifecycle.as_ref()
    }

    fn validate_host(&self, host: &impl PortableHost) -> Result<()> {
        if self.imports.iter().any(|id| !host.supports(*id)) {
            return Err(Error::new(
                ErrorKind::UnsupportedSyscall,
                u32::MAX,
                u32::MAX,
            ));
        }
        Ok(())
    }
}

fn has_initialized_data(module: &Module) -> Result<bool> {
    let mut initialized = false;
    for section in module.sections() {
        if section.standardized_kind() != Some(SectionKind::PolyasmExecutable) {
            continue;
        }
        let image = executable::decode(section).map_err(|_| invalid())?;
        initialized |= image.data().iter().any(|data| !data.bytes().is_empty());
    }
    Ok(initialized)
}

/// One fixed-memory PolyASM-machine execution instance.
pub struct PortableInstance<M, H> {
    entry: Option<u32>,
    host: H,
    memory: Memory<M>,
    program: Program,
}

impl<M, H> PortableInstance<M, H>
where
    M: FixedMemory,
    H: PortableHost,
{
    /// Invokes the linked entry function.
    pub fn invoke_entry(
        &mut self,
        args: &[u64],
        limits: Limits,
    ) -> Result<u64> {
        let entry = self.entry.ok_or_else(invalid)?;
        machine::invoke(
            &self.program,
            &mut self.memory,
            &mut self.host,
            entry,
            args,
            limits,
        )
    }

    fn invoke_record(
        &mut self,
        record: u32,
        args: &[u64],
        limits: Limits,
    ) -> Result<u64> {
        let entry = self
            .program
            .function_by_record(record)
            .map(|function| function.start)
            .ok_or_else(invalid)?;
        machine::invoke(
            &self.program,
            &mut self.memory,
            &mut self.host,
            entry,
            args,
            limits,
        )
    }

    /// Returns the fixed, permission-checked guest-memory view.
    #[inline]
    pub fn memory(&self) -> &dyn PortableGuestMemory {
        &self.memory
    }

    /// Returns the fixed, permission-checked guest-memory view mutably.
    #[inline]
    pub fn memory_mut(&mut self) -> &mut dyn PortableGuestMemory {
        &mut self.memory
    }

    /// Returns the numeric host provider.
    #[inline]
    pub const fn host(&self) -> &H {
        &self.host
    }

    /// Returns the numeric host provider mutably.
    #[inline]
    pub fn host_mut(&mut self) -> &mut H {
        &mut self.host
    }
}

fn validate_host_calls(program: &Program, imports: &[Id]) -> Result<()> {
    for id in program.host_calls() {
        if !imports.contains(&id) {
            return Err(invalid());
        }
    }
    Ok(())
}

#[inline]
fn invalid() -> Error {
    Error::new(ErrorKind::InvalidModule, u32::MAX, u32::MAX)
}

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};

    use polyasm::{
        ALWAYS_CAPABILITY_MASK, AlwaysScope, AlwaysScopeKind, ByteOrder,
        Function, Instruction, Opcode, ValueType,
    };
    use polyasm_format::executable::{
        self, AbiParam, AtomicOperation, CallingConvention, Data,
        Function as ExecutableFunction, Image, InstructionRecord,
        InstructionStream, Linkage, Opcode as ExecutableOpcode, Relocation,
        RelocationKind, RelocationTarget, ScalarType,
    };

    use super::*;
    use crate::{
        Interpreter, Value, memory::LinearMemory, syscall::UnsupportedHost,
    };

    fn explicit_function(
        name: &str,
        params: Vec<ValueType>,
        result: Option<ValueType>,
        registers: Vec<ValueType>,
        code: Vec<Instruction>,
    ) -> Function {
        let mut function = Function::new(name, params, result, registers, code);
        let root_capabilities = if matches!(
            function.code(),
            [instruction] if instruction.opcode == Opcode::PortableFallback
        ) {
            0
        } else {
            ALWAYS_CAPABILITY_MASK
        };
        function.push_always_scope(AlwaysScope::new(
            AlwaysScopeKind::Function,
            u32::MAX,
            u32::MAX,
            root_capabilities,
        ));
        let starts = polyasm::always_block_starts(&function)
            .expect("test fixture must have representable block starts");
        for (block, &start) in starts.iter().enumerate() {
            let end = starts
                .get(block + 1)
                .copied()
                .unwrap_or(function.code().len() as u32);
            let body_end = end
                - u32::from(
                    end.checked_sub(1)
                        .and_then(|pc| function.code().get(pc as usize))
                        .is_some_and(|instruction| {
                            matches!(
                                instruction.opcode,
                                Opcode::Branch
                                    | Opcode::BranchIf
                                    | Opcode::PortableFallback
                                    | Opcode::Return
                                    | Opcode::Trap
                            )
                        }),
                );
            for pc in start..body_end {
                function.push_always_scope(AlwaysScope::new(
                    AlwaysScopeKind::Statement,
                    block as u32,
                    pc - start,
                    ALWAYS_CAPABILITY_MASK,
                ));
            }
        }
        function
    }

    #[test]
    fn domain_without_a_linked_image_serves_its_linear_memory() {
        let mut module = Module::new(1);
        module.push_function(explicit_function(
            "entry",
            Vec::new(),
            Some(ValueType::U32),
            vec![ValueType::U32],
            vec![
                Instruction::constant(ValueType::U32, 0, 7),
                Instruction::return_(ValueType::U32, 0),
            ],
        ));
        // No `PortableFallback` opcode and no initialized data, so the module
        // carries no linked image, and the domain the interpreter and the
        // hybrid executor then build owns no private stack.
        assert!(PortableArtifact::for_domain(&module).unwrap().is_none());
        let mut memory = Memory::preserving(
            LinearMemory::new(1).unwrap(),
            module.memory_pages(),
            &[],
            &[],
            false,
        )
        .unwrap();

        memory
            .write(8, 4, 1, 2)
            .unwrap()
            .copy_from_slice(&[1, 2, 3, 4]);
        assert_eq!(memory.read(8, 4, 1, 3).unwrap(), &[1, 2, 3, 4]);
        assert_eq!(
            memory
                .atomic_update_little(16, 4, AtomicOperation::Add, 0, 5, 1, 4)
                .unwrap(),
            0
        );
        assert_eq!(memory.atomic_load_little(16, 4, 1, 5).unwrap(), 5);
        // The private stack is the one region such a domain does not have.
        assert_eq!(
            memory
                .read(PORTABLE_STACK_BASE, 4, 1, 6)
                .unwrap_err()
                .kind(),
            ErrorKind::MemoryOutOfBounds
        );
    }

    #[test]
    fn preserves_relocated_initialized_data_without_a_portable_fallback() {
        let mut module = Module::new(1);
        module.push_function(explicit_function(
            "entry",
            Vec::new(),
            Some(ValueType::U32),
            vec![ValueType::U32, ValueType::U32, ValueType::U32],
            vec![
                Instruction::constant(ValueType::U32, 0, 8),
                Instruction::load(ByteOrder::Little, ValueType::U32, 1, 0, 0),
                Instruction::load(ByteOrder::Little, ValueType::U32, 2, 1, 0),
                Instruction::return_(ValueType::U32, 2),
            ],
        ));
        assert!(module.functions().iter().all(|function| {
            function.code().iter().all(|instruction| {
                instruction.opcode != Opcode::PortableFallback
            })
        }));

        let mut image = Image::new(0);
        image.push_function(ExecutableFunction::defined(
            "entry",
            Linkage::Export,
            CallingConvention::Fast,
            Vec::new(),
            vec![AbiParam::normal(ScalarType::I32)],
            1,
            InstructionStream::new(&[
                InstructionRecord::new(ExecutableOpcode::Xone, 2, 1, vec![0])
                    .unwrap(),
                InstructionRecord::new(ExecutableOpcode::Ret, 1, 1, vec![])
                    .unwrap(),
            ])
            .unwrap(),
            Vec::new(),
        ));
        image.push_data(Data::new(
            "a_pad",
            Linkage::Local,
            1,
            false,
            false,
            vec![0xaa],
            Vec::new(),
        ));
        image.push_data(Data::new(
            "b_value",
            Linkage::Local,
            4,
            false,
            false,
            42_u32.to_le_bytes().to_vec(),
            Vec::new(),
        ));
        image.push_data(Data::new(
            "c_pointer",
            Linkage::Local,
            4,
            false,
            false,
            vec![0; 4],
            vec![Relocation::new(
                0,
                0,
                RelocationKind::Absolute32,
                RelocationTarget::Data,
                "b_value",
                0,
                1,
                0,
            )],
        ));
        module.push_section(executable::encode(&image).unwrap());

        let artifact = PortableArtifact::for_domain(&module).unwrap().unwrap();
        assert_eq!(&artifact.data[4..8], &42_u32.to_le_bytes());
        assert_eq!(&artifact.data[8..12], &4_u32.to_le_bytes());

        let memory = LinearMemory::new(1).unwrap();
        let mut interpreter =
            Interpreter::with_parts(&module, memory, UnsupportedHost).unwrap();
        assert_eq!(interpreter.invoke_entry(&[]), Ok(Some(Value::u32(42))));
    }

    #[test]
    fn domain_fallback_executes_a_mixed_float_integer_signature() {
        let mut module = Module::new(1);
        module.push_function(explicit_function(
            "entry",
            vec![
                ValueType::F32,
                ValueType::U32,
                ValueType::F64,
                ValueType::I64,
            ],
            Some(ValueType::F64),
            vec![
                ValueType::F32,
                ValueType::U32,
                ValueType::F64,
                ValueType::I64,
            ],
            vec![Instruction::portable_fallback(0)],
        ));
        let mut image = Image::new(0);
        image.push_function(ExecutableFunction::defined(
            "entry",
            Linkage::Export,
            CallingConvention::Fast,
            vec![
                AbiParam::normal(ScalarType::F32),
                AbiParam::normal(ScalarType::I32),
                AbiParam::normal(ScalarType::F64),
                AbiParam::normal(ScalarType::I64),
            ],
            vec![AbiParam::normal(ScalarType::F64)],
            1,
            InstructionStream::new(&[
                InstructionRecord::new(
                    ExecutableOpcode::Fmov,
                    5,
                    3,
                    vec![0, 1],
                )
                .unwrap(),
                InstructionRecord::new(ExecutableOpcode::Ret, 1, 1, vec![])
                    .unwrap(),
            ])
            .unwrap(),
            Vec::new(),
        ));
        module.push_section(executable::encode(&image).unwrap());
        let mut interpreter = Interpreter::with_parts(
            &module,
            LinearMemory::new(1).unwrap(),
            UnsupportedHost,
        )
        .unwrap();

        assert_eq!(
            interpreter.invoke_entry(&[
                Value::f32(1.25),
                Value::u32(0xfeed_beef),
                Value::f64(-9.5),
                Value::i64(-17),
            ]),
            Ok(Some(Value::f64(-9.5)))
        );
    }
}
