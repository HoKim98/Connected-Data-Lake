use crate::{
    ebpf::{
        ebpf_machine::{
            model::{
                CallFrame, GUEST_BASE, MAX_CALL_DEPTH,
                MAX_EXECUTED_INSTRUCTIONS, Machine, NUM_REGISTERS, STACK_BASE,
                STACK_STORAGE_BYTES,
            },
            validation::validate_code_for_abi,
        },
        region_abi::UserRegionAbi,
    },
    error::{Error, ErrorKind, Result},
    hybrid::RegionContext,
};

impl<'code, 'context> Machine<'code, 'context> {
    #[cfg(test)]
    pub(in crate::ebpf) fn new(
        code: &'code [u8],
        context: RegionContext<'context>,
        block: u32,
    ) -> Result<Self> {
        Self::with_abi(code, context, block, None, None, false)
    }

    /// Creates a machine with compiler-validated closed-region parameters.
    #[inline]
    pub(in crate::ebpf) fn region(
        code: &'code [u8],
        context: RegionContext<'context>,
        block: u32,
        abi: &UserRegionAbi,
    ) -> Result<Self> {
        Self::with_abi(code, context, block, None, Some(abi), false)
    }

    /// Creates the guard-free machine used only for compiler-emitted code
    /// carrying a complete fixed-memory proof.
    ///
    /// `memory_len` is part of the cached proof identity. A different mapping
    /// fails before execution, so helper accesses can use the verifier-owned
    /// static address proof without repeating bounds checks in the hot loop.
    #[cfg(test)]
    pub(in crate::ebpf) fn verified(
        code: &'code [u8],
        context: RegionContext<'context>,
        block: u32,
        memory_len: usize,
    ) -> Result<Self> {
        if context.memory.len() != memory_len {
            return Err(Error::new(
                ErrorKind::MemoryUnavailable,
                u32::MAX,
                block,
            ));
        }
        Self::with_abi(code, context, block, None, None, true)
    }

    /// Creates a guard-free machine with closed-region parameters.
    pub(in crate::ebpf) fn verified_region(
        code: &'code [u8],
        context: RegionContext<'context>,
        block: u32,
        memory_len: usize,
        abi: &UserRegionAbi,
    ) -> Result<Self> {
        if context.memory.len() != memory_len {
            return Err(Error::new(
                ErrorKind::MemoryUnavailable,
                u32::MAX,
                block,
            ));
        }
        Self::with_abi(code, context, block, None, Some(abi), true)
    }

    #[inline]
    pub(in crate::ebpf) fn conformance(
        code: &'code [u8],
        context: RegionContext<'context>,
        block: u32,
        input_len: usize,
    ) -> Result<Self> {
        Self::with_abi(code, context, block, Some(input_len), None, false)
    }

    fn with_abi(
        code: &'code [u8],
        context: RegionContext<'context>,
        block: u32,
        input_len: Option<usize>,
        region_abi: Option<&UserRegionAbi>,
        static_guest_memory: bool,
    ) -> Result<Self> {
        if input_len.is_some() && region_abi.is_some() {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                u32::MAX,
                block,
            ));
        }
        validate_code_for_abi(code, block, input_len.is_some())?;
        if input_len.is_some_and(|input_len| input_len > context.memory.len()) {
            return Err(Error::new(
                ErrorKind::MemoryOutOfBounds,
                u32::MAX,
                block,
            ));
        }
        let mut initialized = [false; NUM_REGISTERS];
        initialized[10] = true;
        let mut registers = [0; NUM_REGISTERS];
        registers[10] = STACK_BASE;
        if let Some(input_len) = input_len {
            initialized[1] = true;
            initialized[2] = true;
            registers[1] = GUEST_BASE;
            registers[2] = input_len as u64;
        }
        if let Some(abi) = region_abi {
            for index in 0..abi.parameter_count() {
                let (register, value) =
                    abi.parameter(index).ok_or_else(|| {
                        Error::new(
                            ErrorKind::UnsupportedEbpfArity,
                            u32::MAX,
                            block,
                        )
                    })?;
                let register = usize::from(register);
                if register >= 10 || initialized[register] {
                    return Err(Error::new(
                        ErrorKind::UnsupportedEbpfArity,
                        u32::MAX,
                        block,
                    ));
                }
                initialized[register] = true;
                registers[register] = value;
            }
        }
        Ok(Self {
            block,
            call_depth: 0,
            code,
            conformance: input_len.is_some(),
            context,
            frames: [CallFrame::EMPTY; MAX_CALL_DEPTH],
            guest_guard_checks: 0,
            initialized,
            input_len: input_len.unwrap_or(0),
            pc: 0,
            registers,
            remaining: MAX_EXECUTED_INSTRUCTIONS,
            stack: [0; STACK_STORAGE_BYTES],
            stack_initialized: [false; STACK_STORAGE_BYTES],
            static_guest_memory,
        })
    }

    #[inline]
    pub(in crate::ebpf) fn run(mut self) -> Result<u64> {
        self.run_inner().map(|(result, _)| result)
    }

    #[cfg(test)]
    #[inline]
    pub(in crate::ebpf) fn run_observed(mut self) -> Result<(u64, usize)> {
        self.run_inner()
    }
}
