/// A linear guest-memory provider whose allocation cannot grow or move.
///
/// # Safety
///
/// Implementations must expose the same non-empty allocation, base address,
/// and byte length through both slice methods for the complete lifetime of the
/// value. They must not grow, shrink, replace, or reallocate that allocation.
/// If [`FixedMemory::is_pinned`] returns true, the complete allocation must be
/// prefaulted, locked against paging, and mapped at
/// [`polyasm::LINEAR_MEMORY_BASE`].
pub unsafe trait FixedMemory {
    /// Returns the complete fixed allocation.
    fn as_slice(&self) -> &[u8];

    /// Returns the complete mutable fixed allocation.
    fn as_mut_slice(&mut self) -> &mut [u8];

    /// Returns whether every page is locked against paging.
    #[inline]
    fn is_pinned(&self) -> bool {
        false
    }

    /// Returns whether the fixed allocation is empty.
    #[inline]
    fn is_empty(&self) -> bool {
        self.as_slice().is_empty()
    }

    /// Returns the fixed allocation size in bytes.
    #[inline]
    fn len(&self) -> usize {
        self.as_slice().len()
    }
}

// SAFETY: an array has a compile-time length and moving the mutable reference
// cannot move, replace, or resize the referenced array.
unsafe impl<const N: usize> FixedMemory for [u8; N] {
    #[inline]
    fn as_slice(&self) -> &[u8] {
        self
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [u8] {
        self
    }
}

// SAFETY: a slice fixes its address and length for the lifetime of the borrow.
unsafe impl FixedMemory for [u8] {
    #[inline]
    fn as_slice(&self) -> &[u8] {
        self
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [u8] {
        self
    }
}

// SAFETY: the exclusive borrow prevents replacing or resizing the provider,
// while the provider's own contract preserves its allocation identity.
unsafe impl<T> FixedMemory for &mut T
where
    T: FixedMemory + ?Sized,
{
    #[inline]
    fn as_slice(&self) -> &[u8] {
        T::as_slice(&**self)
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [u8] {
        T::as_mut_slice(&mut **self)
    }

    #[inline]
    fn is_pinned(&self) -> bool {
        T::is_pinned(&**self)
    }
}

/// Backwards-compatible name for [`FixedMemory`].
pub use FixedMemory as GuestMemory;

/// Captured page count and allocation identity for one executable instance.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct MemoryLayout {
    address: usize,
    bytes: usize,
    pages: u32,
    pinned: bool,
}

impl MemoryLayout {
    /// Captures a fixed allocation that exactly matches `pages` PolyASM pages.
    pub fn capture(
        memory: &mut (impl FixedMemory + ?Sized),
        pages: u32,
    ) -> Option<Self> {
        let expected = memory_len(pages)?;
        let (address, bytes, pinned) = observe(memory)?;
        if bytes != expected {
            return None;
        }
        Some(Self {
            address,
            bytes,
            pages,
            pinned,
        })
    }

    /// Returns the immutable base address retained by the executable instance.
    #[inline]
    pub const fn address(self) -> usize {
        self.address
    }

    /// Returns the exact allocation size in bytes.
    #[inline]
    pub const fn bytes(self) -> usize {
        self.bytes
    }

    /// Returns the exact allocation size in PolyASM pages.
    #[inline]
    pub const fn pages(self) -> u32 {
        self.pages
    }

    /// Returns whether all backing pages were locked before capture.
    #[inline]
    pub const fn is_pinned(self) -> bool {
        self.pinned
    }

    /// Returns the stable address interpreted by guest memory operations.
    #[inline]
    pub const fn virtual_address(self) -> usize {
        polyasm::LINEAR_MEMORY_BASE
    }

    /// Checks that an allocation still has the captured address and size.
    #[inline]
    pub fn matches(self, memory: &mut (impl FixedMemory + ?Sized)) -> bool {
        observe(memory) == Some((self.address, self.bytes, self.pinned))
    }
}

fn memory_len(pages: u32) -> Option<usize> {
    if pages == 0 || pages > polyasm::limits::MAX_MEMORY_PAGES {
        return None;
    }
    (pages as usize).checked_mul(polyasm::PAGE_SIZE)
}

fn observe(
    memory: &mut (impl FixedMemory + ?Sized),
) -> Option<(usize, usize, bool)> {
    let read = memory.as_slice();
    let read_address = read.as_ptr() as usize;
    let read_len = read.len();
    let write = memory.as_mut_slice();
    if write.as_mut_ptr() as usize != read_address || write.len() != read_len {
        return None;
    }
    let pinned = memory.is_pinned();
    if pinned && read_address != polyasm::LINEAR_MEMORY_BASE {
        return None;
    }
    Some((read_address, read_len, pinned))
}

#[cfg(all(test, feature = "compiler"))]
mod tests {
    extern crate alloc;

    use alloc::{vec, vec::Vec};

    use polyasm::{
        ALWAYS_CAPABILITY_MASK, AlwaysScope, AlwaysScopeKind, Function,
        Instruction, Module, Opcode, UNUSED_REGISTER, ValueType,
    };
    use polyasm_compiler::{
        AnalysisHints,
        cost::{
            CostModel, ExecutionCost, SteadyState, TargetCost, TransferCost,
            Workload,
        },
        environment::PlacementEnvironment,
        target::Target,
    };

    use super::{FixedMemory, MemoryLayout};
    use crate::{
        ErrorKind, GuestMemory, HybridExecutor, Interpreter, Limits,
        LinearMemory, PAGE_SIZE, UnsupportedHost, UnsupportedRegionExecutor,
        Value, WasmArtifact,
    };

    struct RelocatingMemory {
        active: usize,
        allocations: [Vec<u8>; 2],
    }

    impl RelocatingMemory {
        #[inline]
        fn relocate(&mut self) {
            self.active = 1;
        }
    }

    // Deliberately violates the contract to prove the runtime identity check.
    unsafe impl FixedMemory for RelocatingMemory {
        #[inline]
        fn as_slice(&self) -> &[u8] {
            &self.allocations[self.active]
        }

        #[inline]
        fn as_mut_slice(&mut self) -> &mut [u8] {
            &mut self.allocations[self.active]
        }
    }

    #[inline]
    fn assert_guest_memory<T: GuestMemory>() {}

    fn explicit_function(
        name: &str,
        params: Vec<ValueType>,
        result: Option<ValueType>,
        registers: Vec<ValueType>,
        code: Vec<Instruction>,
    ) -> Function {
        let mut function = Function::new(name, params, result, registers, code);
        function.push_always_scope(AlwaysScope::new(
            AlwaysScopeKind::Function,
            u32::MAX,
            u32::MAX,
            ALWAYS_CAPABILITY_MASK,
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

    fn module() -> Module {
        let mut module = Module::new(1);
        module.push_function(explicit_function(
            "constant",
            vec![],
            Some(ValueType::I64),
            vec![ValueType::I64],
            vec![
                Instruction::constant(ValueType::I64, 0, 42),
                Instruction::return_(ValueType::I64, 0),
            ],
        ));
        module
    }

    fn wasm_costs() -> CostModel {
        CostModel::new(TargetCost {
            target: Target::Wasm,
            transfer: TransferCost::LOCAL,
            execute: ExecutionCost {
                setup_ns: 0,
                ns_per_query: 1,
            },
        })
        .unwrap()
    }

    #[test]
    fn fixes_page_count_and_base_address() {
        assert_guest_memory::<LinearMemory>();
        let mut memory = LinearMemory::new(2).unwrap();
        let layout = MemoryLayout::capture(&mut memory, 2).unwrap();
        let address = memory.as_slice().as_ptr() as usize;
        memory.as_mut_slice()[PAGE_SIZE] = 42;

        assert_eq!(layout.address(), address);
        assert_eq!(layout.bytes(), PAGE_SIZE * 2);
        assert_eq!(layout.pages(), 2);
        assert_eq!(layout.virtual_address(), crate::LINEAR_MEMORY_BASE);
        assert!(!layout.is_pinned());
        assert!(layout.matches(&mut memory));

        let mut array = [0_u8; PAGE_SIZE];
        let layout = MemoryLayout::capture(&mut array, 1).unwrap();
        assert_eq!(layout.bytes(), PAGE_SIZE);
        assert!(layout.matches(&mut array));
    }

    #[test]
    fn rejects_wrong_page_count_and_detects_relocation() {
        let mut memory = RelocatingMemory {
            active: 0,
            allocations: [vec![0; PAGE_SIZE], vec![0; PAGE_SIZE]],
        };
        assert!(MemoryLayout::capture(&mut memory, 2).is_none());
        let layout = MemoryLayout::capture(&mut memory, 1).unwrap();
        memory.relocate();
        assert!(!layout.matches(&mut memory));
    }

    #[test]
    fn rejects_memory_growth_before_any_engine_can_execute_it() {
        let mut module = Module::new(1);
        module.push_function(explicit_function(
            "grow",
            vec![ValueType::U32],
            Some(ValueType::U32),
            vec![ValueType::U32, ValueType::U32],
            vec![
                Instruction::new(
                    Opcode::MemoryGrow,
                    ValueType::U32,
                    1,
                    0,
                    UNUSED_REGISTER,
                    0,
                ),
                Instruction::return_(ValueType::U32, 1),
            ],
        ));

        assert_eq!(
            Interpreter::with_parts(
                &module,
                LinearMemory::new(1).unwrap(),
                UnsupportedHost,
            )
            .err()
            .unwrap()
            .kind(),
            ErrorKind::InvalidModule
        );
        assert_eq!(
            WasmArtifact::compile(&module).unwrap_err().kind(),
            ErrorKind::InvalidModule
        );
    }

    #[test]
    fn interpreter_keeps_one_layout_across_invocations() {
        let module = module();
        let mut executor = Interpreter::with_parts(
            &module,
            LinearMemory::new(1).unwrap(),
            UnsupportedHost,
        )
        .unwrap();
        let layout = executor.memory_layout();

        assert_eq!(executor.invoke_entry(&[]), Ok(Some(Value::i64(42))));
        assert_eq!(executor.invoke_entry(&[]), Ok(Some(Value::i64(42))));
        assert_eq!(executor.memory_layout(), layout);
        assert_eq!(
            executor.memory().as_slice().as_ptr() as usize,
            layout.address()
        );
    }

    #[test]
    fn interpreter_rejects_a_relocated_provider_before_execution() {
        let module = module();
        let memory = RelocatingMemory {
            active: 0,
            allocations: [vec![0; PAGE_SIZE], vec![0; PAGE_SIZE]],
        };
        let mut executor =
            Interpreter::with_parts(&module, memory, UnsupportedHost).unwrap();
        executor.memory_mut().relocate();

        assert_eq!(
            executor.invoke_entry(&[]).unwrap_err().kind(),
            ErrorKind::MemoryUnavailable
        );
    }

    #[test]
    fn internal_wasm_keeps_fixed_memory_across_invocations() {
        let module = module();
        let artifact = WasmArtifact::compile(&module).unwrap();
        let mut memory = LinearMemory::new(1).unwrap();
        let layout = MemoryLayout::capture(&mut memory, 1).unwrap();

        for _ in 0..2 {
            assert_eq!(
                artifact.invoke_entry(&[], &mut memory, Limits::default()),
                Ok(vec![Value::i64(42)])
            );
            assert!(layout.matches(&mut memory));
        }
    }

    #[test]
    fn hybrid_wasm_keeps_one_layout_across_invocations() {
        let module = module();
        let mut executor = HybridExecutor::with_parts(
            &module,
            LinearMemory::new(1).unwrap(),
            UnsupportedHost,
            UnsupportedRegionExecutor,
            &wasm_costs(),
            Workload::queries(1),
            &PlacementEnvironment::local(),
            AnalysisHints::default(),
        )
        .unwrap();
        let layout = executor.memory_layout();

        for _ in 0..2 {
            assert_eq!(executor.invoke_entry(&[]), Ok(vec![Value::i64(42)]));
            assert_eq!(executor.memory_layout(), layout);
            assert_eq!(
                executor.memory().as_slice().as_ptr() as usize,
                layout.address()
            );
        }
    }

    #[test]
    fn userspace_ebpf_shares_the_fixed_hybrid_layout() {
        let mut module = Module::new(1);
        module.push_function(explicit_function(
            "userspace_memory",
            vec![],
            Some(ValueType::U64),
            vec![ValueType::U64; 3],
            vec![
                Instruction::constant(ValueType::U64, 0, 0),
                Instruction::constant(ValueType::U64, 1, 42),
                Instruction::store(
                    polyasm::ByteOrder::Little,
                    ValueType::U64,
                    0,
                    1,
                    0,
                ),
                Instruction::load(
                    polyasm::ByteOrder::Little,
                    ValueType::U64,
                    2,
                    0,
                    0,
                ),
                Instruction::return_(ValueType::U64, 2),
            ],
        ));
        let mut executor = HybridExecutor::new_user_ebpf_with_cost(
            &module,
            LinearMemory::new(1).unwrap(),
            UnsupportedHost,
            &SteadyState,
        )
        .unwrap();
        let layout = executor.memory_layout();

        for _ in 0..2 {
            assert_eq!(executor.invoke_entry(&[]), Ok(vec![Value::u64(42)]));
            assert_eq!(executor.memory_layout(), layout);
            assert_eq!(
                executor.memory().as_slice().as_ptr() as usize,
                layout.address()
            );
        }
        assert_eq!(executor.last_stats().offloaded_regions, 1);
    }

    #[cfg(all(
        feature = "pinned-memory",
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "x86_64"
        )
    ))]
    #[test]
    fn pinned_memory_has_the_canonical_locked_mapping() {
        use crate::{LINEAR_MEMORY_BASE, PinnedMemory};

        let _memory_lock = crate::memory::lock_default_memory();
        let mut memory = PinnedMemory::new(1).unwrap();
        let layout = MemoryLayout::capture(&mut memory, 1).unwrap();
        assert_eq!(layout.address(), LINEAR_MEMORY_BASE);
        assert_eq!(layout.virtual_address(), LINEAR_MEMORY_BASE);
        assert!(layout.is_pinned());
        assert!(layout.matches(&mut memory));
        assert!(
            PinnedMemory::new(1).is_err(),
            "a fixed-address collision must fail instead of falling back"
        );
    }

    #[cfg(all(
        feature = "pinned-memory",
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "x86_64"
        )
    ))]
    #[test]
    fn every_hosted_execution_engine_uses_locked_fixed_memory() {
        use crate::{LINEAR_MEMORY_BASE, PinnedMemory};

        let _memory_lock = crate::memory::lock_default_memory();
        let module = module();

        {
            let mut executor = Interpreter::new(&module).unwrap();
            let layout = executor.memory_layout();
            assert!(layout.is_pinned());
            assert_eq!(layout.address(), LINEAR_MEMORY_BASE);
            assert_eq!(executor.invoke_entry(&[]), Ok(Some(Value::i64(42))));
            assert_eq!(executor.memory_layout(), layout);
        }

        {
            let artifact = WasmArtifact::compile(&module).unwrap();
            let mut memory = PinnedMemory::new(1).unwrap();
            let layout = MemoryLayout::capture(&mut memory, 1).unwrap();
            assert!(layout.is_pinned());
            assert_eq!(layout.address(), LINEAR_MEMORY_BASE);
            assert_eq!(
                artifact.invoke_entry(&[], &mut memory, Limits::default()),
                Ok(vec![Value::i64(42)])
            );
            assert!(layout.matches(&mut memory));
        }

        {
            let mut executor = HybridExecutor::new_user_ebpf_with_cost(
                &module,
                PinnedMemory::new(1).unwrap(),
                UnsupportedHost,
                &SteadyState,
            )
            .unwrap();
            let layout = executor.memory_layout();
            assert!(layout.is_pinned());
            assert_eq!(layout.address(), LINEAR_MEMORY_BASE);
            assert_eq!(executor.invoke_entry(&[]), Ok(vec![Value::i64(42)]));
            assert_eq!(executor.memory_layout(), layout);
        }

        {
            let mut executor = HybridExecutor::new(&module).unwrap();
            let layout = executor.memory_layout();
            assert!(layout.is_pinned());
            assert_eq!(layout.address(), LINEAR_MEMORY_BASE);
            assert_eq!(
                executor.invoke_wasm_entry(&[]),
                Ok(vec![Value::i64(42)])
            );
            assert_eq!(executor.memory_layout(), layout);
        }
    }

    #[cfg(all(
        feature = "jit",
        feature = "pinned-memory",
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "x86_64"
        )
    ))]
    #[test]
    fn native_cranelift_regions_share_the_pinned_layout() {
        use crate::{LINEAR_MEMORY_BASE, NativeRegionExecutor};

        let _memory_lock = crate::memory::lock_default_memory();
        let module = module();
        let mut executor =
            HybridExecutor::new_native_with_cost(&module, &SteadyState)
                .unwrap();
        let layout = executor.memory_layout();
        let _: &NativeRegionExecutor = executor.region_executor();
        assert!(layout.is_pinned());

        for _ in 0..2 {
            assert_eq!(executor.invoke_entry(&[]), Ok(vec![Value::i64(42)]));
            assert_eq!(executor.memory_layout(), layout);
            assert_eq!(layout.address(), LINEAR_MEMORY_BASE);
        }
        assert_eq!(executor.last_stats().offloaded_regions, 1);
    }
}
