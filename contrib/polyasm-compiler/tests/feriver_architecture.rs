use std::{
    alloc::{GlobalAlloc, Layout, System},
    hint::black_box,
    sync::atomic::{AtomicUsize, Ordering},
};

use polyasm_compiler::{
    FunctionAnalyzer,
    graph::{
        BasicBlock, Function, Immediate, Instruction, Signature, Terminator,
        ValueType,
    },
    performance::{
        CanonicalGraph, CanonicalTarget, MismatchPolicy,
        POLYASM_VERIFICATION_ARCHITECTURE, canonical_state_word,
    },
};

static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);

struct CountingAllocator;

// SAFETY: All operations delegate unchanged pointers and layouts to System.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: The caller provides the GlobalAlloc layout contract.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        // SAFETY: The pointer and layout are delegated to their source
        // allocator.
        unsafe { System.dealloc(pointer, layout) }
    }

    unsafe fn realloc(
        &self,
        pointer: *mut u8,
        layout: Layout,
        new_size: usize,
    ) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: The caller provides the GlobalAlloc reallocation contract.
        unsafe { System.realloc(pointer, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL_ALLOCATOR: CountingAllocator = CountingAllocator;

#[test]
fn borrowed_verification_iteration_allocates_nothing() {
    let mut function = Function::new("allocation_proof", Signature::default());
    function.registers.push(ValueType::U32);
    function.blocks.push(BasicBlock::new(
        (0..4_096)
            .map(|value| Instruction::Const {
                dst: 0,
                value: Immediate::U32(value),
            })
            .collect(),
        Terminator::Return(vec![]),
    ));
    let expected: Vec<_> = function.blocks[0]
        .instructions
        .iter()
        .enumerate()
        .map(|(index, instruction)| {
            canonical_state_word(&function, instruction, index as u64).unwrap()
        })
        .collect();
    let graph = CanonicalGraph::new(&function, &expected, &expected);
    ALLOCATIONS.store(0, Ordering::SeqCst);

    let verification = black_box(FunctionAnalyzer)
        .verify_canonical(
            black_box(graph),
            CanonicalTarget::Wasm,
            MismatchPolicy::Complete,
        )
        .unwrap();
    let allocations = ALLOCATIONS.load(Ordering::SeqCst);

    assert!(verification.is_complete());
    assert_eq!(verification.visited_instructions(), 4_096);
    assert_eq!(allocations, 0);
    assert_eq!(
        POLYASM_VERIFICATION_ARCHITECTURE.heap_allocations_per_iteration,
        Some(allocations as u8),
    );
}
