use std::{
    alloc::{GlobalAlloc, Layout, System},
    hint::black_box,
    mem::size_of,
    sync::atomic::{AtomicUsize, Ordering},
};

use polytime_compiler::performance::{
    CHECKPOINT_CAPACITY, DualModelVerifier, FERIVER_ARCHITECTURE,
    FeriverErrorRate, FeriverWorkload, MismatchPolicy,
    POLYASM_VERIFICATION_ARCHITECTURE, RV32_STATE_WORDS,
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
fn dual_model_iteration_uses_only_the_fixed_shared_trace() {
    let polyasm = POLYASM_VERIFICATION_ARCHITECTURE;
    assert_eq!(polyasm.compared_state_words, 33);
    assert!(polyasm.shared_fixed_trace);
    assert_eq!(
        polyasm.workspace_bytes,
        Some(size_of::<DualModelVerifier<'static>>()),
    );
    assert!(polyasm.dual_model_execution);
    assert!(!polyasm.checkpoint_on_match);
    assert!(polyasm.checkpoint_on_mismatch);
    assert!(!polyasm.transport_required);
    assert_eq!(polyasm.verifier_transport_bytes, Some(0));
    assert!(!polyasm.qemu_dependency);
    assert!(!polyasm.model_replay_required);
    assert!(!polyasm.reconstruction_required);
    assert_eq!(polyasm.fpga_luts, None);
    assert!(polyasm.covers_observation_surface(FERIVER_ARCHITECTURE));
    assert!(polyasm.removes_published_framework_stages(FERIVER_ARCHITECTURE));

    let program = FeriverWorkload::Md5.program();
    let mut verifier =
        DualModelVerifier::new(&program, FeriverErrorRate::FiftyPercent);
    ALLOCATIONS.store(0, Ordering::SeqCst);

    let result = black_box(&mut verifier)
        .verify(black_box(MismatchPolicy::FailThrough))
        .unwrap();
    let allocations = ALLOCATIONS.load(Ordering::SeqCst);

    assert!(result.is_complete());
    assert!(verifier.outputs_valid());
    assert_eq!(allocations, 0);
    assert_eq!(
        result.compared_state_words(),
        result.verified_instructions() * RV32_STATE_WORDS as u64,
    );
    assert_eq!(result.recorded_checkpoints(), CHECKPOINT_CAPACITY);
    assert!(result.dropped_checkpoints() > 0);
    assert_eq!(
        POLYASM_VERIFICATION_ARCHITECTURE.heap_allocations_per_iteration,
        Some(allocations as u8),
    );
}
