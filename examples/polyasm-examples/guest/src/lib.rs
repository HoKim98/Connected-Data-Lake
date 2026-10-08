//! One PolyASM guest proving every compiler-owned property surface.
//!
//! The guest deliberately carries positive and negative evidence in the same
//! final image.  A successful build therefore proves that `Always`,
//! `NotAlways`, statement scopes, closures, architecture admission, and exact
//! board clocks all survived monomorphization and PolyASM emission together.
//! `wasm-direct-core` owns the allocator, its `wasm-direct::alloc` entries,
//! and the panic handler of every build. The `wasm-direct` feature
//! additionally publishes one completing and one refusing work through
//! `#[export]`, so each `.poly` conversion keeps linked data, names, and
//! distinct lifecycle bodies for the Wasmtime run.

#![cfg(target_abi = "polyasm")]
#![cfg_attr(target_abi = "polyasm", no_std)]
#![cfg_attr(feature = "wasm-direct", feature(type_alias_impl_trait))]

use core::{cmp::Ordering, num::NonZeroU64, ptr};

use polyasm::property::{
    Accelerator, CUDA, DPA, EBPF, LLVMBridge, LinuxSafe, Native, P4, PTX,
    RuntimeCallable, Rust as RustProperty, StaticClock, StaticMemory,
    StaticMemoryUpper, TickPair, TickSample, Verilog, Wasm, XDP, arch,
    bind_static_clock, invoke_runtime_faster, invoke_static_faster_exact,
    invoke_static_faster_on, invoke_static_faster_proven, marker, offload,
    require_always, require_not_always, require_statement, runtime_tick_cmp,
    runtime_tick_eq, static_tick_cmp, static_tick_eq,
};
use wasm_direct_core as _;
#[cfg(feature = "wasm-direct")]
use wasm_direct_core::{error::ErrorKind, export, result::Result};

#[cfg(feature = "wasm-direct")]
const BUILD_LIFECYCLE_VALUE: u32 = 0x504f_4c59;
#[cfg(feature = "wasm-direct")]
static BUILD_LIFECYCLE_MARKER: u32 = BUILD_LIFECYCLE_VALUE;

/// Reads initialized linked data from the generated machine-wasm module.
#[cfg(feature = "wasm-direct")]
fn build_lifecycle_marker() -> u32 {
    // SAFETY: the immutable static remains initialized and aligned for the
    // lifetime of the guest module.
    unsafe { ptr::read_volatile(&raw const BUILD_LIFECYCLE_MARKER) }
}

/// Completes when the linked marker reaches the converted module intact.
#[cfg(feature = "wasm-direct")]
#[export(namespace = "build", name = "success")]
async fn build_success() -> Result<()> {
    if build_lifecycle_marker() == BUILD_LIFECYCLE_VALUE {
        Ok(())
    } else {
        Err(ErrorKind::InvalidData.into())
    }
}

/// Reads the same linked marker and refuses, keeping a distinct body.
#[cfg(feature = "wasm-direct")]
#[export(namespace = "build", name = "failure")]
async fn build_failure() -> Result<()> {
    let _ = build_lifecycle_marker();
    Err(ErrorKind::Other.into())
}

static mut RUNTIME_LEFT_CALLS: u32 = 0;
static mut RUNTIME_RIGHT_CALLS: u32 = 0;

const CLOCK_100_MHZ: NonZeroU64 = match NonZeroU64::new(100_000_000_u64) {
    Some(clock_hz) => clock_hz,
    None => panic!("a registered guest clock is non-zero"),
};
const CLOCK_200_MHZ: NonZeroU64 = match NonZeroU64::new(200_000_000_u64) {
    Some(clock_hz) => clock_hz,
    None => panic!("a registered guest clock is non-zero"),
};

const RUNTIME_FAST_PAIR: TickPair = TickPair {
    lhs: TickSample {
        clock_hz: CLOCK_200_MHZ,
        ticks: 2_u64,
    },
    rhs: TickSample {
        clock_hz: CLOCK_100_MHZ,
        ticks: 2_u64,
    },
};
const RUNTIME_EQUAL_PAIR: TickPair = TickPair {
    lhs: TickSample {
        clock_hz: CLOCK_200_MHZ,
        ticks: 4_u64,
    },
    rhs: TickSample {
        clock_hz: CLOCK_100_MHZ,
        ticks: 2_u64,
    },
};

const RUNTIME_FAST: bool =
    matches!(runtime_tick_cmp(RUNTIME_FAST_PAIR), Some(Ordering::Less));
const RUNTIME_EQUAL: bool =
    matches!(runtime_tick_eq(RUNTIME_EQUAL_PAIR), Some(true));
const STATIC_FAST: bool = matches!(
    static_tick_cmp::<2, 300_000_000, 2, 100_000_000>(),
    Some(Ordering::Less)
);
const STATIC_EQUAL: bool = matches!(
    static_tick_eq::<6, 300_000_000, 2, 100_000_000>(),
    Some(true)
);

/// Returns a body admitted by every PolyASM capability.
pub fn universal() -> u32 {
    42_u32
}

/// Returns a local raw-pointer load with compiler-proven provenance.
pub fn local_pointer() -> u32 {
    let value = 0x4552_524f_u32;
    let pointer = &value as *const u32;
    // SAFETY: `pointer` addresses the live, aligned frame local above.
    unsafe { *pointer }
}

/// Returns an operation that is portable but not eBPF-eligible.
pub fn floating() -> f32 {
    1.25_f32 + 2.5_f32
}

/// Returns a hardware division that P4 and eBPF cannot lower.
pub fn quotient(dividend: u32) -> u32 {
    dividend / 7_u32
}

/// Preserves the target's concrete pointer width in the executable ABI.
pub fn pointer_width_identity(value: usize) -> usize {
    value
}

/// Returns the faster side of an exact cross-board function comparison.
pub fn exact_function_clock() -> u32 {
    invoke_static_faster_exact::<
        _,
        _,
        arch::IntelAgilexAt300Mhz,
        arch::XilinxZynq7000At100Mhz,
        _,
        2,
        2,
    >(exact_left_winner, exact_left_loser)
}

/// Returns the right side of a reversed exact cross-board comparison.
pub fn exact_function_clock_right() -> u32 {
    invoke_static_faster_exact::<
        _,
        _,
        arch::XilinxZynq7000At100Mhz,
        arch::IntelAgilexAt300Mhz,
        _,
        2,
        2,
    >(exact_right_loser, exact_right_winner)
}

/// Returns the left side when exact static schedules are equal.
pub fn exact_function_clock_tie() -> u32 {
    invoke_static_faster_exact::<
        _,
        _,
        arch::IntelAgilexAt300Mhz,
        arch::IntelAgilexAt300Mhz,
        _,
        2,
        2,
    >(exact_tie_left_winner, exact_tie_right_loser)
}

/// Returns the faster side of a compiler-bound cross-board comparison.
pub fn proven_function_clock() -> u32 {
    let fast = bind_static_clock::<arch::IntelAgilexAt300Mhz, _, 2>(
        proven_left_winner,
    );
    let slow = bind_static_clock::<arch::XilinxZynq7000At100Mhz, _, 2>(
        proven_left_loser,
    );
    invoke_static_faster_proven(fast, slow)
}

/// Returns the right side of a reversed compiler-bound comparison.
pub fn proven_function_clock_right() -> u32 {
    let slow = bind_static_clock::<arch::XilinxZynq7000At100Mhz, _, 2>(
        proven_right_loser,
    );
    let fast = bind_static_clock::<arch::IntelAgilexAt300Mhz, _, 2>(
        proven_right_winner,
    );
    invoke_static_faster_proven(slow, fast)
}

/// Returns the left side when compiler-bound schedules are equal.
pub fn proven_function_clock_tie() -> u32 {
    let lhs = bind_static_clock::<arch::IntelAgilexAt300Mhz, _, 2>(
        proven_tie_left_winner,
    );
    let rhs = bind_static_clock::<arch::IntelAgilexAt300Mhz, _, 2>(
        proven_tie_right_loser,
    );
    invoke_static_faster_proven(lhs, rhs)
}

/// Returns the faster side of an exact cross-board closure comparison.
pub fn exact_closure_clock() -> u32 {
    invoke_static_faster_exact::<
        _,
        _,
        arch::XilinxAlveoU250At250Mhz,
        arch::XilinxZynq7000At100Mhz,
        _,
        6,
        6,
    >(
        || exact_closure_left_winner(),
        || exact_closure_left_loser(),
    )
}

/// Returns the right closure of a reversed exact cross-board comparison.
pub fn exact_closure_clock_right() -> u32 {
    invoke_static_faster_exact::<
        _,
        _,
        arch::XilinxZynq7000At100Mhz,
        arch::XilinxAlveoU250At250Mhz,
        _,
        6,
        6,
    >(
        || exact_closure_right_loser(),
        || exact_closure_right_winner(),
    )
}

/// Returns the left function selected by whole-profile dominance.
pub fn current_function_clock() -> u32 {
    invoke_static_faster_on::<_, _, arch::Current, _>(
        current_left_winner,
        current_left_loser,
    )
}

/// Returns the right function selected by whole-profile dominance.
pub fn current_function_clock_right() -> u32 {
    invoke_static_faster_on::<_, _, arch::Current, _>(
        current_right_loser,
        current_right_winner,
    )
}

/// Selects from runtime observations whose tick counts are not const inputs.
pub fn runtime_function_clock(lhs_ticks: u64, rhs_ticks: u64) -> u32 {
    let lhs = RuntimeCallable {
        function: runtime_left,
        sample: TickSample {
            clock_hz: CLOCK_100_MHZ,
            ticks: lhs_ticks,
        },
    };
    let rhs = RuntimeCallable {
        function: runtime_right,
        sample: TickSample {
            clock_hz: CLOCK_100_MHZ,
            ticks: rhs_ticks,
        },
    };
    invoke_runtime_faster(lhs, rhs).unwrap_or(0_u32)
}

/// Returns the left side when runtime observations are exactly equal.
pub fn runtime_function_clock_tie() -> u32 {
    let equal_ticks = opaque_ticks(2_u64);
    runtime_function_clock(equal_ticks, equal_ticks)
}

fn exact_left_winner() -> u32 {
    42_u32
}

fn exact_left_loser() -> u32 {
    43_u32
}

fn exact_right_loser() -> u32 {
    44_u32
}

fn exact_right_winner() -> u32 {
    47_u32
}

fn exact_tie_left_winner() -> u32 {
    67_u32
}

fn exact_tie_right_loser() -> u32 {
    69_u32
}

fn proven_left_winner() -> u32 {
    51_u32
}

fn proven_left_loser() -> u32 {
    52_u32
}

fn proven_right_loser() -> u32 {
    53_u32
}

fn proven_right_winner() -> u32 {
    59_u32
}

fn proven_tie_left_winner() -> u32 {
    79_u32
}

fn proven_tie_right_loser() -> u32 {
    83_u32
}

fn exact_closure_left_winner() -> u32 {
    47_u32
}

fn exact_closure_left_loser() -> u32 {
    53_u32
}

fn exact_closure_right_loser() -> u32 {
    53_u32
}

fn exact_closure_right_winner() -> u32 {
    59_u32
}

fn current_left_winner() -> u32 {
    61_u32
}

fn current_left_loser() -> u32 {
    current_loser_leaf()
}

fn current_right_loser() -> u32 {
    current_loser_leaf()
}

fn current_loser_leaf() -> u32 {
    63_u32
}

fn current_right_winner() -> u32 {
    64_u32
}

fn runtime_left() -> u32 {
    bump_runtime_counter(&raw mut RUNTIME_LEFT_CALLS);
    71_u32
}

fn runtime_right() -> u32 {
    bump_runtime_counter(&raw mut RUNTIME_RIGHT_CALLS);
    73_u32
}

fn bump_runtime_counter(counter: *mut u32) {
    // SAFETY: Each caller supplies one aligned live guest static.
    unsafe {
        let calls = ptr::read_volatile(counter);
        ptr::write_volatile(counter, calls.wrapping_add(1_u32));
    }
}

fn runtime_call_counts() -> u32 {
    // SAFETY: Both raw pointers address initialized guest statics.
    unsafe {
        ptr::read_volatile(&raw const RUNTIME_LEFT_CALLS)
            | (ptr::read_volatile(&raw const RUNTIME_RIGHT_CALLS) << 16_u32)
    }
}

fn reset_runtime_call_counts() {
    // SAFETY: Both raw pointers address initialized guest statics.
    unsafe {
        ptr::write_volatile(&raw mut RUNTIME_LEFT_CALLS, 0_u32);
        ptr::write_volatile(&raw mut RUNTIME_RIGHT_CALLS, 0_u32);
    }
}

fn opaque_ticks(ticks: u64) -> u64 {
    ticks
}

macro_rules! require_every_property {
    ($function:expr) => {{
        require_always::<Accelerator, arch::Polyasm, _>($function);
        require_always::<CUDA, arch::Polyasm, _>($function);
        require_always::<DPA, arch::Polyasm, _>($function);
        require_always::<EBPF, arch::Polyasm, _>($function);
        require_always::<LLVMBridge, arch::Polyasm, _>($function);
        require_always::<LinuxSafe, arch::Polyasm, _>($function);
        require_always::<Native, arch::Polyasm, _>($function);
        require_always::<P4, arch::Polyasm, _>($function);
        require_always::<PTX, arch::Polyasm, _>($function);
        require_always::<RustProperty, arch::Polyasm, _>($function);
        require_always::<StaticClock, arch::Polyasm, _>($function);
        require_always::<StaticMemory, arch::Polyasm, _>($function);
        require_always::<StaticMemoryUpper, arch::Polyasm, _>($function);
        require_always::<Verilog, arch::Polyasm, _>($function);
        require_always::<Wasm, arch::Polyasm, _>($function);
        require_always::<XDP, arch::Polyasm, _>($function);
    }};
}

/// Instantiates every compiler-owned proof boundary in one final image.
fn validate_evidence() {
    require_every_property!(universal);

    require_always::<Native, arch::Host, _>(universal);
    require_always::<Native, arch::Aarch64, _>(universal);
    require_always::<Native, arch::Riscv64, _>(universal);
    require_always::<Native, arch::X86_64, _>(universal);
    require_always::<StaticMemoryUpper, arch::Cxl, _>(universal);
    require_always::<Accelerator, arch::Dpu, _>(universal);
    require_always::<EBPF, arch::Ebpf, _>(universal);
    require_always::<LinuxSafe, arch::Ebpf, _>(universal);
    require_always::<Verilog, arch::Fpga, _>(universal);
    require_always::<Accelerator, arch::Gpu, _>(universal);
    require_always::<Accelerator, arch::Npu, _>(universal);
    require_always::<Wasm, arch::Wasm32, _>(universal);
    require_always::<XDP, arch::Xdp, _>(universal);

    let requested = offload::<Accelerator, arch::Npu, _>(universal);
    let _ = requested();

    require_always::<Verilog, arch::XilinxZynq7000At100Mhz, _>(universal);
    require_always::<Verilog, arch::XilinxAlveoU250At250Mhz, _>(universal);
    require_always::<Verilog, arch::IntelAgilexAt300Mhz, _>(universal);
    require_always::<StaticClock, arch::XilinxZynq7000At100Mhz, _>(universal);
    require_always::<StaticClock, arch::XilinxAlveoU250At250Mhz, _>(universal);
    require_always::<StaticClock, arch::IntelAgilexAt300Mhz, _>(universal);

    require_always::<StaticMemory, arch::Polyasm, _>(local_pointer);
    require_always::<StaticMemoryUpper, arch::Polyasm, _>(local_pointer);
    require_always::<EBPF, arch::Ebpf, _>(local_pointer);

    require_always::<Wasm, arch::Wasm32, _>(floating);
    require_always::<CUDA, arch::Polyasm, _>(floating);
    require_always::<DPA, arch::Polyasm, _>(floating);
    require_always::<PTX, arch::Polyasm, _>(floating);
    require_not_always::<EBPF, arch::Ebpf, _>(floating);
    require_not_always::<XDP, arch::Xdp, _>(floating);
    require_not_always::<LinuxSafe, arch::Ebpf, _>(floating);
    require_not_always::<Verilog, arch::Fpga, _>(floating);

    require_always::<Verilog, arch::Fpga, _>(quotient);
    require_not_always::<EBPF, arch::Ebpf, _>(quotient);
    require_not_always::<XDP, arch::Xdp, _>(quotient);
    require_not_always::<LinuxSafe, arch::Ebpf, _>(quotient);
    require_not_always::<P4, arch::Polyasm, _>(quotient);

    let _statement = require_statement::<EBPF, arch::Ebpf, _>(40_u32 + 2_u32);
    let block = require_statement::<Verilog, arch::Fpga, _>({
        let lhs = 43_u32;
        lhs ^ 3_u32
    });
    let _ = block;

    let closed = || 23_u32;
    require_every_property!(closed);
    require_always::<Verilog, arch::Fpga, _>(closed);

    let captured_value = 40_u32;
    let capturing = move || captured_value;
    require_always::<StaticMemory, arch::Polyasm, _>(capturing);

    let floating_closure = || 1.0_f32 + 2.0_f32;
    require_always::<Wasm, arch::Wasm32, _>(floating_closure);
    require_not_always::<EBPF, arch::Ebpf, _>(floating_closure);
    require_not_always::<Verilog, arch::Fpga, _>(floating_closure);

    let _ = bind_static_clock::<arch::IntelAgilexAt300Mhz, _, 2>(universal);
    let _ = bind_static_clock::<arch::XilinxAlveoU250At250Mhz, _, 2>(universal);
    let _ = bind_static_clock::<arch::XilinxZynq7000At100Mhz, _, 2>(universal);

    // Each body below stays one record of its own: a static schedule counts
    // its call and the entry oracles name it, and the hint is what keeps it.
    require_always::<RustProperty, arch::Polyasm, _>(exact_closure_left_winner);
    require_always::<RustProperty, arch::Polyasm, _>(exact_closure_left_loser);
    require_always::<RustProperty, arch::Polyasm, _>(exact_closure_right_loser);
    require_always::<RustProperty, arch::Polyasm, _>(exact_closure_right_winner);
    require_always::<RustProperty, arch::Polyasm, _>(current_loser_leaf);
    require_always::<RustProperty, arch::Polyasm, _>(pointer_width_identity);
    require_always::<RustProperty, arch::Polyasm, _>(exact_function_clock);
    require_always::<RustProperty, arch::Polyasm, _>(exact_function_clock_right);
    require_always::<RustProperty, arch::Polyasm, _>(exact_function_clock_tie);
    require_always::<RustProperty, arch::Polyasm, _>(proven_function_clock);
    require_always::<RustProperty, arch::Polyasm, _>(proven_function_clock_right);
    require_always::<RustProperty, arch::Polyasm, _>(proven_function_clock_tie);
    require_always::<RustProperty, arch::Polyasm, _>(exact_closure_clock);
    require_always::<RustProperty, arch::Polyasm, _>(exact_closure_clock_right);
    require_always::<RustProperty, arch::Polyasm, _>(current_function_clock);
    require_always::<RustProperty, arch::Polyasm, _>(current_function_clock_right);
    require_always::<RustProperty, arch::Polyasm, _>(opaque_ticks);
}

/// Returns zero only when every proof and clock oracle remains exact.
pub fn polyasm_entry() -> u32 {
    marker::<RustProperty, arch::Polyasm, _>(reset_runtime_call_counts)();
    marker::<RustProperty, arch::Polyasm, _>(validate_evidence)();
    let mut difference = universal() ^ 42_u32;
    difference |= local_pointer() ^ 0x4552_524f_u32;
    difference |= floating().to_bits() ^ 0x4070_0000_u32;
    difference |= quotient(49_u32) ^ 7_u32;
    difference |= u32::from(
        pointer_width_identity(core::mem::size_of::<usize>())
            != core::mem::size_of::<usize>(),
    );
    difference |= exact_function_clock() ^ 42_u32;
    difference |= exact_function_clock_right() ^ 47_u32;
    difference |= exact_function_clock_tie() ^ 67_u32;
    difference |= proven_function_clock() ^ 51_u32;
    difference |= proven_function_clock_right() ^ 59_u32;
    difference |= proven_function_clock_tie() ^ 79_u32;
    difference |= exact_closure_clock() ^ 47_u32;
    difference |= exact_closure_clock_right() ^ 59_u32;
    difference |= current_function_clock() ^ 61_u32;
    difference |= current_function_clock_right() ^ 64_u32;
    let one_tick = opaque_ticks(1_u64);
    let two_ticks = opaque_ticks(2_u64);
    difference |= marker::<RustProperty, arch::Polyasm, _>(runtime_function_clock)(one_tick, two_ticks) ^ 71_u32;
    difference |= marker::<RustProperty, arch::Polyasm, _>(runtime_function_clock)(two_ticks, one_tick) ^ 73_u32;
    difference |= marker::<RustProperty, arch::Polyasm, _>(runtime_function_clock_tie)() ^ 71_u32;
    difference |= marker::<RustProperty, arch::Polyasm, _>(runtime_call_counts)() ^ 0x0001_0002_u32;
    difference |= u32::from(!(RUNTIME_FAST && RUNTIME_EQUAL));
    difference | u32::from(!(STATIC_FAST && STATIC_EQUAL))
}
