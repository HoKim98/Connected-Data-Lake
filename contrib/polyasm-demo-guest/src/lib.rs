//! One PolyASM guest proving every compiler-owned property surface.
//!
//! The guest deliberately carries positive and negative evidence in the same
//! final image.  A successful build therefore proves that `Always`,
//! `NotAlways`, statement scopes, closures, architecture admission, and exact
//! board clocks all survived monomorphization and PolyASM emission together.

#![cfg(target_abi = "polyasm")]
#![cfg_attr(target_abi = "polyasm", no_std)]

use core::{
    alloc::{GlobalAlloc, Layout},
    cmp::Ordering,
    num::NonZeroU64,
    panic::PanicInfo,
    ptr,
};

use polyasm::property::{
    Accelerator, CUDA, DPA, EBPF, LLVMBridge, LinuxSafe, Native, P4, PTX,
    Rust as RustProperty, StaticClock, StaticMemory, StaticMemoryUpper,
    TickPair, TickSample, Verilog, Wasm, XDP, arch, bind_static_clock,
    invoke_static_faster_exact, invoke_static_faster_proven, require_always,
    require_not_always, require_statement, runtime_tick_cmp, runtime_tick_eq,
    static_tick_cmp, static_tick_eq,
};

struct NoAllocation;

unsafe impl GlobalAlloc for NoAllocation {
    unsafe fn alloc(&self, _layout: Layout) -> *mut u8 {
        ptr::null_mut()
    }

    unsafe fn dealloc(&self, _pointer: *mut u8, _layout: Layout) {}
}

#[global_allocator]
static GUEST_ALLOCATOR: NoAllocation = NoAllocation;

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
#[inline(never)]
pub fn universal() -> u32 {
    42_u32
}

/// Returns a local raw-pointer load with compiler-proven provenance.
#[inline(never)]
pub fn local_pointer() -> u32 {
    let value = 0x4552_524f_u32;
    let pointer = &value as *const u32;
    // SAFETY: `pointer` addresses the live, aligned frame local above.
    unsafe { *pointer }
}

/// Returns an operation that is portable but not eBPF-eligible.
#[inline(never)]
pub fn floating() -> f32 {
    1.25_f32 + 2.5_f32
}

/// Returns a hardware division that P4 and eBPF cannot lower.
#[inline(never)]
pub fn quotient(dividend: u32) -> u32 {
    dividend / 7_u32
}

/// Returns the faster side of an exact cross-board function comparison.
#[inline(never)]
pub fn exact_function_clock() -> u32 {
    invoke_static_faster_exact::<
        _,
        _,
        arch::IntelAgilexAt300Mhz,
        arch::XilinxZynq7000At100Mhz,
        _,
        2,
        2,
    >(universal, clock_fallback)
}

/// Returns the faster side of a compiler-bound cross-board comparison.
#[inline(never)]
pub fn proven_function_clock() -> u32 {
    let fast = bind_static_clock::<arch::IntelAgilexAt300Mhz, _, 2>(universal);
    let slow =
        bind_static_clock::<arch::XilinxZynq7000At100Mhz, _, 2>(clock_fallback);
    invoke_static_faster_proven(fast, slow)
}

/// Returns the faster side of an exact cross-board closure comparison.
#[inline(never)]
pub fn exact_closure_clock() -> u32 {
    invoke_static_faster_exact::<
        _,
        _,
        arch::XilinxAlveoU250At250Mhz,
        arch::XilinxZynq7000At100Mhz,
        _,
        2,
        2,
    >(|| 47_u32, || 53_u32)
}

#[inline(never)]
fn clock_fallback() -> u32 {
    43_u32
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
#[inline(never)]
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
    require_always::<Wasm, arch::Wasm32, _>(universal);
    require_always::<XDP, arch::Xdp, _>(universal);

    require_always::<Verilog, arch::XilinxZynq7000At100Mhz, _>(universal);
    require_always::<Verilog, arch::XilinxAlveoU250At250Mhz, _>(universal);
    require_always::<Verilog, arch::IntelAgilexAt300Mhz, _>(universal);
    require_always::<StaticClock, arch::XilinxZynq7000At100Mhz, _>(universal);
    require_always::<StaticClock, arch::XilinxAlveoU250At250Mhz, _>(universal);
    require_always::<StaticClock, arch::IntelAgilexAt300Mhz, _>(universal);

    require_always::<StaticMemory, arch::Polyasm, _>(local_pointer);
    require_always::<StaticMemoryUpper, arch::Polyasm, _>(local_pointer);
    require_always::<EBPF, arch::Ebpf, _>(local_pointer);
    require_not_always::<Verilog, arch::Fpga, _>(local_pointer);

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
    require_always::<EBPF, arch::Ebpf, _>(closed);
    require_always::<XDP, arch::Xdp, _>(closed);
    require_always::<Wasm, arch::Wasm32, _>(closed);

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
}

/// Returns zero only when every proof and clock oracle remains exact.
#[inline(never)]
pub fn polyasm_entry() -> u32 {
    validate_evidence();
    let mut difference = universal() ^ 42_u32;
    difference |= local_pointer() ^ 0x4552_524f_u32;
    difference |= floating().to_bits() ^ 0x4070_0000_u32;
    difference |= quotient(49_u32) ^ 7_u32;
    difference |= exact_function_clock() ^ 42_u32;
    difference |= proven_function_clock() ^ 42_u32;
    difference |= exact_closure_clock() ^ 47_u32;
    difference |= u32::from(!(RUNTIME_FAST && RUNTIME_EQUAL));
    difference | u32::from(!(STATIC_FAST && STATIC_EQUAL))
}

/// Halts this standalone guest, which owns no unwinder or reporting host.
#[panic_handler]
fn panic(_information: &PanicInfo<'_>) -> ! {
    loop {}
}
