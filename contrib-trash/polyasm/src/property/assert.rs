//! Proves a set of self-evident static verification.

mod ebpf;
mod verilog;

use core::sync::atomic::{self, AtomicU32};

use ::polyasm_format::{
    board::{
        self, AtomicImplementation, FPGA_BOARDS, INSTRUCTION_CLASS_COUNT,
        InstructionClass,
    },
    executable::{self, ScalarType},
    ir::{self, Request},
    record::{
        ALWAYS_CAPABILITY_MASK, ALWAYS_SCOPE_SIZE, HINT_SIZE, NO_ARCHITECTURE,
        NO_SCOPE_SITE, RECORD_FUNCTION_HEADER_BYTES, always,
    },
};

use super::*;
use crate::{AlwaysScopeKind, HintKind, object::domain::OFFLOAD_CALL_HINT_TAG};

// No-op
const _: () = {
    #[inline(never)]
    fn void() {}

    require_always::<Accelerator, arch::Gpu, _>(void);
    require_always::<EBPF, arch::Ebpf, _>(void);
    require_always::<Native, arch::Current, _>(void);
    require_always::<StaticClock, arch::Fpga, _>(void);

    require_always::<Accelerator, arch::Gpu, _>(|| {});
    require_always::<EBPF, arch::Ebpf, _>(|| {});
    require_always::<Native, arch::Current, _>(|| {});
    require_always::<StaticClock, arch::Fpga, _>(|| {});
};

// Figure `fig:hs-properties`: the request bit and the capability bit of each
// property a condition names, in the order of the figure. A property with
// zero request bits answers the empty claim set.
lanes!(
    Accelerator: request [0], capability 9 = ACCELERATOR;
    LLVMBridge: request [], capability 15 = LLVM_BRIDGE;
    DPA: request [], capability 12 = DPA;
    EBPF: request [2], capability 2 = EBPF;
    XDP: request [], capability 3 = XDP;
    PTX: request [], capability 13 = PTX;
    CUDA: request [], capability 11 = CUDA;
    LinuxSafe: request [3], capability 7 = LINUX_SAFE;
    Native: request [], capability 10 = NATIVE;
    P4: request [], capability 14 = P4;
    Rust: request [], capability 1 = RUST;
    StaticClock: request [4], capability 8 = STATIC_CLOCK;
    StaticMemory: request [5], capability 5 = STATIC_MEMORY;
    StaticMemoryUpper: request [6], capability 6 = STATIC_MEMORY_UPPER;
    Verilog: request [], capability 4 = VERILOG;
    Wasm: request [], capability 0 = WASM;
);

/// Figure `fig:ds-rc`: one request bit per claim, eight claims in the one
/// byte a frame spends on them.
///
/// A request bit and a capability bit of one property carry two different
/// numbers: Static Clock takes request bit 4 and capability bit 8. The two
/// figures stand apart here for that reason.
const _: () = {
    assert!(Attributes::ACCELERATOR.bits() == 1 << 0);
    assert!(Attributes::BOUNDED_LOOPS.bits() == 1 << 1);
    assert!(Attributes::EBPF.bits() == 1 << 2);
    assert!(Attributes::LINUX_SAFE.bits() == 1 << 3);
    assert!(Attributes::STATIC_CLOCK.bits() == 1 << 4);
    assert!(Attributes::STATIC_MEMORY.bits() == 1 << 5);
    assert!(Attributes::STATIC_MEMORY_UPPER.bits() == 1 << 6);
    assert!(Attributes::UNIFORM_BRANCH.bits() == 1 << 7);
    assert!(Attributes::DECLARED.bits() == 0xFF);
    assert!(Attributes::NONE.bits() == 0);
    assert!(Attributes::NONE.is_empty());
    assert!(
        Attributes::DECLARED
            .without(Attributes::ACCELERATOR)
            .to_requested_byte()
            == 0xFE
    );
};

/// Figure `fig:ar-capabilities`: one capability bit per lane, sixteen lanes
/// below the reserved bits 31:16.
///
/// The hardware lanes are the eBPF, Express Data Path and Verilog lanes,
/// the Kernel Safe bit, the Accelerator lane and the device lanes of bits 11
/// to 14. The Accelerator lane and the device lanes address memory through
/// pointers. The software lanes and the static properties stay outside the
/// hardware set.
const _: () = {
    assert!(always::WASM == 1 << 0);
    assert!(always::RUST == 1 << 1);
    assert!(always::EBPF == 1 << 2);
    assert!(always::XDP == 1 << 3);
    assert!(always::VERILOG == 1 << 4);
    assert!(always::STATIC_MEMORY == 1 << 5);
    assert!(always::STATIC_MEMORY_UPPER == 1 << 6);
    assert!(always::LINUX_SAFE == 1 << 7);
    assert!(always::STATIC_CLOCK == 1 << 8);
    assert!(always::ACCELERATOR == 1 << 9);
    assert!(always::NATIVE == 1 << 10);
    assert!(always::CUDA == 1 << 11);
    assert!(always::DPA == 1 << 12);
    assert!(always::PTX == 1 << 13);
    assert!(always::P4 == 1 << 14);
    assert!(always::LLVM_BRIDGE == 1 << 15);
    assert!(always::NAMED == 16);
    assert!(ALWAYS_CAPABILITY_MASK == (1 << always::NAMED) - 1);
    assert!(crate::ALWAYS_CAPABILITY_MASK == ALWAYS_CAPABILITY_MASK);

    let devices = always::CUDA | always::DPA | always::PTX | always::P4;
    assert!(devices == 0b1111 << 11);
    assert!(always::POINTER_ACCELERATORS == (always::ACCELERATOR | devices));
    assert!(
        always::HARDWARE
            == (always::EBPF
                | always::XDP
                | always::VERILOG
                | always::LINUX_SAFE
                | always::ACCELERATOR
                | devices)
    );
    assert!(always::POINTER_ACCELERATORS & !always::HARDWARE == 0);
    assert!(
        always::HARDWARE
            & (always::WASM
                | always::RUST
                | always::NATIVE
                | always::LLVM_BRIDGE
                | always::STATIC_CLOCK
                | always::STATIC_MEMORY
                | always::STATIC_MEMORY_UPPER)
            == 0
    );
};

// Figure `fig:ds-ra`: the row each architecture type spells in a request.
rows!(
    Aarch64 = 1,
    Cxl = 2,
    Dpu = 3,
    Ebpf = 4,
    Fpga = 5,
    Gpu = 6,
    Host = 7,
    Npu = 8,
    Polyasm = 9,
    Riscv64 = 10,
    Wasm32 = 11,
    X86_64 = 12,
    Xdp = 13,
    XilinxZynq7000At100Mhz = 14,
    XilinxAlveoU250At250Mhz = 15,
    IntelAgilexAt300Mhz = 16,
);

/// `arch::Current` names the PolyASM Machine, the one architecture this
/// module builds for.
const _: arch::Current = arch::Polyasm;

/// The row of `arch::Current` is row 9, the PolyASM Machine.
const _: () = assert!(matches!(
    <arch::Current as Architecture>::REQUEST,
    ir::Architecture::Polyasm
));

/// Figure `fig:ds-ra`: value 0 names zero targets and the values 17 to 255
/// stay reserved, so the decoder answers zero rows for each of them.
const _: () = {
    assert!(NO_ARCHITECTURE == 0);
    assert!(ir::Architecture::from_requested_byte(NO_ARCHITECTURE).is_none());
    let mut value = 17_u8;
    loop {
        assert!(ir::Architecture::from_requested_byte(value).is_none());
        if value == u8::MAX {
            break;
        }
        value += 1;
    }
};

/// Every row names one diagnostic item of its own, so the compiler and the
/// image name one architecture by one spelling.
const _: () = {
    let rows = ir::Architecture::DECLARED;
    let mut lhs = 0;
    while lhs < rows.len() {
        let mut rhs = 0;
        while rhs < rows.len() {
            let spelled_alike =
                same(rows[lhs].diagnostic_item(), rows[rhs].diagnostic_item());
            assert!(spelled_alike == (lhs == rhs));
            rhs += 1;
        }
        lhs += 1;
    }
};

// Figure `fig:hs-admission`, read once by property and once by row: both
// readings name the same cells, and each property column covers all sixteen
// rows.
every_property!(cells());

// The registered board records, read through the one board list of the
// record format.
::polyasm_format::polyasm_for_each_fpga_board!(boards);

/// Figure `fig:ds-ra`: the three registered boards clock at 100, 250 and 300
/// megahertz, and their records follow rows 14 to 16 in order.
///
/// One microsecond takes one cycle per megahertz on every board, so the
/// three one-microsecond schedules compare equal across the boards.
const _: () = {
    assert!(
        <arch::XilinxZynq7000At100Mhz as StaticClockArchitecture>::CLOCK_HZ
            == 100_000_000
    );
    assert!(
        <arch::XilinxAlveoU250At250Mhz as StaticClockArchitecture>::CLOCK_HZ
            == 250_000_000
    );
    assert!(
        <arch::IntelAgilexAt300Mhz as StaticClockArchitecture>::CLOCK_HZ
            == 300_000_000
    );
    assert!(FPGA_BOARDS.len() == 3);
    let mut index = 0;
    let mut value = 14_u8;
    while index < FPGA_BOARDS.len() {
        let board = &FPGA_BOARDS[index];
        let row = ir::Architecture::from_requested_byte(value).unwrap();
        assert!(same(row.diagnostic_item(), board.diagnostic_item()));
        assert!(board.clock_hz() % 1_000_000 == 0);
        let (ordering, delta) = compare_schedules(
            schedule(board.clock_hz() / 1_000_000, board.clock_hz()),
            schedule(1, 1_000_000),
        )
        .unwrap();
        assert!(ordering.is_eq() && delta.is_zero());
        index += 1;
        value += 1;
    }
};

/// Figure `fig:ds-fr`: a request spends one byte on its claims and one byte
/// on its row, the claims first.
///
/// Every claims byte decodes, since all eight bits carry a claim. A zero row
/// byte names zero targets, and the reserved row bytes stop the decoder
/// whatever the claims byte holds.
const _: () = {
    assert!(Request::NONE.is_none());
    assert!(Request::NONE.architecture().is_none());
    assert!(Request::NONE.property().is_empty());
    assert!(matches!(
        Request::NONE.to_requested_bytes(),
        [0, NO_ARCHITECTURE]
    ));
    let mut claims = 0_u8;
    loop {
        let property = Attributes::from_requested_byte(claims).unwrap();
        assert!(property.to_requested_byte() == claims);
        let request =
            Request::from_requested_bytes([claims, NO_ARCHITECTURE]).unwrap();
        assert!(request.architecture().is_none());
        assert!(request.property().bits() == property.bits());
        assert!(request.is_none() == (claims == 0));
        assert!(matches!(
            request.to_requested_bytes(),
            [byte, NO_ARCHITECTURE] if byte == claims
        ));
        assert!(Request::claiming(property).is_none() == (claims == 0));
        assert!(Request::from_requested_bytes([claims, 17]).is_none());
        assert!(Request::from_requested_bytes([claims, u8::MAX]).is_none());
        if claims == u8::MAX {
            break;
        }
        claims += 1;
    }
    let mut value = 17_u8;
    loop {
        assert!(Request::from_requested_bytes([0, value]).is_none());
        assert!(Request::from_requested_bytes([u8::MAX, value]).is_none());
        if value == u8::MAX {
            break;
        }
        value += 1;
    }
};

// Every pair of property and architecture spells one request, and the
// request bytes read back to the same pair.
every_property!(encoded());

/// Figure `fig:hs-hint-record` and Figure `fig:hs-offload-value`: a hint
/// record holds 20 bytes, and the value of a request holds the request tag in
/// bits 63:16 over the two bytes of the Frame Request field.
///
/// The tag spells `OFFLOA` in its six high bytes.
const _: () = {
    assert!(HINT_SIZE == 20);
    assert!(OFFLOAD_CALL_HINT_TAG >> 48 == 20294);
    assert!((OFFLOAD_CALL_HINT_TAG >> 32) & 0xFFFF == 17996);
    assert!((OFFLOAD_CALL_HINT_TAG >> 16) & 0xFFFF == 20289);
    assert!(OFFLOAD_CALL_HINT_TAG & 0xFFFF == 0);
    assert!(matches!(
        OFFLOAD_CALL_HINT_TAG.to_be_bytes(),
        [b'O', b'F', b'F', b'L', b'O', b'A', 0, 0]
    ));
    assert!(HintKind::Machine.to_byte() == 0);
    assert!(HintKind::Compiler.to_byte() == 1);
    assert!(HintKind::Runtime.to_byte() == 2);
    let mut value = 3_u8;
    loop {
        assert!(HintKind::from_byte(value).is_none());
        if value == u8::MAX {
            break;
        }
        value += 1;
    }
};

/// Figure `fig:hs-scope-report`: a scope report holds 16 bytes, its four
/// scope kinds take the values 0 to 3, and a root scope holds all 32 bits of
/// its Block and Instruction fields set.
const _: () = {
    assert!(ALWAYS_SCOPE_SIZE == 16);
    assert!(AlwaysScopeKind::Closure.to_byte() == 0);
    assert!(AlwaysScopeKind::Function.to_byte() == 1);
    assert!(AlwaysScopeKind::Statement.to_byte() == 2);
    assert!(AlwaysScopeKind::StatementRange.to_byte() == 3);
    assert!(NO_SCOPE_SITE == u32::MAX);
    assert!(RECORD_FUNCTION_HEADER_BYTES == 36);
    let mut value = 4_u8;
    loop {
        assert!(AlwaysScopeKind::from_byte(value).is_none());
        if value == u8::MAX {
            break;
        }
        value += 1;
    }
};

/// Figure `fig:hs-budget-arguments`: the exponents 1 to 127 form the defined
/// budgets, each over the 32-bit float accumulator, scalar kind 23.
///
/// The exponent 0 and the exponents 128 to 255 stay outside the budget.
const _: () = {
    const fn accumulates<Accumulator: DotAccumulator>() {}

    accumulates::<Fp32>();
    assert!(ScalarType::F32.to_byte() == 23);
    let mut exponent = 0_u8;
    loop {
        match executable::ApproximateDot::fp32(exponent) {
            Some(budget) => {
                assert!(exponent >= 1 && exponent <= 127);
                assert!(budget.gamma_exponent() == exponent);
                assert!(matches!(budget.accumulator(), ScalarType::F32));
            }
            None => assert!(exponent == 0 || exponent >= 128),
        }
        if exponent == u8::MAX {
            break;
        }
        exponent += 1;
    }
};

// The Dot Product Budget property requests the Accelerator bit, so the
// Placement weighs the accelerator Machines first, and carries its exponent
// into the record.
budgets!(1, 2, 23, 64, 126, 127);

/// Euclid's algorithm reduces every schedule difference to one spelling.
///
/// Two zeros answer one, the divisor the zero difference reduces by. Two
/// consecutive Fibonacci numbers take the longest walk inside `u128`.
const _: () = {
    assert!(greatest_common_divisor(0, 0) == 1);
    assert!(greatest_common_divisor(0, 7) == 7);
    assert!(greatest_common_divisor(7, 0) == 7);
    assert!(greatest_common_divisor(1, 1) == 1);
    assert!(greatest_common_divisor(12, 18) == 6);
    assert!(greatest_common_divisor(18, 12) == 6);
    assert!(greatest_common_divisor(17, 31) == 1);
    assert!(greatest_common_divisor(1 << 127, 1 << 64) == 1 << 64);
    assert!(greatest_common_divisor(u128::MAX, 1) == 1);
    assert!(greatest_common_divisor(u128::MAX, u128::MAX) == u128::MAX);
    assert!(
        greatest_common_divisor(
            332_825_110_087_067_562_321_196_029_789_634_457_848,
            205_697_230_343_233_228_174_223_751_303_346_572_685,
        ) == 1
    );
};

// Section `sec:hs-schedule`: two schedules order by elapsed time, `cycles /
// clock_hz` seconds, through the cross products of their cycles and clock
// rates. Each row reads `(cycles, clock_hz) vs (cycles, clock_hz)`, then the
// ordering of the left side and the reduced difference in seconds. Rows with
// unequal cycles and clock rates pin the argument order of every comparison,
// the cycles before the clock rate. The widest rows reach the full `u64`
// range, where every cross product still fits `u128`.
schedules!(
    (1, 1) vs (1, 1) => Equal 0 / 1;
    (2, 4) vs (1, 2) => Equal 0 / 1;
    (0, 1) vs (0, 18_446_744_073_709_551_615) => Equal 0 / 1;
    (100, 100_000_000) vs (250, 250_000_000) => Equal 0 / 1;
    (250, 250_000_000) vs (300, 300_000_000) => Equal 0 / 1;
    (3, 300_000_000) vs (1, 100_000_000) => Equal 0 / 1;
    (18_446_744_073_709_551_615, 18_446_744_073_709_551_615) vs (1, 1)
        => Equal 0 / 1;
    (1, 1) vs (2, 1) => Less 1 / 1;
    (1, 2) vs (1, 3) => Greater 1 / 6;
    (3, 6) vs (1, 6) => Greater 1 / 3;
    (1, 100_000_000) vs (1, 250_000_000) => Greater 3 / 500_000_000;
    (1, 250_000_000) vs (1, 300_000_000) => Greater 1 / 1_500_000_000;
    (1, 100_000_000) vs (1, 300_000_000) => Greater 1 / 150_000_000;
    (18_446_744_073_709_551_615, 1) vs (0, 1)
        => Greater 18_446_744_073_709_551_615 / 1;
    (18_446_744_073_709_551_615, 1)
        vs (18_446_744_073_709_551_615, 18_446_744_073_709_551_615)
        => Greater 18_446_744_073_709_551_614 / 1;
    (1, 18_446_744_073_709_551_615) vs (1, 18_446_744_073_709_551_614)
        => Less 1 / 340_282_366_920_938_463_408_034_375_210_639_556_610;
);

/// A zero clock rate times zero schedules, so each const comparison answers
/// `None` for it on either side. A runtime sample holds a nonzero rate in its
/// type.
const _: () = {
    assert!(static_tick_cmp::<1, 0, 1, 1>().is_none());
    assert!(static_tick_cmp::<1, 1, 1, 0>().is_none());
    assert!(static_tick_cmp::<0, 0, 0, 0>().is_none());
    assert!(static_tick_eq::<1, 0, 1, 1>().is_none());
    assert!(static_tick_eq::<1, 1, 1, 0>().is_none());
    assert!(static_tick_eq::<0, 0, 0, 0>().is_none());
};

// Figure `fig:hs-schedule-fields`: the elapsed bound is the least count of
// whole nanoseconds that covers the elapsed time. A sliver of a nanosecond
// takes that whole nanosecond, and the widest schedule keeps an exact bound.
nanoseconds!(
    (0, 1) => 0;
    (0, 18_446_744_073_709_551_615) => 0;
    (1, 1_000_000_000) => 1;
    (1, 100_000_000) => 10;
    (1, 250_000_000) => 4;
    (1, 300_000_000) => 4;
    (3, 300_000_000) => 10;
    (2, 3_000_000_000) => 1;
    (1_000_000_001, 1_000_000_000) => 1_000_000_001;
    (1, 18_446_744_073_709_551_615) => 1;
    (18_446_744_073_709_551_614, 18_446_744_073_709_551_615) => 1_000_000_000;
    (18_446_744_073_709_551_615, 18_446_744_073_709_551_615) => 1_000_000_000;
    (18_446_744_073_709_551_615, 1) => 18_446_744_073_709_551_615_000_000_000;
);

/// Plain bodies hold every property on every architecture admitting it, and
/// break every property on every architecture outside it.
///
/// A plain body computes on integers and booleans alone, with zero memory
/// accesses, zero backward edges and zero panic paths, so Figure
/// `fig:hs-admission` settles each of its cells. Each body differs from the
/// others in one shape the analysis reads: a closure in place of a function
/// item, a parameter, a `const fn`, a method call on a primitive, a shift by
/// a constant below the width, a branch-free boolean operator, a concrete
/// form of a generic body, or a call of another plain body.
const _: () = {
    #[inline(never)]
    fn void() {}

    #[inline(never)]
    fn constant() -> u32 {
        42
    }

    #[inline(never)]
    const fn answer() -> u32 {
        42
    }

    #[inline(never)]
    fn truth() -> bool {
        true
    }

    #[inline(never)]
    fn identity(value: u64) -> u64 {
        value
    }

    #[inline(never)]
    fn mix(lhs: u32, rhs: u32) -> u32 {
        lhs ^ rhs
    }

    #[inline(never)]
    fn mask(value: u8) -> u8 {
        !value & 0x0F
    }

    #[inline(never)]
    fn both(lhs: bool, rhs: bool) -> bool {
        lhs & rhs
    }

    #[inline(never)]
    fn equal(lhs: u32, rhs: u32) -> bool {
        lhs == rhs
    }

    #[inline(never)]
    fn scale(value: u32) -> u32 {
        value << 3
    }

    #[inline(never)]
    fn widen(value: u32) -> u64 {
        u64::from(value)
    }

    #[inline(never)]
    fn wrap(value: u32) -> u32 {
        value.wrapping_mul(31).wrapping_add(7)
    }

    #[inline(never)]
    fn identity_of<T>(value: T) -> T {
        value
    }

    #[inline(never)]
    fn calls() -> u32 {
        constant()
    }

    plain!(
        void,
        || {},
        |value: u32| value ^ 0x5A,
        || constant(),
        constant,
        answer,
        truth,
        identity,
        mix,
        mask,
        both,
        equal,
        scale,
        widen,
        wrap,
        identity_of::<u16>,
        calls,
    );
};

/// A compiler hint selects zero instructions, so a body holding condition
/// hints and statement hints answers the outcomes of the same body with the
/// hints removed.
///
/// The statement hint is the block of the `require_statement` example, and
/// it answers the value of its block unchanged.
const _: () = {
    #[inline(never)]
    fn void() {}

    #[inline(never)]
    fn stated() -> u32 {
        require_statement::<EBPF, arch::Ebpf, _>({
            let lhs = 19_u32;
            let rhs = 57_u32;
            lhs ^ rhs
        })
    }

    #[inline(never)]
    fn conditioned() {
        require_always::<EBPF, arch::Ebpf, _>(void);
        require_not_always::<Wasm, arch::Ebpf, _>(void);
    }

    #[inline(never)]
    fn marked() -> u32 {
        conditioned();
        stated()
    }

    plain!(stated, conditioned, marked);
};

/// A forward branch keeps every lane, and the timing of a branch follows the
/// side it takes.
///
/// An `if`, a `match` over ranges and a short-circuit `||` each lower to a
/// forward branch. Static Clock stays outside these lists: the two sides of
/// a branch hold their own cycle counts.
const _: () = {
    #[inline(never)]
    fn choose(flag: bool, lhs: u32, rhs: u32) -> u32 {
        if flag { lhs } else { rhs }
    }

    #[inline(never)]
    fn classify(value: u8) -> u8 {
        match value {
            0 => 1,
            1..=9 => 2,
            _ => 3,
        }
    }

    #[inline(never)]
    fn either(lhs: bool, rhs: bool) -> bool {
        lhs || rhs
    }

    holds!(choose, classify, either => [
        Accelerator, CUDA, DPA, EBPF, LLVMBridge, LinuxSafe, Native, P4, PTX,
        Rust, StaticMemory, StaticMemoryUpper, Verilog, Wasm, XDP,
    ]);
};

/// A backward edge with zero fixed bound takes the eBPF, Express Data Path
/// and Kernel Safe lanes away, and a clock with zero fixed bound takes Static
/// Clock away.
///
/// An endless loop, a loop over a runtime count and a recursion each hold
/// such an edge, and a body calling an endless loop holds the edge of its
/// callee. The software lanes run each loop, and a loop over locals alone
/// addresses zero memory.
const _: () = {
    #[inline(never)]
    fn spin() -> ! {
        loop {}
    }

    #[inline(never)]
    fn calls_spin() -> ! {
        spin()
    }

    #[inline(never)]
    fn count(limit: u32) -> u32 {
        let mut index = 0;
        while index < limit {
            index = index.wrapping_add(1);
        }
        index
    }

    #[inline(never)]
    fn descend(depth: u32) -> u32 {
        if depth == 0 {
            0
        } else {
            descend(depth.wrapping_sub(1))
        }
    }

    breaks!(spin, calls_spin, descend => [EBPF, LinuxSafe, StaticClock, XDP]);
    breaks!(count => [StaticClock]);
    holds!(spin, calls_spin, count => [
        Native, Rust, StaticMemory, StaticMemoryUpper, Wasm,
    ]);
};

/// The eBPF instruction set, the Linux kernel and P4 compute on integers
/// alone, so a floating-point value breaks the eBPF, Express Data Path,
/// Kernel Safe and Packet Processor lanes.
///
/// The `brightness` body is the floating-point example of the eBPF
/// diagnostics, and it holds the Accelerator lane, as a graphics body does.
/// A float in the signature alone, a float comparison, an integer widened to
/// a float, the `f32` form of a generic body and a call of a float body each
/// break the same lanes. The 64-bit float stays outside the portable
/// accelerator lane.
const _: () = {
    #[inline(never)]
    fn brightness(horizontal: f32) -> f32 {
        horizontal * horizontal
    }

    #[inline(never)]
    fn calls_brightness(horizontal: f32) -> f32 {
        brightness(horizontal)
    }

    #[inline(never)]
    fn positive(value: f32) -> bool {
        value > 0.0
    }

    #[inline(never)]
    fn ratio(value: u16) -> f32 {
        f32::from(value)
    }

    #[inline(never)]
    fn identity_of<T>(value: T) -> T {
        value
    }

    #[inline(never)]
    fn halve(value: f64) -> f64 {
        value * 0.5
    }

    breaks!(
        brightness,
        calls_brightness,
        positive,
        ratio,
        identity_of::<f32>,
        |value: f32| value + 1.0,
        halve,
        => [EBPF, LinuxSafe, P4, XDP]
    );
    holds!(
        brightness,
        calls_brightness,
        positive,
        ratio,
        identity_of::<f32>,
        |value: f32| value + 1.0,
        => [Accelerator]
    );
    holds!(
        brightness,
        calls_brightness,
        positive,
        ratio,
        identity_of::<f32>,
        |value: f32| value + 1.0,
        halve,
        => [
            CUDA, LLVMBridge, Native, PTX, Rust, StaticMemory,
            StaticMemoryUpper, Wasm,
        ]
    );
};

/// Sized Rust references provide their pointee's alignment and extent, so a
/// body reading and writing its own locals through references holds every
/// memory lane and a fixed schedule.
///
/// Integer atomics keep the Verilog lane through their `UnsafeCell` storage.
/// The WebAssembly lane admits dynamic indexing with every memory check in
/// place. An explicit byte order spells one byte swap, which the eBPF,
/// Express Data Path and Kernel Safe lanes carry, and the packet filter of
/// the XDP example holds the Express Data Path lane.
const _: () = {
    #[inline(never)]
    fn through_reference() -> u32 {
        let value = 7_u32;
        let reference = &value;
        *reference
    }

    #[inline(never)]
    fn through_place() -> u32 {
        let mut value = 7_u32;
        let place = &mut value;
        *place ^= 5;
        value
    }

    #[inline(never)]
    fn tally() -> u32 {
        let counter = AtomicU32::new(0);
        counter.fetch_add(1, atomic::Ordering::Relaxed);
        counter.load(atomic::Ordering::Relaxed)
    }

    #[inline(never)]
    fn pick(values: [u8; 4], index: usize) -> u8 {
        values[index]
    }

    #[inline(never)]
    fn ethertype(high: u8, low: u8) -> u16 {
        u16::from_be_bytes([high, low])
    }

    #[inline(never)]
    fn filter(packet: &[u8]) -> u32 {
        let Some(header) = packet.get(..14) else {
            return 1;
        };
        match u16::from_be_bytes([header[12], header[13]]) {
            0x0800 => 1,
            _ => 2,
        }
    }

    holds!(through_reference, through_place => [
        EBPF, LLVMBridge, LinuxSafe, Native, Rust, StaticClock, StaticMemory,
        StaticMemoryUpper, Verilog, Wasm, XDP,
    ]);
    holds!(tally => [Native, Rust, Verilog, Wasm]);
    holds!(pick => [Wasm]);
    holds!(ethertype => [EBPF, LinuxSafe, XDP]);
    holds!(filter => [Wasm, XDP]);
};

/// A closure environment of one `Copy` integer requires zero drops, and the
/// software lanes run the closure with that environment.
const _: () = {
    let key = 0x5A_u32;

    holds!(move |value: u32| value ^ key => [Native, Rust, Wasm]);
};

// Every compiler certificate of a property and an architecture carries that
// exact pair.
every_property!(certified());

// Every static-clock certificate carries Static Clock on its architecture.
admission!(clocked () StaticClock);

/// The capability bit Figure `fig:hs-properties` pairs with each property.
trait Lane: Property {
    /// The one capability bit of the property.
    const LANE: u32;
}

/// Figure `fig:hs-admission` read by row: the capability bits each row of
/// Figure `fig:ds-ra` admits.
///
/// The gate array admits Static Clock beside its two other static
/// properties, as the guest code at the top of this module requires.
const fn admits(row: ir::Architecture) -> u32 {
    let statics = always::STATIC_CLOCK
        | always::STATIC_MEMORY
        | always::STATIC_MEMORY_UPPER;
    match row {
        ir::Architecture::Host | ir::Architecture::Polyasm => {
            ALWAYS_CAPABILITY_MASK
        }
        ir::Architecture::Aarch64
        | ir::Architecture::Riscv64
        | ir::Architecture::X86_64 => {
            always::NATIVE | always::RUST | always::WASM | statics
        }
        ir::Architecture::Cxl => {
            always::STATIC_MEMORY | always::STATIC_MEMORY_UPPER | always::WASM
        }
        ir::Architecture::Dpu
        | ir::Architecture::Gpu
        | ir::Architecture::Npu => always::ACCELERATOR | statics,
        ir::Architecture::Ebpf => always::EBPF | always::LINUX_SAFE | statics,
        ir::Architecture::Fpga => always::VERILOG | statics,
        ir::Architecture::Wasm32 => always::WASM | statics,
        ir::Architecture::Xdp => always::LINUX_SAFE | always::XDP | statics,
        ir::Architecture::XilinxZynq7000At100Mhz
        | ir::Architecture::XilinxAlveoU250At250Mhz
        | ir::Architecture::IntelAgilexAt300Mhz => always::VERILOG | statics,
    }
}

/// The one bit a row takes in a set of rows, at the bit of its value.
const fn row(architecture: ir::Architecture) -> u32 {
    1 << architecture.to_requested_byte()
}

/// The set of every row of Figure `fig:ds-ra`.
const fn every_row() -> u32 {
    let rows = ir::Architecture::DECLARED;
    let mut every = 0;
    let mut index = 0;
    while index < rows.len() {
        every |= row(rows[index]);
        index += 1;
    }
    every
}

/// Whether two strings hold the same bytes, read during const evaluation.
const fn same(lhs: &str, rhs: &str) -> bool {
    let (lhs, rhs) = (lhs.as_bytes(), rhs.as_bytes());
    if lhs.len() != rhs.len() {
        return false;
    }
    let mut index = 0;
    while index < lhs.len() {
        if lhs[index] != rhs[index] {
            return false;
        }
        index += 1;
    }
    true
}

/// Whether `text` opens with the bytes of `prefix`.
const fn prefixed(text: &str, prefix: &str) -> bool {
    let (text, prefix) = (text.as_bytes(), prefix.as_bytes());
    if text.len() < prefix.len() {
        return false;
    }
    let mut index = 0;
    while index < prefix.len() {
        if text[index] != prefix[index] {
            return false;
        }
        index += 1;
    }
    true
}

/// The schedule of `cycles` on a clock of `clock_hz` hertz.
const fn schedule(cycles: u64, clock_hz: u64) -> ClockSchedule {
    ClockSchedule {
        clock_hz: NonZeroU64::new(clock_hz).unwrap(),
        cycles,
    }
}

/// The runtime observation of `ticks` on a clock of `clock_hz` hertz.
const fn sample(ticks: u64, clock_hz: u64) -> TickSample {
    TickSample {
        clock_hz: NonZeroU64::new(clock_hz).unwrap(),
        ticks,
    }
}

/// Answers once `Certified` carries the compiler certificate of `P` on
/// `Arch`.
const fn carries<P, Arch, Certified>()
where
    P: Property,
    Arch: Architecture,
    Certified: CompilerCertificate<P, Arch>,
{
}

/// Spells the request of `P` on `Arch` in its two bytes and in the value of
/// its hint record, and reads both back.
const fn encodes<P: Property, Arch: Architecture>() {
    let bytes = Request::onto(P::REQUEST, Arch::REQUEST).to_requested_bytes();
    assert!(bytes[0] == P::REQUEST.to_requested_byte());
    assert!(bytes[1] == Arch::REQUEST.to_requested_byte());
    let request = Request::from_requested_bytes(bytes).unwrap();
    assert!(!request.is_none());
    assert!(request.property().bits() == P::REQUEST.bits());
    assert!(matches!(
        request.architecture(),
        Some(row) if row.to_requested_byte() == bytes[1]
    ));
    let value = OFFLOAD_CALL_HINT_TAG | u64::from(u16::from_le_bytes(bytes));
    assert!(value & !0xFFFF == OFFLOAD_CALL_HINT_TAG);
    assert!(matches!(
        value.to_le_bytes(),
        [property, architecture, ..]
            if property == bytes[0] && architecture == bytes[1]
    ));
}

/// Writes the lane of each property and holds each row of Figure
/// `fig:hs-properties` against the request the property spells.
///
/// The sixteen lanes fill the sixteen capability bits, one bit each, and the
/// request bits of the properties leave Bounded Loops and Uniform Branch to
/// the walk of a record.
#[rustc_macro_transparency = "semiopaque"]
macro lanes($(
    $property:ident: request [$($request:literal)?],
        capability $capability:literal = $lane:ident;
)+) {
    $(
        impl Lane for $property {
            const LANE: u32 = 1 << $capability;
        }

        const _: () = {
            assert!(
                <$property as Property>::REQUEST.bits()
                    == 0 $(| 1 << $request)?
            );
            assert!(<$property as Lane>::LANE == always::$lane);
            assert!(<$property as Property>::APPROXIMATE_DOT.is_none());
        };
    )+

    const _: () = {
        assert!([$(stringify!($property)),+].len() == always::NAMED);
        assert!(0 $(| <$property as Lane>::LANE)+ == ALWAYS_CAPABILITY_MASK);
        assert!(
            0 $($(| 1 << $request)?)+
                == Attributes::DECLARED
                    .without(Attributes::BOUNDED_LOOPS)
                    .without(Attributes::UNIFORM_BRANCH)
                    .bits()
        );
    };
}

/// Holds each architecture type to its row of Figure `fig:ds-ra`, both ways.
#[rustc_macro_transparency = "semiopaque"]
macro rows($($name:ident = $value:literal),+ $(,)?) {
    $(
        const _: () = {
            let row = <arch::$name as Architecture>::REQUEST;
            assert!(row.to_requested_byte() == $value);
            assert!(matches!(
                ir::Architecture::from_requested_byte($value),
                Some(ir::Architecture::$name)
            ));
            assert!(
                ir::Architecture::DECLARED[$value - 1].to_requested_byte()
                    == $value
            );
            assert!(prefixed(row.diagnostic_item(), "polyasm_arch_"));
        };
    )+

    const _: () = {
        assert!([$($value),+].len() == ir::Architecture::DECLARED.len());
    };
}

/// Holds each registered board type to its board record.
///
/// The board record binds the clock, the timing table, the atomic unit and
/// both names of one board. Each instruction class costs one cycle or more,
/// so every instruction of a schedule adds to its elapsed time, and a board
/// callable carries Static Clock on its board for every cycle count.
#[rustc_macro_transparency = "semiopaque"]
macro boards($(
    $name:ident, $constant:ident => {
        diagnostic_item: $diagnostic:literal,
        target: $target:literal,
        clock_hz: $clock_hz:literal,
        atomic: $atomic:ident,
        cycles: $cycles:expr
    }
),+ $(,)?) {
    $(
        const _: () = {
            let board = <arch::$name as StaticClockArchitecture>::BOARD;
            let cycles: [u16; INSTRUCTION_CLASS_COUNT] = $cycles;
            assert!(
                <arch::$name as StaticClockArchitecture>::CLOCK_HZ == $clock_hz
            );
            assert!(board.clock_hz() == $clock_hz);
            assert!(board.clock_hz() == board::$constant.clock_hz());
            assert!(same(board.diagnostic_item(), $diagnostic));
            assert!(same(board.target(), $target));
            assert!(same(arch::$name::TARGET, $target));
            assert!(same(ir::Architecture::$name.diagnostic_item(), $diagnostic));
            assert!(matches!(
                <arch::$name as Architecture>::REQUEST,
                ir::Architecture::$name
            ));
            assert!(matches!(board.atomic(), AtomicImplementation::$atomic));
            assert!(board.cycles(InstructionClass::Constant) == cycles[0]);
            assert!(board.cycles(InstructionClass::Integer) == cycles[1]);
            assert!(board.cycles(InstructionClass::Float) == cycles[2]);
            assert!(board.cycles(InstructionClass::Compare) == cycles[3]);
            assert!(board.cycles(InstructionClass::Memory) == cycles[4]);
            assert!(board.cycles(InstructionClass::Atomic) == cycles[5]);
            assert!(board.cycles(InstructionClass::Control) == cycles[6]);
            assert!(board.cycles(InstructionClass::Call) == cycles[7]);
            let table = board.cycles_table();
            let mut class = 0;
            while class < INSTRUCTION_CLASS_COUNT {
                assert!(table[class] == cycles[class]);
                assert!(table[class] >= 1);
                class += 1;
            }
        };

        const _: () = carries::<
            StaticClock,
            arch::$name,
            StaticCallable<fn(), arch::$name, 0>,
        >();
        const _: () = carries::<
            StaticClock,
            arch::$name,
            StaticCallable<fn(), arch::$name, 1>,
        >();
        const _: () = carries::<
            StaticClock,
            arch::$name,
            StaticCallable<fn(), arch::$name, { u64::MAX }>,
        >();
    )+
}

/// Holds each Dot Product Budget property to its exponent and to the
/// Accelerator request bit.
#[rustc_macro_transparency = "semiopaque"]
macro budgets($($exponent:literal),+ $(,)?) {
    $(
        const _: () = {
            let budget =
                <ApproximateDot<$exponent> as Property>::APPROXIMATE_DOT
                    .unwrap();
            assert!(budget.gamma_exponent() == $exponent);
            assert!(matches!(budget.accumulator(), ScalarType::F32));
            assert!(
                <ApproximateDot<$exponent, Fp32> as Property>::REQUEST.bits()
                    == Attributes::ACCELERATOR.bits()
            );
        };
    )+
}

/// Holds each pair of schedules to its ordering and to its reduced
/// difference, through every comparison that reads a schedule.
///
/// The swapped pair answers the reverse ordering and the same difference,
/// and each difference stands in lowest terms.
#[rustc_macro_transparency = "semiopaque"]
macro schedules($(
    ($lhs_cycles:literal, $lhs_clock:literal)
        vs ($rhs_cycles:literal, $rhs_clock:literal)
        => $ordering:ident $numerator:literal / $denominator:literal;
)+) {
    $(
        const _: () = {
            let lhs = schedule($lhs_cycles, $lhs_clock);
            let rhs = schedule($rhs_cycles, $rhs_clock);
            let (ordering, delta) = compare_schedules(lhs, rhs).unwrap();
            let (reverse, mirror) = compare_schedules(rhs, lhs).unwrap();
            assert!(matches!(ordering, Ordering::$ordering));
            assert!(reverse.is_eq() == ordering.is_eq());
            assert!(reverse.is_lt() == ordering.is_gt());
            assert!(delta.numerator() == $numerator);
            assert!(delta.denominator() == $denominator);
            assert!(mirror.numerator() == $numerator);
            assert!(mirror.denominator() == $denominator);
            assert!(delta.is_zero() == ordering.is_eq());
            assert!(
                greatest_common_divisor(delta.numerator(), delta.denominator())
                    == 1
            );
            assert!(matches!(
                static_tick_cmp::<
                    $lhs_cycles,
                    $lhs_clock,
                    $rhs_cycles,
                    $rhs_clock,
                >(),
                Some(Ordering::$ordering)
            ));
            assert!(matches!(
                static_tick_eq::<
                    $lhs_cycles,
                    $lhs_clock,
                    $rhs_cycles,
                    $rhs_clock,
                >(),
                Some(equal) if equal == ordering.is_eq()
            ));
            let pair = TickPair {
                lhs: sample($lhs_cycles, $lhs_clock),
                rhs: sample($rhs_cycles, $rhs_clock),
            };
            assert!(matches!(
                runtime_tick_cmp(pair),
                Some(Ordering::$ordering)
            ));
            assert!(matches!(
                runtime_tick_eq(pair),
                Some(equal) if equal == ordering.is_eq()
            ));
        };
    )+
}

/// Holds each schedule to its elapsed bound: the bound covers the elapsed
/// time, and one nanosecond less falls short of it.
#[rustc_macro_transparency = "semiopaque"]
macro nanoseconds($(
    ($cycles:literal, $clock:literal) => $nanoseconds:literal;
)+) {
    $(
        const _: () = {
            let schedule = schedule($cycles, $clock);
            let bound = schedule.nanoseconds_ceil().unwrap();
            let exact = u128::from(schedule.cycles) * NANOSECONDS_PER_SECOND;
            let clock = u128::from(schedule.clock_hz.get());
            assert!(bound == $nanoseconds);
            assert!(bound * clock >= exact);
            assert!(bound == 0 || (bound - 1) * clock < exact);
        };
    )+
}

/// Figure `fig:hs-admission` read by property: the architectures admitting
/// the property, the architectures outside it, and the architectures this
/// module leaves aside.
///
/// Each arm answers its property to `$callback` with the three lists.
/// `arch::Current` joins each admitted list, since the PolyASM Machine admits
/// every property. The gate array admits Static Clock, as the guest code at
/// the top of this module requires, and the Compute Express Link row stays
/// aside for Static Clock.
#[rustc_macro_transparency = "semiopaque"]
macro admission {
    ($callback:ident $argument:tt Accelerator) => {
        $callback!($argument Accelerator, [
            arch::Dpu, arch::Gpu, arch::Host, arch::Npu, arch::Polyasm,
            arch::Current,
        ], [
            arch::Aarch64, arch::Cxl, arch::Ebpf, arch::Fpga, arch::Riscv64,
            arch::Wasm32, arch::X86_64, arch::Xdp,
            arch::XilinxZynq7000At100Mhz, arch::XilinxAlveoU250At250Mhz,
            arch::IntelAgilexAt300Mhz,
        ], []);
    },
    ($callback:ident $argument:tt CUDA) => {
        admission!(@machine $callback $argument CUDA);
    },
    ($callback:ident $argument:tt DPA) => {
        admission!(@machine $callback $argument DPA);
    },
    ($callback:ident $argument:tt EBPF) => {
        $callback!($argument EBPF, [
            arch::Ebpf, arch::Host, arch::Polyasm, arch::Current,
        ], [
            arch::Aarch64, arch::Cxl, arch::Dpu, arch::Fpga, arch::Gpu,
            arch::Npu, arch::Riscv64, arch::Wasm32, arch::X86_64, arch::Xdp,
            arch::XilinxZynq7000At100Mhz, arch::XilinxAlveoU250At250Mhz,
            arch::IntelAgilexAt300Mhz,
        ], []);
    },
    ($callback:ident $argument:tt LLVMBridge) => {
        admission!(@machine $callback $argument LLVMBridge);
    },
    ($callback:ident $argument:tt LinuxSafe) => {
        $callback!($argument LinuxSafe, [
            arch::Ebpf, arch::Host, arch::Polyasm, arch::Xdp, arch::Current,
        ], [
            arch::Aarch64, arch::Cxl, arch::Dpu, arch::Fpga, arch::Gpu,
            arch::Npu, arch::Riscv64, arch::Wasm32, arch::X86_64,
            arch::XilinxZynq7000At100Mhz, arch::XilinxAlveoU250At250Mhz,
            arch::IntelAgilexAt300Mhz,
        ], []);
    },
    ($callback:ident $argument:tt Native) => {
        admission!(@processor $callback $argument Native);
    },
    ($callback:ident $argument:tt P4) => {
        admission!(@machine $callback $argument P4);
    },
    ($callback:ident $argument:tt PTX) => {
        admission!(@machine $callback $argument PTX);
    },
    ($callback:ident $argument:tt Rust) => {
        admission!(@processor $callback $argument Rust);
    },
    ($callback:ident $argument:tt StaticClock) => {
        $callback!($argument StaticClock, [
            arch::Aarch64, arch::Dpu, arch::Ebpf, arch::Fpga, arch::Gpu,
            arch::Host, arch::Npu, arch::Polyasm, arch::Riscv64, arch::Wasm32,
            arch::X86_64, arch::Xdp, arch::XilinxZynq7000At100Mhz,
            arch::XilinxAlveoU250At250Mhz, arch::IntelAgilexAt300Mhz,
            arch::Current,
        ], [], [arch::Cxl]);
    },
    ($callback:ident $argument:tt StaticMemory) => {
        admission!(@everywhere $callback $argument StaticMemory);
    },
    ($callback:ident $argument:tt StaticMemoryUpper) => {
        admission!(@everywhere $callback $argument StaticMemoryUpper);
    },
    ($callback:ident $argument:tt Verilog) => {
        $callback!($argument Verilog, [
            arch::Fpga, arch::Host, arch::Polyasm,
            arch::XilinxZynq7000At100Mhz, arch::XilinxAlveoU250At250Mhz,
            arch::IntelAgilexAt300Mhz, arch::Current,
        ], [
            arch::Aarch64, arch::Cxl, arch::Dpu, arch::Ebpf, arch::Gpu,
            arch::Npu, arch::Riscv64, arch::Wasm32, arch::X86_64, arch::Xdp,
        ], []);
    },
    ($callback:ident $argument:tt Wasm) => {
        $callback!($argument Wasm, [
            arch::Aarch64, arch::Cxl, arch::Host, arch::Polyasm, arch::Riscv64,
            arch::Wasm32, arch::X86_64, arch::Current,
        ], [
            arch::Dpu, arch::Ebpf, arch::Fpga, arch::Gpu, arch::Npu, arch::Xdp,
            arch::XilinxZynq7000At100Mhz, arch::XilinxAlveoU250At250Mhz,
            arch::IntelAgilexAt300Mhz,
        ], []);
    },
    ($callback:ident $argument:tt XDP) => {
        $callback!($argument XDP, [
            arch::Host, arch::Polyasm, arch::Xdp, arch::Current,
        ], [
            arch::Aarch64, arch::Cxl, arch::Dpu, arch::Ebpf, arch::Fpga,
            arch::Gpu, arch::Npu, arch::Riscv64, arch::Wasm32, arch::X86_64,
            arch::XilinxZynq7000At100Mhz, arch::XilinxAlveoU250At250Mhz,
            arch::IntelAgilexAt300Mhz,
        ], []);
    },
    (@machine $callback:ident $argument:tt $property:ident) => {
        $callback!($argument $property, [
            arch::Host, arch::Polyasm, arch::Current,
        ], [
            arch::Aarch64, arch::Cxl, arch::Dpu, arch::Ebpf, arch::Fpga,
            arch::Gpu, arch::Npu, arch::Riscv64, arch::Wasm32, arch::X86_64,
            arch::Xdp, arch::XilinxZynq7000At100Mhz,
            arch::XilinxAlveoU250At250Mhz, arch::IntelAgilexAt300Mhz,
        ], []);
    },
    (@processor $callback:ident $argument:tt $property:ident) => {
        $callback!($argument $property, [
            arch::Aarch64, arch::Host, arch::Polyasm, arch::Riscv64,
            arch::X86_64, arch::Current,
        ], [
            arch::Cxl, arch::Dpu, arch::Ebpf, arch::Fpga, arch::Gpu, arch::Npu,
            arch::Wasm32, arch::Xdp, arch::XilinxZynq7000At100Mhz,
            arch::XilinxAlveoU250At250Mhz, arch::IntelAgilexAt300Mhz,
        ], []);
    },
    (@everywhere $callback:ident $argument:tt $property:ident) => {
        $callback!($argument $property, [
            arch::Aarch64, arch::Cxl, arch::Dpu, arch::Ebpf, arch::Fpga,
            arch::Gpu, arch::Host, arch::Npu, arch::Polyasm, arch::Riscv64,
            arch::Wasm32, arch::X86_64, arch::Xdp,
            arch::XilinxZynq7000At100Mhz, arch::XilinxAlveoU250At250Mhz,
            arch::IntelAgilexAt300Mhz, arch::Current,
        ], [], []);
    },
}

/// Answers each listed property to `$callback` through [`admission`].
#[rustc_macro_transparency = "semiopaque"]
macro each($callback:ident $argument:tt [$($property:ident),+ $(,)?]) {
    $(admission!($callback $argument $property);)+
}

/// Answers every property of Figure `fig:hs-properties` to `$callback`.
#[rustc_macro_transparency = "semiopaque"]
macro every_property($callback:ident $argument:tt) {
    each!($callback $argument [
        Accelerator, CUDA, DPA, EBPF, LLVMBridge, LinuxSafe, Native, P4, PTX,
        Rust, StaticClock, StaticMemory, StaticMemoryUpper, Verilog, Wasm, XDP,
    ]);
}

/// Requires each listed property of each body in the holding sense on every
/// architecture admitting it, and in the contrary sense everywhere else.
#[rustc_macro_transparency = "semiopaque"]
macro holds($($body:expr),+ $(,)? => $properties:tt) {
    $(each!(holding ($body) $properties);)+
}

/// Requires each listed property of each body in the contrary sense on every
/// architecture.
#[rustc_macro_transparency = "semiopaque"]
macro breaks($($body:expr),+ $(,)? => $properties:tt) {
    $(each!(contrary ($body) $properties);)+
}

/// Requires every property of each plain body in the holding sense on every
/// architecture admitting it, and in the contrary sense everywhere else.
#[rustc_macro_transparency = "semiopaque"]
macro plain($($body:expr),+ $(,)?) {
    $(every_property!(holding ($body));)+
}

/// The holding sense of one property column: `Always` on every admitted
/// architecture, and `NotAlways` on every architecture outside it.
#[rustc_macro_transparency = "semiopaque"]
macro holding(
    ($body:expr) $property:ident,
    [$($admitted:ty),* $(,)?],
    [$($outside:ty),* $(,)?],
    [$($aside:ty),* $(,)?]
) {
    $(require_always::<$property, $admitted, _>($body);)*
    $(require_not_always::<$property, $outside, _>($body);)*
}

/// The contrary sense of one property column: `NotAlways` on every
/// architecture the column settles.
#[rustc_macro_transparency = "semiopaque"]
macro contrary(
    ($body:expr) $property:ident,
    [$($admitted:ty),* $(,)?],
    [$($outside:ty),* $(,)?],
    [$($aside:ty),* $(,)?]
) {
    $(require_not_always::<$property, $admitted, _>($body);)*
    $(require_not_always::<$property, $outside, _>($body);)*
}

/// Holds one property column against the rows of [`admits`]: each admitted
/// row carries the lane of the property, each other row leaves it out, and
/// the three lists cover every row once.
#[rustc_macro_transparency = "semiopaque"]
macro cells(
    () $property:ident,
    [$($admitted:ty),* $(,)?],
    [$($outside:ty),* $(,)?],
    [$($aside:ty),* $(,)?]
) {
    const _: () = {
        let lane = <$property as Lane>::LANE;
        let admitted = 0_u32 $(| row(<$admitted as Architecture>::REQUEST))*;
        let outside = 0_u32 $(| row(<$outside as Architecture>::REQUEST))*;
        let aside = 0_u32 $(| row(<$aside as Architecture>::REQUEST))*;
        $(assert!(
            admits(<$admitted as Architecture>::REQUEST) & lane != 0
        );)*
        $(assert!(
            admits(<$outside as Architecture>::REQUEST) & lane == 0
        );)*
        $(assert!(admits(<$aside as Architecture>::REQUEST) & lane == 0);)*
        assert!(admitted & outside == 0);
        assert!((admitted | outside) & aside == 0);
        assert!(admitted | outside | aside == every_row());
    };
}

/// Holds `Certificate<P, Arch>` to the compiler certificate of `P` on every
/// architecture.
#[rustc_macro_transparency = "semiopaque"]
macro certified(
    () $property:ident,
    [$($admitted:ty),* $(,)?],
    [$($outside:ty),* $(,)?],
    [$($aside:ty),* $(,)?]
) {
    $(const _: () =
        carries::<$property, $admitted, Certificate<$property, $admitted>>();)*
    $(const _: () =
        carries::<$property, $outside, Certificate<$property, $outside>>();)*
    $(const _: () =
        carries::<$property, $aside, Certificate<$property, $aside>>();)*
}

/// Holds `StaticClockCertificate<Arch>` to the compiler certificate of
/// Static Clock on every architecture.
#[rustc_macro_transparency = "semiopaque"]
macro clocked(
    () StaticClock,
    [$($admitted:ty),* $(,)?],
    [$($outside:ty),* $(,)?],
    [$($aside:ty),* $(,)?]
) {
    $(const _: () = carries::<
        StaticClock,
        $admitted,
        StaticClockCertificate<$admitted>,
    >();)*
    $(const _: () = carries::<
        StaticClock,
        $outside,
        StaticClockCertificate<$outside>,
    >();)*
    $(const _: () = carries::<
        StaticClock,
        $aside,
        StaticClockCertificate<$aside>,
    >();)*
}

/// Spells the request of one property on every architecture through
/// [`encodes`].
#[rustc_macro_transparency = "semiopaque"]
macro encoded(
    () $property:ident,
    [$($admitted:ty),* $(,)?],
    [$($outside:ty),* $(,)?],
    [$($aside:ty),* $(,)?]
) {
    $(const _: () = encodes::<$property, $admitted>();)*
    $(const _: () = encodes::<$property, $outside>();)*
    $(const _: () = encodes::<$property, $aside>();)*
}
