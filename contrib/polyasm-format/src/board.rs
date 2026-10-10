//! Immutable FPGA board ABI shared by language and compiler layers.

pub use crate::consts::{INSTRUCTION_CLASS_COUNT, board::*};

/// A deterministic instruction class used by static board schedules.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum InstructionClass {
    Constant = 0,
    Integer = 1,
    Float = 2,
    Compare = 3,
    Memory = 4,
    Atomic = 5,
    Control = 6,
    Call = 7,
}

/// A synthesizable atomic implementation guaranteed by an FPGA board.
///
/// LANG rule 12 makes the atomic unit part of the board target, so each
/// registered board names the exact primitive its own vendor toolchain
/// infers; each board holds a primitive of its own.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AtomicImplementation {
    /// A single-clock, single-port serialized read-modify-write unit.
    Serialized,
    /// A serialized unit under the Vivado `ram_style = "block"` attribute.
    InferredDualPort,
    /// A serialized unit under the Quartus `ramstyle = "M20K"` attribute.
    InferredM20k,
}

/// One immutable FPGA board target ABI.
///
/// Declared by writing the literal, so the target and the diagnostic item
/// stay in their named fields and every board resolves under its own name
/// from both [`from_target`] and [`from_diagnostic_item`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FpgaBoard {
    pub(crate) atomic: AtomicImplementation,
    pub(crate) clock_hz: u64,
    pub(crate) cycles: [u16; INSTRUCTION_CLASS_COUNT],
    pub(crate) diagnostic_item: &'static str,
    pub(crate) target: &'static str,
}

impl FpgaBoard {
    /// Returns the mandatory atomic implementation.
    #[inline]
    pub const fn atomic(&self) -> AtomicImplementation {
        self.atomic
    }

    /// Returns the immutable board clock rate.
    #[inline]
    pub const fn clock_hz(&self) -> u64 {
        self.clock_hz
    }

    /// Returns the cycle count for one instruction class.
    ///
    /// The table is destructured rather than indexed, so the arity of
    /// [`InstructionClass`] and the width of the table are checked against
    /// each other by the compiler instead of by a bound check at run time.
    #[inline]
    pub const fn cycles(&self, class: InstructionClass) -> u16 {
        let [
            constant,
            integer,
            float,
            compare,
            memory,
            atomic,
            control,
            call,
        ] = self.cycles;
        match class {
            InstructionClass::Constant => constant,
            InstructionClass::Integer => integer,
            InstructionClass::Float => float,
            InstructionClass::Compare => compare,
            InstructionClass::Memory => memory,
            InstructionClass::Atomic => atomic,
            InstructionClass::Control => control,
            InstructionClass::Call => call,
        }
    }

    /// Returns the complete timing table in stable instruction-class order.
    #[inline]
    pub const fn cycles_table(&self) -> [u16; INSTRUCTION_CLASS_COUNT] {
        self.cycles
    }

    /// Returns the rustc diagnostic item identifying the public board type.
    #[inline]
    pub const fn diagnostic_item(&self) -> &'static str {
        self.diagnostic_item
    }

    /// Returns the stable Verilog target name.
    #[inline]
    pub const fn target(&self) -> &'static str {
        self.target
    }
}

/// Invokes a macro with every immutable FPGA board ABI record.
///
/// The callback receives the public architecture type, ABI constant,
/// diagnostic item, target name, clock, atomic implementation, and timing
/// table. Attributes requiring string literals therefore consume the same
/// source of truth as runtime lookups.
#[rustc_macro_transparency = "semiopaque"]
pub macro polyasm_for_each_fpga_board {
    ($callback:ident) => {
        $callback! {
            XilinxZynq7000At100Mhz, XILINX_ZYNQ_7000_AT_100_MHZ => {
                diagnostic_item: "polyasm_arch_xilinx_zynq_7000_100mhz",
                target: "xilinx-zynq-7000-100mhz",
                clock_hz: 100_000_000,
                atomic: Serialized,
                cycles: [1, 1, 5, 1, 2, 4, 1, 3]
            },
            XilinxAlveoU250At250Mhz, XILINX_ALVEO_U250_AT_250_MHZ => {
                diagnostic_item: "polyasm_arch_xilinx_alveo_u250_250mhz",
                target: "xilinx-alveo-u250-250mhz",
                clock_hz: 250_000_000,
                atomic: InferredDualPort,
                cycles: [1, 1, 6, 1, 2, 3, 1, 3]
            },
            IntelAgilexAt300Mhz, INTEL_AGILEX_AT_300_MHZ => {
                diagnostic_item: "polyasm_arch_intel_agilex_300mhz",
                target: "intel-agilex-300mhz",
                clock_hz: 300_000_000,
                atomic: InferredM20k,
                cycles: [1, 1, 7, 1, 3, 3, 1, 4]
            }
        }
    },
}

/// Resolves one public architecture diagnostic item to its board ABI.
#[inline]
pub fn from_diagnostic_item(name: &str) -> Option<&'static FpgaBoard> {
    FPGA_BOARDS
        .iter()
        .find(|board| board.diagnostic_item() == name)
}

/// Resolves one stable target name to its board ABI.
#[inline]
pub fn from_target(name: &str) -> Option<&'static FpgaBoard> {
    FPGA_BOARDS.iter().find(|board| board.target() == name)
}
