//! Immutable FPGA board ABI shared by language and compiler layers.

pub use crate::consts::INSTRUCTION_CLASS_COUNT;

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
/// infers; no two boards share one.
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
/// Declared by writing the literal. The constructor that stood here took the
/// target and the diagnostic item as two adjacent `&'static str` parameters,
/// which is a signature that accepts them in each other's places without a
/// word said: a board declared the wrong way round resolves under the wrong
/// name from both [`from_target`] and [`from_diagnostic_item`], and every
/// board in the table is well formed either way.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FpgaBoard {
    atomic: AtomicImplementation,
    clock_hz: u64,
    cycles: [u16; INSTRUCTION_CLASS_COUNT],
    diagnostic_item: &'static str,
    target: &'static str,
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
    /// each other by the compiler instead of by a bound test that could fail.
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
#[macro_export]
macro_rules! polyasm_for_each_fpga_board {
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
    };
}

macro_rules! define_boards {
    ($(
        $architecture:ident, $constant:ident => {
            diagnostic_item: $diagnostic_item:literal,
            target: $target:literal,
            clock_hz: $clock_hz:literal,
            atomic: $atomic:ident,
            cycles: $cycles:expr
        }
    ),+ $(,)?) => {
        $(
            #[doc = concat!("Immutable board ABI for `", $target, "`.")]
            pub const $constant: FpgaBoard = FpgaBoard {
                atomic: AtomicImplementation::$atomic,
                clock_hz: $clock_hz,
                cycles: $cycles,
                diagnostic_item: $diagnostic_item,
                target: $target,
            };
        )+

        /// Every registered FPGA board in stable target order.
        pub const FPGA_BOARDS: &[FpgaBoard] = &[$($constant),+];

        /// Stable FPGA target names accepted by compiler and runtime layers.
        pub const FPGA_TARGET_NAMES: &[&str] = &[$($target),+];
    };
}

crate::polyasm_for_each_fpga_board!(define_boards);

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_board_has_a_unique_complete_immutable_profile() {
        for (index, board) in FPGA_BOARDS.iter().enumerate() {
            assert_eq!(from_target(board.target()), Some(board));
            assert_eq!(
                from_diagnostic_item(board.diagnostic_item()),
                Some(board)
            );
            assert!(board.clock_hz() != 0);
            assert!(board.cycles_table().into_iter().all(|cycles| cycles != 0));
            assert!(FPGA_BOARDS[..index].iter().all(|other| {
                other.target() != board.target()
                    && other.diagnostic_item() != board.diagnostic_item()
                    && other.cycles_table() != board.cycles_table()
                    && other.atomic() != board.atomic()
            }));
        }
        assert_eq!(FPGA_BOARDS.len(), FPGA_TARGET_NAMES.len());
        assert!(from_target("generic-fpga").is_none());
        assert!(from_diagnostic_item("polyasm_arch_fpga").is_none());
    }

    #[test]
    fn canonical_cycle_tables_do_not_drift() {
        assert_eq!(
            XILINX_ZYNQ_7000_AT_100_MHZ.cycles_table(),
            [1, 1, 5, 1, 2, 4, 1, 3]
        );
        assert_eq!(
            XILINX_ALVEO_U250_AT_250_MHZ.cycles_table(),
            [1, 1, 6, 1, 2, 3, 1, 3]
        );
        assert_eq!(
            INTEL_AGILEX_AT_300_MHZ.cycles_table(),
            [1, 1, 7, 1, 3, 3, 1, 4]
        );
        assert_eq!(
            XILINX_ZYNQ_7000_AT_100_MHZ.atomic(),
            AtomicImplementation::Serialized
        );
        assert_eq!(
            XILINX_ALVEO_U250_AT_250_MHZ.atomic(),
            AtomicImplementation::InferredDualPort
        );
        assert_eq!(
            INTEL_AGILEX_AT_300_MHZ.atomic(),
            AtomicImplementation::InferredM20k
        );
    }
}
