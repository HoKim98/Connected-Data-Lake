//! Selection carries format operands and reconstructs named rows.
//! Every selected row is emitted through the machine's typed Emitter dispatch.

use polyasm_format::{
    SCHEMA_SLOTS, bank::Bank, executable::Opcode, operands::OpCode,
    register::Register, transfer::branches,
};
use polytime_core::Result;
use wasm_direct_core::{
    error::bail,
    primitive::{Primitive, ShortPrimitive},
};

use crate::float;

/// One instruction this machine has decided to write.
///
/// `Default` is required of every [`::polytime_core::machine::Machine::Emit`]
/// because the caller has to create the buffer it lends before anything is
/// selected into it. The default value is that empty buffer slot rather than
/// an instruction: every element up to the length `select` answers is written
/// before it is read.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct Selected {
    /// The operation this instruction performs, as the opcode tag it came
    /// from.
    ///
    /// The tag rather than a decoded enum, so this crate owns zero second
    /// spellings of the instruction set: an opcode added to `polyasm-format`
    /// needs no change here.
    pub operation: u32,

    /// The guest registers the step's schema named, in schema order.
    ///
    /// As wide as [`SCHEMA_SLOTS`], so a schema naming six is carried
    /// whole. A schema naming fewer leaves the rest zero, and the opcode's
    /// own banks say which of them are live.
    pub registers: [Register; SCHEMA_SLOTS],

    /// An invocation-private slot identity, distinct from arithmetic operands.
    pub spill_slot: Option<::polyasm_format::spill::Slot>,

    /// The signed immediate the step's schema named.
    pub immediate: i64,

    /// The unsigned immediate the step's schema named.
    pub auxiliary: u32,

    /// The step index a transfer reaches, absent where this is no transfer.
    ///
    /// An index into the selection rather than a byte offset, because the text
    /// this machine writes names its landings and the assembler measures
    /// them. A landing is written for exactly the indices some transfer
    /// names, which is what keeps the label set and the transfers in step.
    pub target: Option<u32>,

    /// The record a direct call enters, absent for every other row.
    pub callee: Option<u32>,

    /// The program counter the guest's own image gave the step.
    ///
    /// Carried so an error names where in the guest's own body it
    /// happened rather than in this machine's numbering.
    pub pc: u32,
}

impl Default for Selected {
    fn default() -> Self {
        Self {
            operation: 0,
            registers: [Register::R0; SCHEMA_SLOTS],
            spill_slot: None,
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        }
    }
}

/// Places one named operand into this GPU's flat selection.
#[rustc_macro_transparency = "semiopaque"]
pub(crate) macro carried {
    ($selected:ident, $value:expr, (spill_slot)) => {
        $selected.spill_slot = Some($value);
    },
    ($selected:ident, $value:expr, (register $slot:literal)) => {
        $selected.registers[$slot] = $value.register;
    },
    ($selected:ident, $value:expr, (signed)) => {
        $selected.immediate = i64::from($value);
    },
    ($selected:ident, $value:expr, (unsigned)) => {
        $selected.auxiliary = u32::from($value);
    },
    ($selected:ident, $value:expr, (wide)) => {
        let _ = $value;
    },
    ($selected:ident, $value:expr, (step)) => {
        $selected.immediate = i64::from($value);
    },
    ($selected:ident, $value:expr, (extent)) => {
        $selected.immediate =
            i64::from($value.map(::core::num::NonZeroU32::get).unwrap_or(0));
    },
    ($selected:ident, $value:expr, (target)) => {
        $selected.target = Some($value);
    },
    ($selected:ident, $value:expr, (record)) => {
        $selected.callee = Some($value);
    },
    ($selected:ident, $value:expr, (address)) => {
        $selected.auxiliary = $value;
    },
    ($selected:ident, $value:expr, (target_index)) => {
        let _ = $value;
    },
    ($selected:ident, $value:expr, (target_offset)) => {
        let _ = $value;
    },
    ($selected:ident, $value:expr, (pc)) => {
        $selected.pc = $value;
    },
    ($selected:ident, $value:expr, (arms)) => {
        let _ = $value;
    },
}

/// Flattens one row-specific operand structure into this GPU's selection.
#[rustc_macro_transparency = "semiopaque"]
pub(crate) macro flattened {
    ([$row:ident $layout:ident] $name:ident [$($banks:tt)*] [$($attributes:tt)*] []) => {{
        let ::polyasm_format::operands::$name { .. } = $row;
        Selected {
            operation: u32::from(Opcode::$name.tag()),
            ..Selected::default()
        }
    }},

    ([$row:ident TwoU16] $name:ident [$($banks:tt)*] [$($attributes:tt)*]
        [$($parameter:ident: $kind:ty = $source:tt),* $(,)?]) => {{
        let ::polyasm_format::operands::$name { extent, preserved } = $row;
        Selected {
            operation: u32::from(Opcode::$name.tag()),
            immediate: i64::from(
                extent.map(::core::num::NonZeroU32::get).unwrap_or(0),
            ),
            auxiliary: *preserved,
            ..Selected::default()
        }
    }},

    ([$row:ident $layout:ident] $name:ident [$($banks:tt)*] [$($attributes:tt)*]
        [$($parameter:ident: $kind:ty = $source:tt),* $(,)?]) => {{
        let mut selected = Selected {
            operation: u32::from(Opcode::$name.tag()),
            ..Selected::default()
        };
        $(carried!(selected, $row.$parameter, $source);)*
        selected
    }},
}

/// Derives the exhaustive typed-operand distribution from the registry.
#[rustc_macro_transparency = "semiopaque"]
pub(crate) macro flattened_rows {
    (
        $($name:ident = $tag:literal => $layout:ident $(($named:tt))?
            => [$($banks:tt)*] => $immediate:expr
            $(, $packed:expr)? $(=> $family:ident ($($declared:tt)*))?;)+
    ) => {
        #[inline]
        pub(crate) fn flattened(opcode: &OpCode<'_>) -> Selected {
            match opcode {
                $(
                    OpCode::$name(row) => {
                        ::polyasm_format::operand_signature! {
                            [flattened] [row $layout] [] $name $layout $(($named))?
                            $([$family $($declared)*])?
                        }
                    }
                )+
            }
        }
    },
}

::polyasm_format::opcode_registry!(flattened_rows);

impl Selected {
    /// Answers the opcode this instruction is selected as.
    ///
    /// A `Result` rather than an `Option`, because a tag that names no opcode
    /// is a selection from outside this machine and the caller has to hear
    /// which one it is.
    #[inline]
    pub fn opcode(&self) -> Result<Opcode> {
        let Some(tag) = u16::try_from_usize(self.operation.to_usize()) else {
            bail!(
                InvalidData,
                "{} is wider than a PolyASM opcode tag",
                self.operation
            )
        };
        let Some(opcode) = Opcode::from_tag(tag) else {
            bail!(InvalidData, "{tag} names no PolyASM opcode")
        };
        Ok(opcode)
    }
}

/// Stops with an error at a step whose operands name a register file this
/// machine writes none of.
///
/// The one error that comes from the opcode alone, and the reason
/// [`::polytime_core::machine::Emitter::select`] weighs anything at all. Read
/// off [`Opcode::banks`], which is where the registry declares which file
/// each slot indexes: a machine reading the file off the opcode's *name* is
/// reading a name rather than a declaration, and one that skipped the question
/// would write `FConst32` as `mov.u64` and answer that it had emitted the
/// step.
///
/// The two files are answered differently, and the difference is what this
/// crate's capabilities say. The floating-point file is written, so a float
/// row goes to [`crate::float`] and only a row that module has no spelling
/// for ends with an error; this machine declares
/// [`::polytime_core::capability::Instructions::FLOATING`] and the error
/// used to cover every row it claimed, which is a capability contradicting
/// the emission behind it. The vector file is written by nothing here, and
/// the capability agrees: `VECTOR128` is absent, because a PolyASM vector
/// step asks one lane to do four things at once and this machine is wide
/// across lanes rather than within one.
pub fn banked(opcode: Opcode) -> Result<()> {
    for bank in opcode.banks().slots().iter().flatten() {
        match bank {
            Bank::Float => {
                if !float::spells(opcode) {
                    float::unsupported(opcode)?;
                }
            }
            Bank::Integer => {}
            Bank::Vector => bail!(
                Unsupported,
                "{opcode:?} names the vector file, and this machine writes \
                 none, which is why its capabilities answer that it has none"
            ),
        }
    }
    Ok(())
}

/// Stops with an error at a step this device reaches through something other
/// than an instruction.
///
/// Calls into the host and indirect calls end with an error. A running kernel
/// holds no spelling for a host call, so a record that must reach the host
/// is a work's `poll`. An indirect call needs a function address, and a PTX
/// function stays outside the values a register holds. Direct calls carry a
/// record ID through the typed operand and selection; finalization checks that
/// every called record has an emitted body and places its declaration before
/// use.
pub fn reached(opcode: Opcode) -> Result<()> {
    match opcode {
        Opcode::EpipeRunHost => bail!(
            Unsupported,
            "this GPU has no host-owned ePipe execution ABI"
        ),
        Opcode::RuntimeWorkRead => {
            bail!(Unsupported, "this GPU has no runtime work-read ABI")
        }
        Opcode::RuntimeWorkAbort => {
            bail!(Unsupported, "this GPU has no runtime work-abort ABI")
        }
        Opcode::RuntimeWorkWake => bail!(
            Unsupported,
            "this GPU has no targeted runtime work-wake ABI"
        ),
        Opcode::RuntimeWorkWakeCurrent => {
            bail!(Unsupported, "this GPU has no current runtime work-wake ABI")
        }
        _ => {}
    }
    if opcode == Opcode::CallIndirectHost {
        bail!(
            Unsupported,
            "a running kernel stays apart from the host; a record that must \
             reach it is a work's poll, which returns and is launched again"
        )
    }
    if opcode == Opcode::CallIndirect {
        bail!(
            Unsupported,
            "{opcode:?} enters whatever record a register names, and a PTX \
             function stays outside the values a register holds"
        )
    }
    Ok(())
}

pub fn landed(emits: &[Selected], index: u32) -> bool {
    emits.iter().any(|emit| {
        emit.target == Some(index)
            && emit
                .opcode()
                .is_ok_and(|opcode| branches(opcode) || opcode == Opcode::Jump)
    })
}

// Reconstruct typed operands only. PTX semantics belong to Emitter::emit_*.
#[rustc_macro_transparency = "semiopaque"]
pub(crate) macro restored_operand {
    ($row:ident, (spill_slot), $kind:ty) => {
        $row.spill_slot.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidData,
                "a private instruction has no slot"
            )
        })?
    },
    ($row:ident, (register $slot:literal), $kind:ty) => {
        restored_register($row.registers[$slot])
    },
    ($row:ident, (signed), $kind:ty) => {
        <$kind>::try_from($row.immediate).map_err(|_| {
            ::wasm_direct_core::error::error!(
                InvalidData,
                "a signed operand exceeds its declared width"
            )
        })?
    },
    ($row:ident, (unsigned), $kind:ty) => {
        <$kind>::try_from($row.auxiliary).map_err(|_| {
            ::wasm_direct_core::error::error!(
                InvalidData,
                "an unsigned operand exceeds its declared width"
            )
        })?
    },
    ($row:ident, (step), $kind:ty) => {
        <$kind>::try_from($row.immediate).map_err(|_| {
            ::wasm_direct_core::error::error!(
                InvalidData,
                "a step operand exceeds its declared width"
            )
        })?
    },
    ($row:ident, (extent), $kind:ty) => {
        ::core::num::NonZeroU32::new(u32::try_from($row.immediate).map_err(
            |_| {
                ::wasm_direct_core::error::error!(
                    InvalidData,
                    "a frame extent exceeds its declared width"
                )
            },
        )?)
    },
    ($row:ident, (target), $kind:ty) => {
        $row.target.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidData,
                "a transfer has no target"
            )
        })?
    },
    ($row:ident, (record), $kind:ty) => {
        $row.callee.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidData,
                "a call has no callee"
            )
        })?
    },
    ($row:ident, (address), $kind:ty) => {
        $row.auxiliary
    },
    ($row:ident, (pc), $kind:ty) => {
        $row.pc
    },
    // These schemas end with an error before selection: their omitted payload
    // stays unread by every native emitter.
    ($row:ident, (wide), $kind:ty) => {
        0
    },
    ($row:ident, (target_index), $kind:ty) => {
        0
    },
    ($row:ident, (target_offset), $kind:ty) => {
        0
    },
    ($row:ident, (arms), $kind:ty) => {
        &[]
    },
}

fn restored_register<F: ::polyasm_format::bank::File>(
    register: Register,
) -> ::polyasm_format::register::Banked<F> {
    ::polyasm_format::register::Banked {
        register,
        file: F::FILE,
    }
}

#[rustc_macro_transparency = "semiopaque"]
pub(crate) macro restored {
    ([$row:ident TwoU16] $name:ident [$($banks:tt)*] [$($attributes:tt)*]
        [$($parameter:ident: $kind:ty = $source:tt),* $(,)?]) => {
        OpCode::$name(::polyasm_format::operands::carried::$name {
            extent: restored_operand!($row, (extent), Option<::core::num::NonZeroU32>),
            preserved: $row.auxiliary,
        })
    },
    ([$row:ident $layout:ident] $name:ident [$($banks:tt)*] [$($attributes:tt)*]
        [$($parameter:ident: $kind:ty = $source:tt),* $(,)?]) => {
        OpCode::$name(::polyasm_format::operands::carried::$name {
            $($parameter: restored_operand!($row, $source, $kind),)*
        })
    },
}
#[rustc_macro_transparency = "semiopaque"]
pub(crate) macro restored_rows {
    ($($name:ident = $tag:literal => $layout:ident $(($named:tt))?
        => [$($banks:tt)*] => $immediate:expr
        $(, $packed:expr)? $(=> $family:ident ($($declared:tt)*))?;)+) => {
        pub(crate) fn restored(row: &Selected) -> Result<OpCode<'static>> {
            Ok(match row.opcode()? {
                $(Opcode::$name => {
                    ::polyasm_format::operand_signature! {
                        [restored] [row $layout] [] $name $layout $(($named))?
                        $([$family $($declared)*])?
                    }
                })+
            })
        }
    },
}
::polyasm_format::opcode_registry!(restored_rows);
