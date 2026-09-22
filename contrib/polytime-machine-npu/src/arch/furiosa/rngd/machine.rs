//! PolyASM selection for straight-line eight-element integer tensor records.
//!
//! Registers stage compile-time address arguments. `with_session` binds
//! record entry to native RNGD execution and guest tensor memory. Each record
//! must write complete tensor layers and return.
use super::{arithmetic::IntegerScalar, pipeline};
use polyasm_format::{ir::Program, operands::OpCode, syscall::PointerWidth};
use polytime_core::{
    Result,
    capability::{Arch, Banks, Cache, Capabilities, Instructions, Windows},
    environment::{Calling, Environment},
    machine::{
        Bounding, Called, Emitter, Finishing, Labeled, Machine, Regioning,
        Selecting, Trapped,
    },
};
use wasm_direct_core::error::{bail, error};

#[derive(Clone, Copy, Debug)]
pub struct TensorWindow {
    pub guest: u32,
    pub device: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct Bindings {
    pub input: TensorWindow,
    pub output: TensorWindow,
    pub scratch: TensorWindow,
}

/// Selected scalar semantics, before whole-record tensor validation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Selected {
    #[default]
    Empty,
    Load {
        value: u8,
        base: u8,
        displacement: i32,
    },
    Multiply {
        into: u8,
        from: u8,
        immediate: i32,
    },
    Add {
        into: u8,
        from: u8,
        immediate: i32,
    },
    Store {
        value: u8,
        base: u8,
        displacement: i32,
    },
    Return,
}

fn selected(opcode: &OpCode<'_>) -> Result<Selected> {
    Ok(match opcode {
        OpCode::XLoad32LeO32(row) => Selected::Load {
            value: row.value.register.number(),
            base: row.base.register.number(),
            displacement: row.displacement,
        },
        OpCode::XStore32LeO32(row) => Selected::Store {
            value: row.value.register.number(),
            base: row.base.register.number(),
            displacement: row.displacement,
        },
        OpCode::Xmul32S32(row) => Selected::Multiply {
            into: row.into.register.number(),
            from: row.from.register.number(),
            immediate: i32::from_le_bytes(row.immediate.to_le_bytes()),
        },
        OpCode::Xadd32U32(row) => Selected::Add {
            into: row.into.register.number(),
            from: row.from.register.number(),
            immediate: i32::from_le_bytes(row.immediate.to_le_bytes()),
        },
        OpCode::Ret(_) => Selected::Return,
        _ => bail!(
            Unsupported,
            "RNGD tensor selection does not support {:?}",
            opcode.opcode()
        ),
    })
}

pub struct NpuMachine<'a> {
    bindings: Bindings,
    registers: [u64; 32],
    linear: &'a mut [u8],
    records: [Option<(u32, usize, usize)>; 64],
    active_record: u32,
    #[cfg(all(
        feature = "linux",
        target_os = "linux",
        target_arch = "x86_64"
    ))]
    session: Option<&'a mut super::runtime::Session>,
    object: &'a mut [u8],
    pending: &'a mut [Selected],
    pending_len: usize,
    written: usize,
    opened: bool,
}

impl<'a> NpuMachine<'a> {
    pub fn new(
        bindings: Bindings,
        object: &'a mut [u8],
        pending: &'a mut [Selected],
    ) -> Result<Self> {
        let windows = [bindings.input, bindings.output, bindings.scratch];
        for (index, window) in windows.iter().enumerate() {
            if window.guest & 31 != 0
                || window.guest.checked_add(32).is_none()
                || window.device & 31 != 0
                || window.device.checked_add(32).is_none()
            {
                bail!(
                    InvalidInput,
                    "RNGD tensor windows need aligned, non-wrapping 32-byte ranges"
                );
            }
            if windows[..index].iter().any(|other| {
                other.guest == window.guest || other.device == window.device
            }) {
                bail!(InvalidInput, "RNGD tensor bindings overlap");
            }
        }
        Ok(Self {
            bindings,
            registers: [0; 32],
            linear: &mut [],
            records: [None; 64],
            active_record: 0,
            #[cfg(all(
                feature = "linux",
                target_os = "linux",
                target_arch = "x86_64"
            ))]
            session: None,
            object,
            pending,
            pending_len: 0,
            written: 0,
            opened: false,
        })
    }

    /// Attach an owned RNGD session and the guest tensor memory. Compilation
    /// still emits native tensor instructions; enter executes the chosen
    /// compiled record and updates the bound output bytes from device DMA.
    #[cfg(all(feature = "linux", target_os = "linux", target_arch = "x86_64"))]
    pub fn with_session(
        mut self,
        session: &'a mut super::runtime::Session,
        linear: &'a mut [u8],
    ) -> Result<Self> {
        for window in [
            self.bindings.input,
            self.bindings.output,
            self.bindings.scratch,
        ] {
            let end = usize::try_from(window.guest)
                .map_err(|_| error!(InvalidInput, "guest address width"))?
                .checked_add(32)
                .ok_or_else(|| {
                    error!(InvalidInput, "guest address overflow")
                })?;
            if end > linear.len() {
                bail!(InvalidInput, "bound tensor is outside guest memory");
            }
        }
        self.linear = linear;
        self.session = Some(session);
        Ok(self)
    }

    pub fn emitted(&self) -> &[u8] {
        &self.object[..self.written]
    }

    fn push(&mut self, opcode: &OpCode<'_>) -> Result<()> {
        if !self.opened {
            bail!(InvalidInput, "RNGD instruction needs an open record");
        }
        let emit = selected(opcode)?;
        let slot = self.pending.get_mut(self.pending_len).ok_or_else(|| {
            error!(OutOfMemory, "RNGD selection buffer exhausted")
        })?;
        *slot = emit;
        self.pending_len += 1;
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct Expression {
    source: u32,
    multiply: Option<i32>,
    add: Option<i32>,
}

fn lower(
    bindings: Bindings,
    registers: &[u64; 32],
    emits: &[Selected],
    into: &mut [u8],
) -> Result<usize> {
    // Protect address arguments from scalar writes anywhere in this record.
    let mut bases = 0_u32;
    for emit in emits {
        if let Selected::Load { base, .. } | Selected::Store { base, .. } =
            *emit
        {
            if base >= 32 {
                bail!(InvalidInput, "invalid RNGD address register");
            }
            bases |= 1_u32 << base;
        }
    }
    let address = |base: u8, displacement: i32| -> Result<u32> {
        let value = *registers
            .get(usize::from(base))
            .ok_or_else(|| error!(InvalidInput, "invalid address register"))?;
        let base = u32::try_from(value).map_err(|_| {
            error!(Unsupported, "RNGD tensor guest address exceeds 32 bits")
        })?;
        base.checked_add_signed(displacement)
            .ok_or_else(|| error!(Unsupported, "wrapping tensor address"))
    };
    let mut values: [Option<Expression>; 32] = [None; 32];
    let mut operations = [IntegerScalar::Add(0); 16];
    let mut destinations = [0_u32; 16];
    let mut layers = 0;
    let mut lane = 0;
    let mut returned = false;
    for emit in emits {
        if returned {
            bail!(Unsupported, "instructions after tensor return");
        }
        let written = match *emit {
            Selected::Load { value, .. } => Some(value),
            Selected::Multiply { into, .. } | Selected::Add { into, .. } => {
                Some(into)
            }
            _ => None,
        };
        if let Some(register) = written
            && (register >= 32 || bases & (1_u32 << register) != 0)
        {
            bail!(Unsupported, "tensor data overwrites an address argument");
        }
        match *emit {
            Selected::Load {
                value,
                base,
                displacement,
            } => {
                let source = address(base, displacement)?;
                let window = if layers == 0 {
                    bindings.input.guest
                } else {
                    bindings.scratch.guest
                };
                if source < window || source > window + 28 || source & 3 != 0 {
                    bail!(
                        Unsupported,
                        "tensor load is outside the current layer input window"
                    );
                }
                values[usize::from(value)] = Some(Expression {
                    source,
                    multiply: None,
                    add: None,
                });
            }
            Selected::Multiply {
                into,
                from,
                immediate,
            }
            | Selected::Add {
                into,
                from,
                immediate,
            } => {
                let mut expression = values
                    .get(usize::from(from))
                    .copied()
                    .flatten()
                    .ok_or_else(|| {
                        error!(
                            Unsupported,
                            "tensor arithmetic has no loaded source"
                        )
                    })?;
                if matches!(emit, Selected::Multiply { .. }) {
                    if expression.multiply.is_some() || expression.add.is_some()
                    {
                        bail!(
                            Unsupported,
                            "tensor multiplication must precede addition"
                        );
                    }
                    expression.multiply = Some(immediate);
                } else {
                    if expression.add.is_some() {
                        bail!(
                            Unsupported,
                            "multiple additions in one tensor layer"
                        );
                    }
                    expression.add = Some(immediate);
                }
                values[usize::from(into)] = Some(expression);
            }
            Selected::Store {
                value,
                base,
                displacement,
            } => {
                if layers == operations.len() {
                    bail!(Unsupported, "tensor record exceeds 16 layers");
                }
                let expression = values
                    .get(usize::from(value))
                    .copied()
                    .flatten()
                    .ok_or_else(|| {
                        error!(
                            Unsupported,
                            "tensor store has no computed value"
                        )
                    })?;
                let operation = match (expression.multiply, expression.add) {
                    (Some(multiplier), Some(bias)) => {
                        IntegerScalar::Affine { multiplier, bias }
                    }
                    (Some(value), None) => IntegerScalar::Multiply(value),
                    (None, Some(value)) => IntegerScalar::Add(value),
                    _ => bail!(
                        Unsupported,
                        "tensor copy is not an arithmetic layer"
                    ),
                };
                let source = if layers == 0 {
                    bindings.input.guest
                } else {
                    bindings.scratch.guest
                };
                let destination = address(base, displacement)?;
                if expression.source != source + lane * 4 {
                    bail!(
                        Unsupported,
                        "tensor input lanes are not contiguous or have a stale dependency"
                    );
                }
                if lane == 0 {
                    operations[layers] = operation;
                    destinations[layers] = destination;
                }
                if operations[layers] != operation
                    || destination
                        != destinations[layers]
                            .checked_add(lane * 4)
                            .ok_or_else(|| {
                                error!(Unsupported, "tensor destination wraps")
                            })?
                {
                    bail!(
                        Unsupported,
                        "tensor lanes require matching arithmetic and contiguous outputs"
                    );
                }
                lane += 1;
                if lane == 8 {
                    layers += 1;
                    lane = 0;
                    values.fill(None);
                }
            }
            Selected::Return => returned = true,
            Selected::Empty => bail!(InvalidInput, "empty tensor selection"),
        }
    }
    if !returned || lane != 0 || layers == 0 {
        bail!(
            Unsupported,
            "tensor record needs complete eight-element layers and a return"
        );
    }
    for (index, destination) in destinations[..layers].iter().enumerate() {
        let expected = if index + 1 == layers {
            bindings.output.guest
        } else {
            bindings.scratch.guest
        };
        if *destination != expected {
            bail!(
                Unsupported,
                "tensor layer does not follow the bound input/scratch/output path"
            );
        }
    }
    pipeline::integer_8(
        bindings.input.device,
        bindings.output.device,
        bindings.scratch.device,
        &operations[..layers],
        into,
    )
    .map_err(|error| error!(InvalidInput, "RNGD tensor emission: {error}"))
}

impl Environment for NpuMachine<'_> {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            arch: Arch::Aarch64,
            pointer_width: PointerWidth::Bits32,
            instructions: Instructions::FOLD_IMMEDIATE,
            held_registers: None,
            banks: Banks {
                floating: None,
                vector: None,
                vector_over_floating: None,
            },
            windows: Windows::EMPTY,
            inline_copy_bytes: None,
            cache: Cache {
                line_bytes: core::num::NonZeroU32::new(64),
                first_level_bytes: None,
                last_level_bytes: None,
                coherent: false,
            },
            ..Capabilities::GPU
        }
    }

    fn linear(&mut self) -> &mut [u8] {
        self.linear
    }

    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    fn enter(&mut self, record: u32) -> Result<u32> {
        let (_, start, length) = self
            .records
            .iter()
            .flatten()
            .find(|(ordinal, _, _)| *ordinal == record)
            .copied()
            .ok_or_else(|| {
                error!(InvalidInput, "RNGD record has not been compiled")
            })?;
        if self.opened {
            bail!(InvalidInput, "cannot enter while a record is open");
        }
        #[cfg(all(
            feature = "linux",
            target_os = "linux",
            target_arch = "x86_64"
        ))]
        if let Some(session) = self.session.as_deref_mut() {
            let source = usize::try_from(self.bindings.input.guest)
                .expect("guest address fits usize");
            let destination = usize::try_from(self.bindings.output.guest)
                .expect("guest address fits usize");
            let mut input = [0; 32];
            input.copy_from_slice(&self.linear[source..source + 32]);
            let output = session
                .execute_integer_record(
                    &self.object[start..start + length],
                    [
                        self.bindings.input.device,
                        self.bindings.output.device,
                        self.bindings.scratch.device,
                    ],
                    &input,
                )
                .map_err(|e| {
                    error!(InvalidInput, "RNGD execution failed: {e}")
                })?;
            self.linear[destination..destination + 32].copy_from_slice(&output);
            return Ok(0);
        }
        let _ = (start, length);
        bail!(
            Unsupported,
            "RNGD enter requires an attached device session"
        );
    }

    fn call(&mut self, _calling: Calling<'_>) -> Result<usize> {
        bail!(Unsupported, "RNGD kernels cannot call the host");
    }
}

macro_rules! row_methods {
    ($($method:ident => $row:ident;)+) => { $(
        #[inline]
        fn $method(&mut self, operands: &polyasm_format::operands::carried::$row<'_>) -> Result<()> {
            self.push(&OpCode::$row(*operands))
        }
    )+ };
}
include!("machine_rows.rs");

impl Emitter for NpuMachine<'_> {
    type Emit = Selected;

    const REGISTERS: usize = 32;

    npu_row_methods!();

    fn select(&self, selecting: Selecting<'_, '_, Selected>) -> Result<usize> {
        let emit = selected(selecting.opcode)?;
        *selecting.into.first_mut().ok_or_else(|| {
            error!(OutOfMemory, "RNGD selection needs one slot")
        })? = emit;
        Ok(1)
    }

    fn finish(&self, finishing: Finishing<'_, Selected>) -> Result<usize> {
        lower(
            self.bindings,
            &self.registers,
            finishing.emits,
            finishing.into,
        )
    }

    fn open(&mut self, record: u32) -> Result<()> {
        if self.opened {
            bail!(InvalidInput, "RNGD record already open");
        }
        if self
            .records
            .iter()
            .flatten()
            .any(|(ordinal, _, _)| *ordinal == record)
        {
            bail!(InvalidInput, "RNGD record already compiled");
        }
        if self.records.iter().all(Option::is_some) {
            bail!(OutOfMemory, "RNGD record table full");
        }
        self.active_record = record;
        self.pending_len = 0;
        self.opened = true;
        Ok(())
    }

    fn close(&mut self) -> Result<usize> {
        if !self.opened {
            bail!(InvalidInput, "no RNGD record is open");
        }
        let written = lower(
            self.bindings,
            &self.registers,
            &self.pending[..self.pending_len],
            &mut self.object[self.written..],
        )?;
        *self
            .records
            .iter_mut()
            .find(|entry| entry.is_none())
            .expect("open reserved record capacity") =
            Some((self.active_record, self.written, written));
        self.written += written;
        self.opened = false;
        Ok(written)
    }

    fn emit_label(&mut self, _labeled: Labeled) -> Result<()> {
        bail!(
            Unsupported,
            "RNGD tensor records cannot contain branch targets"
        );
    }

    fn emit_call_foreign(&mut self, _called: Called) -> Result<()> {
        bail!(Unsupported, "RNGD tensor records cannot call foreign code");
    }

    fn emit_trap(&mut self, _trapped: Trapped) -> Result<()> {
        bail!(
            Unsupported,
            "RNGD tensor records cannot encode PolyASM traps"
        );
    }
}

impl<P: Program + ?Sized> Machine<P> for NpuMachine<'_> {
    fn region(&self, region: Regioning<'_, P, Selected>) -> Result<usize> {
        let record = region
            .program
            .record(region.record)
            .ok_or_else(|| error!(InvalidInput, "missing tensor record"))?;
        if record.answers != Some(0) {
            bail!(
                Unsupported,
                "RNGD tensor records must declare no register return values"
            );
        }
        let count = usize::try_from(region.program.length(region.record))
            .map_err(|_| {
                error!(OutOfMemory, "record length exceeds address space")
            })?;
        if count > region.into.len() {
            bail!(OutOfMemory, "RNGD record selection buffer exhausted");
        }
        for index in 0..count {
            let opcode = region
                .program
                .at(polyasm_format::ir::Site {
                    record: region.record,
                    index: u32::try_from(index)
                        .expect("index below u32 record length"),
                })
                .ok_or_else(|| {
                    error!(InvalidInput, "missing tensor instruction")
                })?;
            region.into[index] = selected(&opcode)?;
        }
        Ok(count)
    }

    fn upper_bound(&self, bounding: Bounding<'_, P>) -> usize {
        usize::try_from(bounding.program.length(bounding.record))
            .unwrap_or(usize::MAX)
    }
}
