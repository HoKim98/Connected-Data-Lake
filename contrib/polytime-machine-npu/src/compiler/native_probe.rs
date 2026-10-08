//! Leaf selection by execution.
//!
//! A candidate record of a marked closure runs on the PolyASM interpreter
//! over a small generated case, and the bytes it writes decide whether a
//! device body takes it. The selection reads what the record computes:
//! the generated case alone decides, independent of symbols, attributes
//! and linkage of model functions.

use std::collections::BTreeSet;

pub use crate::consts::compiler::native_probe::CASE_LIMIT;
use polyasm_format::{
    executable::{Opcode, ScalarType},
    ir::{Program as _, Site},
};
use polytime::{RuntimeImage, RuntimeRecordCapture};
use polytime_machine_host::UnsupportedPortableHost;

/// Parameter and result banks of one record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    pub integers: usize,
    pub floats: usize,
    pub returns: usize,
}

/// Integer parameters first, then floating ones, as the frontend numbers them.
pub fn signature(image: &RuntimeImage, record: u32) -> Option<Signature> {
    let function = image.program().function_by_record(record)?;
    let types = function
        .params
        .iter()
        .map(|parameter| parameter.ty)
        .collect::<Vec<_>>();
    let integers = types
        .iter()
        .take_while(|&&ty| ty == ScalarType::I64)
        .count();
    let floats = types[integers..]
        .iter()
        .filter(|&&ty| matches!(ty, ScalarType::F32 | ScalarType::F64))
        .count();
    (integers + floats == types.len()).then_some(Signature {
        integers,
        floats,
        returns: function.returns.len(),
    })
}

/// The opcodes of `record` and of every record its direct calls reach.
pub fn reached_opcodes(image: &RuntimeImage, record: u32) -> BTreeSet<Opcode> {
    let program = image.program();
    let mut opcodes = BTreeSet::new();
    let mut seen = BTreeSet::new();
    let mut pending = vec![record];
    while let Some(next) = pending.pop() {
        if !seen.insert(next) {
            continue;
        }
        let Some(function) = program.function_by_record(next) else {
            continue;
        };
        for index in 0..function.count {
            let Some(step) = program.at(function.first + index) else {
                continue;
            };
            opcodes.insert(step.opcode);
            if let Some(callee) = program.callee(Site {
                record: next,
                index,
            }) {
                pending.push(callee);
            }
        }
    }
    opcodes
}

/// The interpreter over one `.poly` with guest buffers for generated cases.
pub struct Probe {
    capture: RuntimeRecordCapture<UnsupportedPortableHost>,
}

impl Probe {
    pub fn open(polyasm: &[u8]) -> Result<Self, String> {
        let capture =
            polytime::RuntimeWorkModule::decode_for_wide_record_capture(
                polyasm,
            )
            .map_err(|error| format!("PolyASM probe interpreter: {error:?}"))?;
        Ok(Self { capture })
    }

    /// A guest buffer holding `bytes`, 256-byte aligned.
    pub fn place(&mut self, bytes: &[u8]) -> Result<u64, String> {
        let address = self
            .capture
            .allocate_wide(bytes.len().max(1), 256)
            .map_err(|error| format!("PolyASM probe buffer: {error:?}"))?;
        self.capture
            .write_guest_wide(address, bytes)
            .map_err(|error| format!("PolyASM probe write: {error:?}"))?;
        Ok(address)
    }

    pub fn write(&mut self, address: u64, bytes: &[u8]) -> Result<(), String> {
        self.capture
            .write_guest_wide(address, bytes)
            .map_err(|error| format!("PolyASM probe write: {error:?}"))
    }

    pub fn read(
        &mut self,
        address: u64,
        bytes: usize,
    ) -> Result<Vec<u8>, String> {
        self.capture
            .read_guest_wide(address, bytes)
            .map_err(|error| format!("PolyASM probe read: {error:?}"))
    }

    /// Run `record` with integer arguments `args`; a run the interpreter
    /// stops answers `None`.
    pub fn call(&mut self, record: u32, args: &[u64]) -> Option<u64> {
        self.capture.invoke(record, args).ok()
    }
}

/// Little-endian bytes of FP32 values.
pub fn f32_bytes(values: &[f32]) -> Vec<u8> {
    values
        .iter()
        .flat_map(|value| value.to_le_bytes())
        .collect()
}

/// FP32 values of little-endian bytes.
pub fn f32_values(bytes: &[u8]) -> Vec<f32> {
    bytes
        .chunks_exact(4)
        .map(|chunk| {
            f32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])
        })
        .collect()
}

/// BF16 bits nearest `value`, ties to even; NaN keeps a quiet NaN.
pub fn bf16_bits(value: f32) -> u16 {
    let bits = value.to_bits();
    if value.is_nan() {
        return ((bits >> 16) as u16) | 0x40;
    }
    ((bits.wrapping_add(0x7fff + ((bits >> 16) & 1))) >> 16) as u16
}

pub fn bf16_value(bits: u16) -> f32 {
    f32::from_bits(u32::from(bits) << 16)
}

pub fn bf16_round(value: f32) -> f32 {
    bf16_value(bf16_bits(value))
}

/// A small deterministic generator for probe cases.
#[derive(Copy, Clone, Debug)]
pub struct Generator(u64);

impl Generator {
    pub fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    /// A value in [−1, 1) on a 1/256 grid.
    pub fn unit(&mut self) -> f32 {
        ((self.next() % 512) as f32 - 256.0) / 256.0
    }

    pub fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound.max(1)
    }
}

/// Run one generated case on a fresh interpreter in its own thread. A case
/// that finishes within `limit` and answers `Some(true)` selects the record;
/// an interpreter stop, a disagreement or a longer run leaves it with its
/// compiled body.
pub fn run_case<F>(
    polyasm: &std::sync::Arc<Vec<u8>>,
    limit: std::time::Duration,
    case: F,
) -> bool
where
    F: FnOnce(&mut Probe) -> Option<bool> + Send + 'static,
{
    let bytes = std::sync::Arc::clone(polyasm);
    let (sender, receiver) = std::sync::mpsc::channel();
    let spawned = std::thread::Builder::new()
        .name(String::from("leaf-probe"))
        .stack_size(64 << 20)
        .spawn(move || {
            let answer = Probe::open(&bytes)
                .ok()
                .and_then(|mut probe| case(&mut probe));
            let _ = sender.send(answer);
        });
    spawned.is_ok() && matches!(receiver.recv_timeout(limit), Ok(Some(true)))
}
