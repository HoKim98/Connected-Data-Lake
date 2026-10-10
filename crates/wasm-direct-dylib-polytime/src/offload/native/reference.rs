//! The CPU body of one callee on the PolyASM interpreter, the semantics a
//! native kernel is held to.
#![allow(
    clippy::as_conversions,
    reason = "each cast places a guest offset or length into the host \
              range of the reference block, which holds them whole"
)]

use alloc::{format, string::String, vec, vec::Vec};

use polytime::backend_interpret::{
    Calling, Capabilities, Environment, Guard, InterpretBackend, Prepared,
    Ranged, Reach, VectorFile, Vectors,
};
use wasm_direct_core::error::{Error, ErrorKind};

use crate::consts::offload::native::{
    REFERENCE_HEAP_SHARE, REFERENCE_STACK_ALIGN, REFERENCE_STACK_BYTES,
    REFERENCE_STEPS,
};

struct ReferenceSteps;

impl Guard for ReferenceSteps {
    fn name(&self) -> polyasm_format::plugin::Role {
        polyasm_format::plugin::Role::Fuel
    }

    fn admits_steps(&self, taken: u64) -> bool {
        taken < REFERENCE_STEPS
    }
}

/// The guest block of one reference call: the block holds every byte
/// itself.
struct Replica {
    memory: *mut u8,
    bytes: u64,
    registers: [u64; 64],
    floats: [u64; 64],
    vectors: Vec<u8>,
    capabilities: Capabilities,
    failure: Option<String>,
}

impl Replica {
    /// The end of `[at, at + len)`; `None` past the guest block.
    fn ensure(&self, at: u64, len: usize) -> Option<u64> {
        at.checked_add(len as u64).filter(|&end| end <= self.bytes)
    }
}

impl Environment for Replica {
    fn capabilities(&self) -> Capabilities {
        self.capabilities
    }

    fn linear(&mut self) -> &mut [u8] {
        unsafe {
            core::slice::from_raw_parts_mut(self.memory, self.bytes as usize)
        }
    }

    fn read_at(&mut self, ranged: Ranged) -> Option<&[u8]> {
        let Ranged { at, len } = ranged;
        self.ensure(at, len)?;
        Some(unsafe {
            core::slice::from_raw_parts(self.memory.add(at as usize), len)
        })
    }

    fn write_at(&mut self, ranged: Ranged) -> Option<&mut [u8]> {
        let Ranged { at, len } = ranged;
        self.ensure(at, len)?;
        Some(unsafe {
            core::slice::from_raw_parts_mut(self.memory.add(at as usize), len)
        })
    }

    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    fn floats(&mut self) -> Option<&mut [u64]> {
        Some(&mut self.floats)
    }

    fn vectors(&mut self) -> Option<Vectors<'_>> {
        Vectors::try_whole_registers(VectorFile {
            file: &mut self.vectors,
            width: core::num::NonZeroUsize::new(16)?,
        })
    }

    fn enter(
        &mut self,
        record: u32,
    ) -> polytime::backend_interpret::Result<u32> {
        self.failure = Some(format!(
            "the reference call enters record {record} as a machine"
        ));
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    fn call(
        &mut self,
        calling: Calling<'_>,
    ) -> polytime::backend_interpret::Result<usize> {
        self.failure = Some(format!(
            "the reference call reaches host operation {}",
            calling.ordinal
        ));
        Err(Error::from_kind(ErrorKind::Unsupported))
    }
}

/// The CPU body of one callee on the PolyASM interpreter over a guest
/// memory the caller lays out. Guest addresses equal the offsets the
/// runtime's call words carry, so one layout serves both executions. The
/// memory holds the image's data and the heap its allocator grows into up
/// to the image's heap ceiling, then the spans [`Self::allocate`]
/// reserves, then the stack of each call.
pub(super) struct CpuReference {
    prepared: Prepared,
    memory: Vec<u8>,
    /// The end of the reserved spans: the next span starts at or past it.
    spans: u64,
}

impl CpuReference {
    pub(super) fn open(polyasm: &[u8]) -> Result<Self, String> {
        let heap_end = polytime_core::geometry::stack_base_for(
            polyasm_format::syscall::PointerWidth::Bits32,
        )
        .ok_or("PolyASM reference interpreter: the guest geometry")?
            / REFERENCE_HEAP_SHARE;
        let image = polytime_core::ir::Image::try_linked(
            polytime_core::ir::LinkedBytes {
                bytes: polyasm.to_vec(),
                heap_end: Some(heap_end),
            },
        )
        .map_err(|error| format!("PolyASM reference interpreter: {error:?}"))?;
        if image.memory_bytes() > heap_end {
            return Err(format!(
                "PolyASM reference interpreter: the image declares {} bytes \
                 over a heap ceiling of {heap_end}",
                image.memory_bytes()
            ));
        }
        let prepared = InterpretBackend::default()
            .prepare(image.program())
            .map_err(|error| format!("PolyASM interpreter: {error:?}"))?;
        let mut memory = vec![0_u8; heap_end as usize];
        let data = image.data();
        memory
            .get_mut(..data.len())
            .ok_or("PolyASM reference interpreter: the image data")?
            .copy_from_slice(data);
        Ok(Self {
            prepared,
            memory,
            spans: heap_end,
        })
    }

    /// The memory range of `bytes` guest bytes at `address`.
    fn range(
        &self,
        address: u64,
        bytes: usize,
    ) -> Result<core::ops::Range<usize>, String> {
        let start = usize::try_from(address)
            .map_err(|_| format!("PolyASM reference address {address:#x}"))?;
        start
            .checked_add(bytes)
            .filter(|&end| end <= self.memory.len())
            .map(|end| start..end)
            .ok_or_else(|| {
                format!(
                    "PolyASM reference range {address:#x}+{bytes} past the \
                     guest memory"
                )
            })
    }

    pub(super) fn write(
        &mut self,
        address: u64,
        bytes: &[u8],
    ) -> Result<(), String> {
        let range = self.range(address, bytes.len())?;
        self.memory[range].copy_from_slice(bytes);
        Ok(())
    }

    pub(super) fn read(
        &mut self,
        address: u64,
        bytes: usize,
    ) -> Result<Vec<u8>, String> {
        let range = self.range(address, bytes)?;
        Ok(self.memory[range].to_vec())
    }

    /// Enter `record` with `arguments` in its argument registers and answer
    /// its result register. The call's stack lies past the last span.
    pub(super) fn call_with(
        &mut self,
        record: u32,
        arguments: &[u64],
    ) -> Result<u64, String> {
        let stack = self.spans.next_multiple_of(REFERENCE_STACK_ALIGN)
            + REFERENCE_STACK_BYTES;
        let length = usize::try_from(stack)
            .map_err(|_| "PolyASM reference stack past host memory")?;
        if self.memory.len() < length {
            self.memory.resize(length, 0);
        }
        let mut capabilities = Capabilities::NATIVE;
        capabilities.windows.linear_bytes = stack;
        capabilities.windows.stack_base = stack;
        capabilities.windows.stack_bytes = 0;
        capabilities.windows.read_only_bytes = 0;
        let mut replica = Replica {
            memory: self.memory.as_mut_ptr(),
            bytes: stack,
            registers: [0; 64],
            floats: [0; 64],
            vectors: vec![0; 16 * 64],
            capabilities,
            failure: None,
        };
        for (slot, &value) in replica.registers.iter_mut().zip(arguments) {
            *slot = value;
        }
        let ran = self.prepared.perform_under(
            Reach::Entered(record),
            &mut replica,
            &ReferenceSteps,
        );
        if let Some(failure) = replica.failure.take() {
            return Err(format!("CPU body of record {record}: {failure}"));
        }
        ran.map_err(|error| {
            format!("CPU body of record {record}: reference call: {error:?}")
        })?;
        Ok(replica.registers[0])
    }

    /// Reserve `bytes` guest bytes at `alignment` and answer their address.
    pub(super) fn allocate(
        &mut self,
        bytes: usize,
        alignment: usize,
    ) -> Result<u64, String> {
        let at = self.spans.next_multiple_of(alignment.max(1) as u64);
        let end = at
            .checked_add(bytes as u64)
            .ok_or("PolyASM reference allocation past the guest memory")?;
        let length = usize::try_from(end)
            .map_err(|_| "PolyASM reference allocation past host memory")?;
        if self.memory.len() < length {
            self.memory.resize(length, 0);
        }
        self.spans = end;
        Ok(at)
    }
}
