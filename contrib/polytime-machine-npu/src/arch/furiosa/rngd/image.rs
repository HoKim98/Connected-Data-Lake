//! Direct FOPT ABI-v1 encoding, without bincode or a vendor compiler.
//!
//! The published `furiosa-opt-rt/abi/src/image.rs` fixes the field order,
//! little-endian integer widths and 256-byte task alignment. Task bytes are
//! opaque here; accepting a container does not validate tensor instructions.

use crate::{Error, Result};

pub const ABI_VERSION: u32 = 1;
pub const TASK_ALIGN: usize = 256;
pub const TASK_LIMIT: usize = 1 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Memory {
    Dram,
    Sram,
}

impl Memory {
    const fn tag(self) -> u32 {
        match self {
            Self::Dram => 0,
            Self::Sram => 1,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Slot {
    pub memory: Memory,
    pub bytes: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct Weight<'a> {
    pub memory: Memory,
    pub bytes: &'a [u8],
}

#[derive(Clone, Copy, Debug)]
pub struct Chunk<'a> {
    pub clusters: &'a [&'a [u8]],
}

/// One device image. A cluster contains up to four of a chip's eight PEs.
/// Profiling is disabled; the profile table contains one empty row per chunk.
pub struct Image<'a> {
    pub chips: u8,
    pub pes: u8,
    pub chunks: &'a [Chunk<'a>],
    pub weight: Option<Weight<'a>>,
    pub stacks: &'a [Slot],
    pub slots: &'a [Slot],
    pub inputs: &'a [u32],
    pub outputs: &'a [u32],
}

impl Image<'_> {
    fn validate(&self) -> Result<()> {
        if self.chips == 0 || !(1..=8).contains(&self.pes) {
            return Err(Error::Invalid(
                "RNGD image requires at least one chip and 1..=8 PEs",
            ));
        }
        let columns =
            usize::from(self.chips) * usize::from(self.pes.div_ceil(4));
        if self.chunks.is_empty()
            || self
                .chunks
                .iter()
                .any(|chunk| chunk.clusters.len() != columns)
        {
            return Err(Error::Invalid(
                "RNGD task columns do not match the chip/PE topology",
            ));
        }
        if self
            .chunks
            .iter()
            .flat_map(|chunk| chunk.clusters)
            .any(|code| code.len() > TASK_LIMIT)
        {
            return Err(Error::Invalid(
                "RNGD task exceeds the one-MiB chunk limit",
            ));
        }
        for &slot in self.inputs.iter().chain(self.outputs) {
            if usize::try_from(slot)
                .map_or(true, |slot| slot >= self.slots.len())
            {
                return Err(Error::Invalid(
                    "RNGD input/output names a nonexistent slot",
                ));
            }
        }
        Ok(())
    }

    /// Includes the complete header, task alignment and trailing padding.
    pub fn encoded_len(&self) -> Result<usize> {
        self.validate()?;
        let mut sink = Sink {
            output: None,
            at: 0,
        };
        self.write(&mut sink)?;
        Ok(sink.at)
    }

    /// Validate and size before writing. Failure leaves the output untouched.
    pub fn encode(&self, output: &mut [u8]) -> Result<usize> {
        let required = self.encoded_len()?;
        if output.len() < required {
            return Err(Error::BufferTooSmall {
                required,
                available: output.len(),
            });
        }
        let mut sink = Sink {
            output: Some(output),
            at: 0,
        };
        self.write(&mut sink)?;
        Ok(sink.at)
    }

    fn write(&self, sink: &mut Sink<'_>) -> Result<()> {
        sink.bytes(b"FOPT")?;
        sink.u32(ABI_VERSION)?;
        sink.bytes(&[self.chips, self.pes])?;
        sink.count(self.chunks.len())?;
        for chunk in self.chunks {
            sink.count(chunk.clusters.len())?;
            for code in chunk.clusters {
                sink.u32(
                    u32::try_from(code.len())
                        .map_err(|_| Error::Invalid("task length overflow"))?,
                )?;
            }
        }
        match self.weight {
            None => sink.bytes(&[0])?,
            Some(weight) => {
                sink.bytes(&[1])?;
                sink.u32(weight.memory.tag())?;
                sink.count(weight.bytes.len())?;
                sink.bytes(weight.bytes)?;
            }
        }
        for slots in [self.stacks, self.slots] {
            sink.count(slots.len())?;
            for slot in slots {
                sink.u32(slot.memory.tag())?;
                sink.u64(slot.bytes)?;
            }
        }
        for indices in [self.inputs, self.outputs] {
            sink.count(indices.len())?;
            for &index in indices {
                sink.u32(index)?;
            }
        }
        sink.u32(0)?; // profile depth
        sink.count(self.chunks.len())?;
        for _ in self.chunks {
            sink.count(0)?;
        } // empty profile spans
        for chunk in self.chunks {
            for code in chunk.clusters {
                sink.align()?;
                sink.bytes(code)?;
            }
        }
        sink.align()
    }
}

struct Sink<'a> {
    output: Option<&'a mut [u8]>,
    at: usize,
}

impl Sink<'_> {
    fn bytes(&mut self, bytes: &[u8]) -> Result<()> {
        let end = self
            .at
            .checked_add(bytes.len())
            .ok_or(Error::Invalid("image size overflow"))?;
        if let Some(output) = &mut self.output {
            output[self.at..end].copy_from_slice(bytes);
        }
        self.at = end;
        Ok(())
    }

    fn u32(&mut self, value: u32) -> Result<()> {
        self.bytes(&value.to_le_bytes())
    }

    fn u64(&mut self, value: u64) -> Result<()> {
        self.bytes(&value.to_le_bytes())
    }

    fn count(&mut self, value: usize) -> Result<()> {
        self.u64(
            u64::try_from(value)
                .map_err(|_| Error::Invalid("image length exceeds u64"))?,
        )
    }

    fn align(&mut self) -> Result<()> {
        let end = self
            .at
            .checked_next_multiple_of(TASK_ALIGN)
            .ok_or(Error::Invalid("image alignment overflow"))?;
        if let Some(output) = &mut self.output {
            output[self.at..end].fill(0);
        }
        self.at = end;
        Ok(())
    }
}
