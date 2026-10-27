//! Kernel execution for the downloadable sigBPF program type (PTYPE C0h).
//! The image is an eight-byte header followed by the emitted eBPF image:
//! bytes 0..4 are SIGB, and bytes 4..8 select holding (0) or paired (1).
//! CPARAM1 and CPARAM2 supply the first two scalar arguments. PDATA supplies
//! up to three little-endian scalar words. The descriptor advertises this ABI.
//! PTYPE C1h uses a SIGM image header and borrows rows from a declared SLM
//! range. CPARAM1 packs a range ID and byte offset; CPARAM2 packs row count and
//! stride in its low and high words. Each row has five input words and one
//! output.

use crate::{
    Memory,
    compute::{
        Access, Runtime, SIGBPF_MEMORY_PROGRAM_TYPE, SIGBPF_PROGRAM_TYPE,
    },
    wire::Status,
};
use alloc::{
    string::{String, ToString},
    sync::Arc,
    vec,
};
use std::{
    io,
    os::fd::{AsFd, OwnedFd},
    path::Path,
};
use wasm_direct_core::primitive::{Primitive, SplitPrimitive};

pub mod attach;
pub mod events;
pub mod offload;
#[cfg(feature = "subring")]
pub mod trace;

const MEMORY_ROW_BYTES: usize = 48;

fn memory_span(count: u32, stride: u32) -> Option<usize> {
    if count == 0 || count > 4096 || stride < 48 || stride & 7 != 0 {
        return None;
    }
    let length = usize::try_from(count - 1)
        .ok()?
        .checked_mul(usize::try_from(stride).ok()?)?
        .checked_add(MEMORY_ROW_BYTES)?;
    (length <= 1048576).then_some(length)
}

pub struct KernelProgram {
    descriptor: OwnedFd,
    channel: u32,
    member: u32,
    memory: bool,
}

impl Drop for KernelProgram {
    fn drop(&mut self) {
        let _ = attach::detach(self.descriptor.as_fd());
    }
}

pub struct Kernel {
    device: Arc<attach::Device>,
    next_channel: u32,
    descriptors: [[u8; 32]; 2],
    diagnostic: String,
}

impl Kernel {
    pub fn open(path: &Path) -> io::Result<Self> {
        let device = attach::Device::open(path)?;
        let mut descriptor = [0; 32];
        descriptor[0] = SIGBPF_PROGRAM_TYPE;
        descriptor[8..12].copy_from_slice(b"SIGB");
        descriptor[12] = 5;
        descriptor[13] = 3;
        let mut memory = [0; 32];
        memory[0] = SIGBPF_MEMORY_PROGRAM_TYPE;
        memory[8..12].copy_from_slice(b"SIGM");
        memory[12] = 5;
        memory[13] = 1;
        memory[14] = u8::from_usize_or_max(MEMORY_ROW_BYTES);
        memory[15] = 3;
        Ok(Self {
            device: Arc::new(device),
            next_channel: 1,
            descriptors: [descriptor, memory],
            diagnostic: String::new(),
        })
    }

    pub fn diagnostic(&self) -> &str {
        &self.diagnostic
    }

    /// An invocation owns its diagnostics while sharing the open kernel
    /// device. Admitted program descriptors remain owned by Execution.
    #[cfg(all(feature = "qemu", target_os = "linux"))]
    pub(crate) fn worker(&self) -> Self {
        Self {
            device: self.device.clone(),
            next_channel: 1,
            descriptors: self.descriptors,
            diagnostic: String::new(),
        }
    }
}

impl Runtime for Kernel {
    type Program = KernelProgram;

    fn discard_downloads(&mut self) {
        // Zero preserves UTF-8 and clears retained admission diagnostics.
        for byte in unsafe { self.diagnostic.as_bytes_mut() } {
            unsafe {
                core::ptr::write_volatile(byte, 0);
            }
        }
        self.diagnostic.clear();
    }

    fn program_types(&self) -> &[[u8; 32]] {
        &self.descriptors
    }

    fn activate(
        &mut self,
        kind: u8,
        bytes: &[u8],
    ) -> Result<KernelProgram, Status> {
        self.diagnostic.clear();
        let memory = kind == SIGBPF_MEMORY_PROGRAM_TYPE
            || kind == 0 && bytes.starts_with(b"SIGM");
        if kind != SIGBPF_PROGRAM_TYPE && kind != 0 && !memory {
            return Err(Status::PROGRAM_TYPE);
        }
        let magic = if memory { b"SIGM" } else { b"SIGB" };
        if bytes.len() < 16
            || !bytes.len().is_multiple_of(8)
            || &bytes[..4] != magic
        {
            return Err(Status::PROGRAM_DATA);
        }
        let member =
            u32::from_le_bytes(bytes[4..8].try_into().expect("sigBPF member"));
        if member > 1 {
            return Err(Status::PROGRAM_DATA);
        }
        let mut log = vec![0u8; 65536];
        for _ in 0..65535 {
            let channel = self.next_channel;
            self.next_channel = if channel == 65535 { 1 } else { channel + 1 };
            log.fill(0);
            let error =
                match attach::attach(&bytes[8..], member, channel, &mut log) {
                    Ok(descriptor) => {
                        return Ok(KernelProgram {
                            descriptor,
                            channel,
                            member,
                            memory,
                        });
                    }
                    Err(error) => error.raw_os_error().unwrap_or(22),
                };
            if error == 16 || error == 17 {
                continue;
            }
            let length = log.iter().position(|b| *b == 0).unwrap_or(log.len());
            self.diagnostic = alloc::format!(
                "{}: {}",
                io::Error::from_raw_os_error(error),
                String::from_utf8_lossy(&log[..length])
            );
            return Err(match error {
                // Activation reserves kernel execution resources. The 8Ah
                // command-specific status belongs to Load Program; resource
                // failures here use the common Internal Error status.
                libc::EINVAL | libc::EACCES | libc::E2BIG => {
                    Status::PROGRAM_DATA
                }
                _ => Status::INTERNAL,
            });
        }
        Err(Status::INTERNAL)
    }

    fn execute<M: Memory>(
        &mut self,
        program: &KernelProgram,
        parameters: [u64; 2],
        memory: &mut Access<'_, M>,
    ) -> Result<u64, Status> {
        if program.memory {
            if memory.length(0) != Some(0) {
                return Err(Status::FIELD);
            }
            let range = parameters[0].low_half();
            if range == 0 {
                return Err(Status::FIELD);
            }
            if (parameters[0] >> 32) & 7 != 0 {
                return Err(Status::FIELD);
            }
            let count = parameters[1].low_half();
            let stride = parameters[1].high_half();
            let length = memory_span(count, stride).ok_or(Status::FIELD)?;
            // CPARAM1 selects a range within an already admitted range set.
            // Its bounds are program parameters, distinct from the SQE RSID.
            let rows = memory
                .bytes(range, parameters[0] >> 32, length)
                .map_err(|_| Status::FIELD)?;
            if rows.as_ptr().addr() & 7 != 0 {
                return Err(Status::FIELD);
            }
            return attach::invoke_memory(
                &self.device,
                program.member,
                program.channel,
                rows,
                count,
                stride,
            )
            .map_err(|error| {
                self.diagnostic = error.to_string();
                Status::INTERNAL
            });
        }
        let length = memory.length(0).ok_or(Status::FIELD)?;
        if length > 24 {
            return Err(Status::FIELD);
        }
        let mut input = [0; 24];
        input[..length.to_usize_or_max()].copy_from_slice(memory.bytes(
            0,
            0,
            length.to_usize_or_max(),
        )?);
        let arguments = [
            parameters[0],
            parameters[1],
            u64::from_le_bytes(input[..8].try_into().expect("sigBPF argument")),
            u64::from_le_bytes(
                input[8..16].try_into().expect("sigBPF argument"),
            ),
            u64::from_le_bytes(
                input[16..24].try_into().expect("sigBPF argument"),
            ),
        ];
        attach::invoke(&self.device, program.member, program.channel, arguments)
            .map_err(|error| {
                self.diagnostic = error.to_string();
                Status::INTERNAL
            })
    }
}
