//! Kernel execution for the downloadable sigBPF program type (PTYPE C0h).
//! Bytes 0..4 are SIGB and bytes 4..8 select holding (0), paired (1), or
//! generated (2). Fixed members append the emitted eBPF image. Generated
//! members append a clause count, an instruction count, 176-byte clauses,
//! and eight-byte instructions; each count occupies four little-endian bytes.
//! CPARAM1 and CPARAM2 supply the first two scalar arguments. PDATA supplies
//! up to three little-endian scalar words. The descriptor advertises this ABI.
//! PTYPE C1h uses a SIGM image header and borrows rows from a declared SLM
//! range. CPARAM1 packs a range ID and byte offset; CPARAM2 packs row count and
//! stride in its low and high words. Each row has five input words and one
//! output.

use alloc::{
    boxed::Box,
    string::{String, ToString},
    sync::Arc,
    vec,
    vec::Vec,
};
use core::{
    ptr,
    sync::atomic::{AtomicPtr, Ordering},
};
use std::{
    io,
    os::fd::{AsFd, OwnedFd},
    path::Path,
};

use wasm_direct_core::primitive::{Primitive, SplitPrimitive};

use crate::consts;
use crate::{
    Memory,
    compute::{
        Access, Runtime, SIGBPF_FRAME_PROGRAM_TYPE, SIGBPF_MEMORY_PROGRAM_TYPE,
        SIGBPF_PROGRAM_TYPE,
    },
    wire::Status,
};

pub mod attach;
pub mod events;
pub mod frame;
pub mod offload;
pub mod shared;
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
    _registration: Registration,
    channel: u32,
    member: u32,
    memory: bool,
    work_limit: Option<u64>,
}

// Forward-only admitted images visit each instruction at most once. Calls
// and backward edges retain the worker path, including bounded loop images.
fn forward_work(image: &[u8]) -> Option<u64> {
    if image.is_empty() || image.len() % 8 != 0 {
        return None;
    }
    let instructions = image.len() / 8;
    let mut remaining = vec![0_u64; instructions + 1];
    for pc in (0..instructions).rev() {
        let instruction = &image[pc * 8..pc * 8 + 8];
        let code = instruction[0];
        if code == 0x18 {
            remaining[pc] = remaining.get(pc + 2)?.checked_add(1)?;
            continue;
        }
        let mut next = remaining[pc + 1];
        if code & 7 == 5 || code & 7 == 6 {
            if code & 0xf0 == 0x80 {
                return None;
            }
            if code == 0x95 {
                remaining[pc] = 1;
                continue;
            }
            let displacement = if code == 0x06 {
                i32::from_le_bytes(instruction[4..8].try_into().ok()?)
            } else {
                i32::from(i16::from_le_bytes(
                    instruction[2..4].try_into().ok()?,
                ))
            };
            let destination =
                (pc + 1).checked_add(usize::try_from(displacement).ok()?)?;
            let taken = *remaining.get(destination)?;
            next = if code & 0xf0 == 0 {
                taken
            } else {
                next.max(taken)
            };
        }
        remaining[pc] = next.checked_add(1)?;
    }
    Some(remaining[0])
}

enum Registration {
    Fixed(OwnedFd),
    Generated {
        _image: attach::Image,
    },
    Frame {
        image: attach::FrameImage,
        layout: frame::Layout,
    },
}

impl Drop for Registration {
    fn drop(&mut self) {
        if let Registration::Fixed(descriptor) = self {
            if let Err(error) = attach::detach(descriptor.as_fd()) {
                ::wasm_direct_core::tracing::warn!(
                    "failed to detach a registration: {error}"
                );
            }
        }
    }
}

struct FrameRequests(AtomicPtr<Vec<u64>>);

struct FrameRequest<'a> {
    owner: &'a FrameRequests,
    words: Option<Box<Vec<u64>>>,
}

impl FrameRequests {
    fn acquire(&self) -> FrameRequest<'_> {
        let pointer = self.0.swap(ptr::null_mut(), Ordering::Acquire);
        let words = if pointer.is_null() {
            Box::new(vec![0; 2050])
        } else {
            // The exchange transfers the sole owner of this initialized span.
            unsafe { Box::from_raw(pointer) }
        };
        FrameRequest {
            owner: self,
            words: Some(words),
        }
    }
}

impl Drop for FrameRequest<'_> {
    fn drop(&mut self) {
        let pointer = Box::into_raw(self.words.take().unwrap());
        if self
            .owner
            .0
            .compare_exchange(
                ptr::null_mut(),
                pointer,
                Ordering::Release,
                Ordering::Relaxed,
            )
            .is_err()
        {
            // A concurrent owner already filled the reusable slot.
            unsafe {
                drop(Box::from_raw(pointer));
            }
        }
    }
}

impl Drop for FrameRequests {
    fn drop(&mut self) {
        let pointer = *self.0.get_mut();
        if !pointer.is_null() {
            // The final owner retains the slot and every borrow has ended.
            unsafe {
                drop(Box::from_raw(pointer));
            }
        }
    }
}

pub struct Kernel {
    device: Arc<attach::Device>,
    frames: Arc<FrameRequests>,
    next_channel: u32,
    descriptors: [[u8; 32]; 3],
    diagnostic: String,
}

impl Kernel {
    pub fn open(path: &Path) -> io::Result<Self> {
        let device = attach::Device::open(path)?;
        let mut descriptor = [0; 32];
        descriptor[0] = SIGBPF_PROGRAM_TYPE;
        descriptor[8..12].copy_from_slice(b"SIGB");
        descriptor[12] = 5;
        descriptor[13] = 7;
        let mut memory = [0; 32];
        memory[0] = SIGBPF_MEMORY_PROGRAM_TYPE;
        memory[8..12].copy_from_slice(b"SIGM");
        memory[12] = 5;
        memory[13] = 1;
        memory[14] = u8::from_usize_or_max(MEMORY_ROW_BYTES);
        memory[15] = 7;
        let mut frame = [0; 32];
        frame[0] = SIGBPF_FRAME_PROGRAM_TYPE;
        frame[8..12].copy_from_slice(b"SIGF");
        frame[12] = 128;
        frame[13] = 8;
        frame[14] = 1;
        frame[15] = self::frame::STREAM_HEADER_WORDS as u8;
        frame[16] = 8;
        Ok(Self {
            device: Arc::new(device),
            frames: Arc::new(FrameRequests(AtomicPtr::new(ptr::null_mut()))),
            next_channel: 1,
            descriptors: [descriptor, memory, frame],
            diagnostic: String::new(),
        })
    }

    pub fn diagnostic(&self) -> &str {
        &self.diagnostic
    }

    fn activate_frame(
        &mut self,
        bytes: &[u8],
    ) -> Result<KernelProgram, Status> {
        let program =
            frame::Program::decode(bytes).map_err(|_| Status::PROGRAM_DATA)?;
        let mut log = vec![0; 4 << 20];
        for _ in 0..65535 {
            let channel = self.next_channel;
            self.next_channel = if channel == 65535 { 1 } else { channel + 1 };
            log.fill(0);
            match attach::attach_frame(
                &self.device,
                program.image,
                program.meaning,
                channel,
                program.layout.words,
                &program.ordering,
                &mut log,
            ) {
                Ok(image) => {
                    return Ok(KernelProgram {
                        _registration: Registration::Frame {
                            image,
                            layout: program.layout,
                        },
                        channel,
                        member: 0,
                        memory: true,
                        work_limit: forward_work(program.image),
                    });
                }
                Err(error)
                    if matches!(
                        error.raw_os_error(),
                        Some(consts::EBUSY | consts::EEXIST)
                    ) =>
                {
                    continue;
                }
                Err(error) => {
                    let length = log
                        .iter()
                        .position(|byte| *byte == 0)
                        .unwrap_or(log.len());
                    self.diagnostic = alloc::format!(
                        "{error}: {}",
                        String::from_utf8_lossy(&log[..length])
                    );
                    return Err(match error.raw_os_error() {
                        Some(
                            consts::EINVAL | consts::EACCES | consts::E2BIG,
                        ) => Status::PROGRAM_DATA,
                        _ => Status::INTERNAL,
                    });
                }
            }
        }
        Err(Status::INTERNAL)
    }

    /// An invocation owns its diagnostics while sharing the open kernel
    /// device. Admitted program descriptors remain owned by Execution.
    #[cfg(all(feature = "qemu", target_os = "linux"))]
    pub(crate) fn worker(&self) -> Self {
        Self {
            device: self.device.clone(),
            frames: self.frames.clone(),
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
        if kind == SIGBPF_FRAME_PROGRAM_TYPE
            || kind == 0 && bytes.starts_with(b"SIGF")
        {
            return self.activate_frame(bytes);
        }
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
        if member > 2 {
            return Err(Status::PROGRAM_DATA);
        }
        let (image, declarations) = if member == 2 {
            let count = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
            let instructions =
                u32::from_le_bytes(bytes[12..16].try_into().unwrap());
            if !(1..=64).contains(&count)
                || !(1..=65536).contains(&instructions)
            {
                return Err(Status::PROGRAM_DATA);
            }
            let start = 16 + count as usize * 176;
            if bytes.len() != start + instructions as usize * 8 {
                return Err(Status::PROGRAM_DATA);
            }
            (&bytes[start..], Some(&bytes[16..start]))
        } else {
            (&bytes[8..], None)
        };
        let mut log = vec![0u8; 65536];
        for _ in 0..65535 {
            let channel = self.next_channel;
            self.next_channel = if channel == 65535 { 1 } else { channel + 1 };
            log.fill(0);
            let admitted = if let Some(declarations) = declarations {
                attach::attach_generated(
                    &self.device,
                    image,
                    channel,
                    declarations,
                    &mut log,
                )
                .map(|image| Registration::Generated { _image: image })
            } else {
                attach::attach(image, member, channel, &mut log)
                    .map(Registration::Fixed)
            };
            let error = match admitted {
                Ok(registration) => {
                    return Ok(KernelProgram {
                        _registration: registration,
                        channel,
                        member,
                        memory,
                        work_limit: forward_work(image),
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
                consts::EINVAL | consts::EACCES | consts::E2BIG => {
                    Status::PROGRAM_DATA
                }
                _ => Status::INTERNAL,
            });
        }
        Err(Status::INTERNAL)
    }

    fn work_limit(
        &self,
        program: &KernelProgram,
        parameters: [u64; 2],
    ) -> Option<u64> {
        if matches!(program._registration, Registration::Frame { .. })
            && parameters[1].high_half() & frame::STREAM != 0
        {
            return None;
        }
        let rows = if program.memory {
            let count = parameters[1].low_half();
            let span = match &program._registration {
                Registration::Frame { layout, .. } => {
                    layout.span(count, parameters[1].high_half())?
                }
                _ => memory_span(count, parameters[1].high_half())?,
            };
            let maximum_span = if matches!(
                program._registration,
                Registration::Frame { .. }
            ) {
                16384
            } else {
                4096
            };
            if span > maximum_span {
                return None;
            }
            u64::from(count)
        } else {
            1
        };
        program.work_limit?.checked_add(64)?.checked_mul(rows)
    }

    fn execute<M: Memory>(
        &mut self,
        program: &KernelProgram,
        parameters: [u64; 2],
        memory: &mut Access<'_, M>,
    ) -> Result<u64, Status> {
        if let Registration::Frame { image, layout } = &program._registration {
            if memory.length(0) != Some(0)
                || parameters[0].low_half() == 0
                || parameters[0] >> 32 & 7 != 0
            {
                return Err(Status::FIELD);
            }
            let count = parameters[1].low_half();
            let stride = parameters[1].high_half();
            let stream = stride & frame::STREAM != 0;
            let length = if stream {
                layout.stream_span(count, stride)
            } else {
                layout.span(count, stride)
            }
            .ok_or(Status::FIELD)?;
            let rows = memory
                .bytes(parameters[0].low_half(), parameters[0] >> 32, length)
                .map_err(|_| Status::FIELD)?;
            let result = if stream {
                use std::sync::atomic::AtomicU64;
                if rows.as_ptr().addr() % core::mem::align_of::<AtomicU64>()
                    != 0
                {
                    return Err(Status::FIELD);
                }
                // The shared control extent uses atomic words in both owners.
                // Each request keeps its inputs fixed through its completion.
                let cells = unsafe {
                    core::slice::from_raw_parts(
                        rows.as_ptr().cast::<AtomicU64>(),
                        rows.len() / 8,
                    )
                };
                if cells[3].load(std::sync::atomic::Ordering::Acquire)
                    == shared::HOST_QUEUES
                {
                    shared::serve(
                        image,
                        cells,
                        count,
                        stride & !frame::STREAM,
                        *layout,
                    )
                } else {
                    image.serve_stream(
                        cells,
                        count,
                        stride & !frame::STREAM,
                        layout.carried,
                    )
                }
            } else {
                let mut request = self.frames.acquire();
                image.invoke_memory_buffered(
                    rows,
                    count,
                    stride,
                    layout.carried,
                    request.words.as_mut().unwrap().as_mut_slice(),
                )
            };
            return result.map_err(|error| {
                self.diagnostic = error.to_string();
                Status::INTERNAL
            });
        }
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
