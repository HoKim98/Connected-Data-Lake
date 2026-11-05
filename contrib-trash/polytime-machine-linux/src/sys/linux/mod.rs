//! Linux `bpf` ownership without a C runtime.

mod data;
mod environment;
mod machine;
mod syscall;

use ::alloc::{string::String, vec, vec::Vec};
use ::core::mem::size_of;
use ::std::{
    fs, io,
    os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd},
    path::Path,
};

use ::wasm_direct_core::{error::bail, result::Result};

use crate::Program;

pub use self::{
    data::DataUpdate,
    environment::{LinuxEnvironment, Opening},
    machine::LinuxMachine,
};
use crate::consts::sys::linux::{
    ATTRIBUTE_BYTES, BPF_ATTACH_TYPE_XDP, BPF_LINK_CREATE, BPF_PROG_LOAD,
    BPF_PROG_TEST_RUN, LICENSE, LOG_BYTES,
};

/// Which Linux kernel checker context an eBPF image is loaded for.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum ProgramType {
    /// A classic socket-filter context.
    SocketFilter = 1,
    /// An XDP packet context.
    Xdp = 6,
    /// Kernel-subsystem callbacks with a typed BTF attachment.
    StructOps = 27,
}

/// The module BTF and callback selected by a kernel subsystem.
pub struct StructOpsTarget<'a> {
    pub btf: BorrowedFd<'a>,
    pub type_id: u32,
    pub member: u32,
}

/// Which XDP attachment mode Linux is asked to use.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(u32)]
pub enum XdpMode {
    /// Let the kernel choose the implementation.
    #[default]
    Generic = 0,
    /// Require the native driver implementation.
    Driver = 1 << 2,
    /// Require the generic skb implementation.
    Skb = 1 << 1,
    /// Require the hardware-offloaded implementation.
    Hardware = 1 << 3,
}

/// Everything a checked load is handed.
pub struct Load<'a> {
    /// The emitted eBPF image.
    pub program: &'a Program,
    /// The kernel checker context the image is written for.
    pub program_type: ProgramType,
}

/// Everything one `BPF_PROG_TEST_RUN` invocation is handed.
pub struct ProgramRun<'a> {
    /// Packet or context bytes passed to the program.
    pub input: &'a [u8],
    /// How many times Linux repeats the program in one call.
    pub repeat: u32,
}

/// What Linux reports after a program run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProgramRunOutput {
    /// The bytes the program left in the output buffer.
    pub bytes: Vec<u8>,
    /// Kernel-reported execution duration in nanoseconds.
    pub duration_ns: u32,
    /// The program's `r0` value.
    pub return_value: u32,
}

/// An interface resolved through Linux sysfs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Interface {
    index: u32,
    name: String,
}

impl Interface {
    /// Resolves a Linux interface name to its stable kernel index.
    pub fn named(name: &str) -> Result<Self> {
        if name.is_empty() || name.contains('/') {
            bail!(
                InvalidInput,
                "{name:?} falls outside the Linux interface name form"
            )
        }
        let path = Path::new("/sys/class/net").join(name).join("ifindex");
        let text = fs::read_to_string(path)?;
        let index = text.trim().parse::<u32>().map_err(|_| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidData,
            )
        })?;
        if index == 0 {
            bail!(InvalidData, "Linux reports interface {name} at index zero")
        }
        Ok(Self {
            index,
            name: String::from(name),
        })
    }

    /// Takes an index from a trusted netlink inventory.
    pub fn indexed(index: u32) -> Result<Self> {
        if index == 0 {
            bail!(InvalidInput, "interface index zero names no device")
        }
        Ok(Self {
            index,
            name: String::new(),
        })
    }

    /// Answers the kernel interface index.
    #[inline]
    pub const fn index(&self) -> u32 {
        self.index
    }

    /// Answers the name used to resolve this interface, where there was one.
    #[inline]
    pub fn name(&self) -> Option<&str> {
        (!self.name.is_empty()).then_some(self.name.as_str())
    }
}

/// Everything an XDP link creation is handed.
pub struct AttachXdp<'a> {
    /// The interface the link belongs to.
    pub interface: &'a Interface,
    /// The XDP implementation Linux must select.
    pub mode: XdpMode,
}

/// One kernel-accepted Linux eBPF program.
#[derive(Debug)]
pub struct LinuxProgram {
    descriptor: OwnedFd,
    data: Option<data::DataMap>,
    program_type: ProgramType,
}

impl LinuxProgram {
    /// Loads and kernel-checks one emitted image.
    #[::wasm_direct_core::tracing::instrument(
        name = "linux_bpf_load",
        level = Level::INFO,
        fields(program_type = ?request.program_type),
        err(Display),
    )]
    pub fn load(request: Load<'_>) -> Result<Self> {
        Self::load_inner(request, None, None)
    }

    pub fn load_offloaded(request: Load<'_>, interface: &Interface) -> Result<Self> {
        if request.program_type != ProgramType::Xdp {
            bail!(InvalidInput, "device offload uses an XDP program")
        }
        Self::load_inner(request, None, Some(interface.index()))
    }

    pub fn attach_automatic(program: &Program, interface: &Interface) -> Result<AutomaticXdp> {
        let mut attempts = Vec::new();
        let mut failure = None;
        for mode in [XdpMode::Hardware, XdpMode::Driver, XdpMode::Skb] {
            let request = Load { program, program_type: ProgramType::Xdp };
            let loaded = if mode == XdpMode::Hardware { Self::load_offloaded(request, interface) } else { Self::load(request) };
            match loaded.and_then(|program| program.attach_xdp(AttachXdp { interface, mode }).map(|link| (program, link))) {
                Ok((program, link)) => return Ok(AutomaticXdp { link, program, attempts }),
                Err(error) => {
                    attempts.push((mode, ::alloc::format!("{error}")));
                    failure = Some(error);
                }
            }
        }
        Err(failure.expect("three XDP placements were attempted"))
    }

    /// Loads a typed callback through the subsystem's kernel admission hook.
    pub fn load_struct_ops(
        program: &Program,
        target: StructOpsTarget<'_>,
    ) -> Result<Self> {
        Self::load_inner(
            Load {
                program,
                program_type: ProgramType::StructOps,
            },
            Some(target),
            None,
        )
    }

    fn load_inner(
        request: Load<'_>,
        target: Option<StructOpsTarget<'_>>,
        interface: Option<u32>,
    ) -> Result<Self> {
        let Load {
            program,
            program_type,
        } = request;
        let data = program
            .linked_data()
            .map(|data| data::DataMap::create(data, interface))
            .transpose()?;
        let mut instructions = program.instructions().to_vec();
        if let (Some(linked), Some(map)) =
            (program.linked_data(), data.as_ref())
        {
            for relocation in &linked.relocations {
                let word = &mut instructions[relocation.instruction];
                word.registers |= 0x20; // BPF_PSEUDO_MAP_VALUE, a source marker.
                word.immediate = map.descriptor();
                instructions[relocation.instruction + 1].immediate =
                    relocation.data_offset.cast_signed();
            }
        }
        let code: Vec<_> =
            instructions.iter().flat_map(|word| word.bytes()).collect();
        let count =
            u32::try_from(program.instructions().len()).map_err(|_| {
                ::wasm_direct_core::error::Error::from_kind(
                    ::wasm_direct_core::error::ErrorKind::OutOfMemory,
                )
            })?;
        let mut attribute = [0_u8; ATTRIBUTE_BYTES];
        let mut log = vec![0_u8; LOG_BYTES];
        #[allow(
            clippy::as_conversions,
            reason = "the `repr(u32)` discriminant is the kernel's program type"
        )]
        let kind = program_type as u32;
        write_u32(Write32 {
            buffer: &mut attribute,
            offset: 0,
            value: kind,
        })?;
        write_u32(Write32 {
            buffer: &mut attribute,
            offset: 4,
            value: count,
        })?;
        write_pointer(WritePointer {
            buffer: &mut attribute,
            offset: 8,
            address: code.as_ptr().addr(),
        })?;
        write_pointer(WritePointer {
            buffer: &mut attribute,
            offset: 16,
            address: LICENSE.as_ptr().addr(),
        })?;
        write_u32(Write32 {
            buffer: &mut attribute,
            offset: 24,
            value: 1,
        })?;
        write_u32(Write32 {
            buffer: &mut attribute,
            offset: 28,
            value: u32::try_from(log.len()).map_err(|_| {
                ::wasm_direct_core::error::Error::from_kind(
                    ::wasm_direct_core::error::ErrorKind::OutOfMemory,
                )
            })?,
        })?;
        write_pointer(WritePointer {
            buffer: &mut attribute,
            offset: 32,
            address: log.as_mut_ptr().addr(),
        })?;

        if let Some(interface) = interface {
            write_u32(Write32 { buffer: &mut attribute, offset: 64, value: interface })?;
        }
        if let Some(target) = target {
            write_u32(Write32 {
                buffer: &mut attribute,
                offset: 68,
                value: target.member,
            })?;
            write_u32(Write32 {
                buffer: &mut attribute,
                offset: 108,
                value: target.type_id,
            })?;
            write_u32(Write32 {
                buffer: &mut attribute,
                offset: 112,
                value: u32::try_from(target.btf.as_raw_fd()).map_err(|_| {
                    ::wasm_direct_core::error::Error::from_kind(
                        ::wasm_direct_core::error::ErrorKind::InvalidInput,
                    )
                })?,
            })?;
        }
        let descriptor = call_bpf(BpfCall {
            command: BPF_PROG_LOAD,
            attribute: &mut attribute,
        })
        .map_err(|error| {
            ::wasm_direct_core::tracing::error!(
                %error,
                checker = %checker_log(&log),
                "the Linux kernel checker stopped an eBPF program"
            );
            map_system_error(error)
        })?;
        let descriptor = i32::try_from(descriptor).map_err(|_| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidData,
            )
        })?;
        // SAFETY: `BPF_PROG_LOAD` returned this new descriptor and ownership
        // stays inside this call.
        let descriptor = unsafe { OwnedFd::from_raw_fd(descriptor) };
        Ok(Self {
            descriptor,
            data,
            program_type,
        })
    }

    /// Reads the current complete linked allocation from its Linux map.
    pub fn read_data(&self) -> Result<Vec<u8>> {
        let Some(data) = self.data.as_ref() else {
            bail!(InvalidInput, "this program has no linked data")
        };
        data.read()
    }

    /// Replaces the complete allocation, preserving its address and size.
    ///
    /// Callers must serialize this operation with execution when they require
    /// a coherent snapshot; a Linux array-map update stays outside every guest
    /// transaction.
    pub fn update_data(&mut self, request: DataUpdate<'_>) -> Result<()> {
        let Some(data) = self.data.as_ref() else {
            bail!(InvalidInput, "this program has no linked data")
        };
        data.update(request)
    }

    /// Restores this load's original data before a fresh execution sample.
    pub fn reset_data(&mut self) -> Result<()> {
        let Some(data) = self.data.as_ref() else {
            bail!(InvalidInput, "this program has no linked data")
        };
        data.reset()
    }

    /// Answers whether this load carries a linked-data allocation.
    #[inline]
    pub const fn carries_data(&self) -> bool {
        self.data.is_some()
    }

    /// Answers the kernel checker context this descriptor was loaded for.
    #[inline]
    pub const fn program_type(&self) -> ProgramType {
        self.program_type
    }

    /// Executes a kernel-accepted program through the kernel program-run
    /// boundary.
    pub fn run(&self, request: ProgramRun<'_>) -> Result<ProgramRunOutput> {
        let ProgramRun { input, repeat } = request;
        let capacity = input.len().max(1).saturating_mul(2);
        let mut output = vec![0_u8; capacity];
        let mut attribute = [0_u8; ATTRIBUTE_BYTES];
        let input_len = u32::try_from(input.len()).map_err(|_| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        let output_len = u32::try_from(output.len()).map_err(|_| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        let descriptor =
            u32::try_from(self.descriptor.as_raw_fd()).map_err(|_| {
                ::wasm_direct_core::error::Error::from_kind(
                    ::wasm_direct_core::error::ErrorKind::InvalidData,
                )
            })?;
        write_u32(Write32 {
            buffer: &mut attribute,
            offset: 0,
            value: descriptor,
        })?;
        write_u32(Write32 {
            buffer: &mut attribute,
            offset: 8,
            value: input_len,
        })?;
        write_u32(Write32 {
            buffer: &mut attribute,
            offset: 12,
            value: output_len,
        })?;
        write_pointer(WritePointer {
            buffer: &mut attribute,
            offset: 16,
            address: input.as_ptr().addr(),
        })?;
        write_pointer(WritePointer {
            buffer: &mut attribute,
            offset: 24,
            address: output.as_mut_ptr().addr(),
        })?;
        write_u32(Write32 {
            buffer: &mut attribute,
            offset: 32,
            value: repeat.max(1),
        })?;
        call_bpf(BpfCall {
            command: BPF_PROG_TEST_RUN,
            attribute: &mut attribute,
        })
        .map_err(map_system_error)?;
        let written = usize::try_from(read_u32(Read32 {
            buffer: &attribute,
            offset: 12,
        })?)
        .map_err(|_| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidData,
            )
        })?;
        if written > output.len() {
            bail!(
                InvalidData,
                "Linux reports {written} output bytes into a {}-byte buffer",
                output.len(),
            )
        }
        output.truncate(written);
        Ok(ProgramRunOutput {
            bytes: output,
            duration_ns: read_u32(Read32 {
                buffer: &attribute,
                offset: 36,
            })?,
            return_value: read_u32(Read32 {
                buffer: &attribute,
                offset: 4,
            })?,
        })
    }

    /// Attaches this program through an owned `BPF_LINK_CREATE` descriptor.
    pub fn attach_xdp(&self, request: AttachXdp<'_>) -> Result<XdpLink> {
        if self.program_type != ProgramType::Xdp {
            bail!(InvalidInput, "an XDP link belongs to an XDP program alone")
        }
        let AttachXdp { interface, mode } = request;
        let mut attribute = [0_u8; ATTRIBUTE_BYTES];
        let descriptor =
            u32::try_from(self.descriptor.as_raw_fd()).map_err(|_| {
                ::wasm_direct_core::error::Error::from_kind(
                    ::wasm_direct_core::error::ErrorKind::InvalidData,
                )
            })?;
        write_u32(Write32 {
            buffer: &mut attribute,
            offset: 0,
            value: descriptor,
        })?;
        write_u32(Write32 {
            buffer: &mut attribute,
            offset: 4,
            value: interface.index(),
        })?;
        write_u32(Write32 {
            buffer: &mut attribute,
            offset: 8,
            value: BPF_ATTACH_TYPE_XDP,
        })?;
        #[allow(
            clippy::as_conversions,
            reason = "the `repr(u32)` discriminant is the kernel's XDP flag"
        )]
        let flags = mode as u32;
        write_u32(Write32 {
            buffer: &mut attribute,
            offset: 12,
            value: flags,
        })?;
        let descriptor = call_bpf(BpfCall {
            command: BPF_LINK_CREATE,
            attribute: &mut attribute,
        })
        .map_err(map_system_error)?;
        let descriptor = i32::try_from(descriptor).map_err(|_| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidData,
            )
        })?;
        // SAFETY: `BPF_LINK_CREATE` returned this new descriptor and ownership
        // stays inside this call.
        let descriptor = unsafe { OwnedFd::from_raw_fd(descriptor) };
        Ok(XdpLink {
            descriptor,
            interface_index: interface.index(),
            mode,
        })
    }
}

pub struct AutomaticXdp {
    pub link: XdpLink,
    pub program: LinuxProgram,
    pub attempts: Vec<(XdpMode, String)>,
}

/// One live XDP attachment; dropping it atomically detaches the program.
#[derive(Debug)]
pub struct XdpLink {
    descriptor: OwnedFd,
    interface_index: u32,
    mode: XdpMode,
}

impl XdpLink {
    /// Answers the attached Linux interface index.
    #[inline]
    pub const fn interface_index(&self) -> u32 {
        self.interface_index
    }

    /// Answers the selected XDP implementation.
    #[inline]
    pub const fn mode(&self) -> XdpMode {
        self.mode
    }

    /// Answers the owned descriptor for pollers that need it.
    #[inline]
    pub fn descriptor(&self) -> &OwnedFd {
        &self.descriptor
    }
}

struct BpfCall<'a> {
    command: usize,
    attribute: &'a mut [u8],
}

fn call_bpf(request: BpfCall<'_>) -> io::Result<usize> {
    let BpfCall { command, attribute } = request;
    // SAFETY: every caller builds the command-specific prefix of `bpf_attr`
    // in `attribute`, and referenced buffers remain live across this call.
    let result = unsafe {
        syscall::bpf(syscall::Bpf {
            command,
            attribute: attribute.as_mut_ptr(),
            size: attribute.len(),
        })
    };
    if result < 0 {
        let errno = i32::try_from(result.saturating_neg()).unwrap_or(i32::MAX);
        Err(io::Error::from_raw_os_error(errno))
    } else {
        usize::try_from(result).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid bpf result")
        })
    }
}

fn map_system_error(error: io::Error) -> ::wasm_direct_core::error::Error {
    error.into()
}

/// The kernel checker log up to its terminating NUL, as text.
fn checker_log(log: &[u8]) -> String {
    let end = log.iter().position(|byte| *byte == 0).unwrap_or(log.len());
    String::from_utf8_lossy(&log[..end]).into_owned()
}

struct WritePointer<'a> {
    buffer: &'a mut [u8],
    offset: usize,
    address: usize,
}

fn write_pointer(request: WritePointer<'_>) -> Result<()> {
    let WritePointer {
        buffer,
        offset,
        address,
    } = request;
    let address = u64::try_from(address).map_err(|_| {
        ::wasm_direct_core::error::Error::from_kind(
            ::wasm_direct_core::error::ErrorKind::InvalidInput,
        )
    })?;
    write_u64(Write64 {
        buffer,
        offset,
        value: address,
    })
}

struct Write32<'a> {
    buffer: &'a mut [u8],
    offset: usize,
    value: u32,
}

fn write_u32(request: Write32<'_>) -> Result<()> {
    let Write32 {
        buffer,
        offset,
        value,
    } = request;
    let Some(field) =
        buffer.get_mut(offset..offset.saturating_add(size_of::<u32>()))
    else {
        bail!(InvalidInput, "a Linux bpf attribute has no u32 at {offset}")
    };
    field.copy_from_slice(&value.to_ne_bytes());
    Ok(())
}

struct Write64<'a> {
    buffer: &'a mut [u8],
    offset: usize,
    value: u64,
}

fn write_u64(request: Write64<'_>) -> Result<()> {
    let Write64 {
        buffer,
        offset,
        value,
    } = request;
    let Some(field) =
        buffer.get_mut(offset..offset.saturating_add(size_of::<u64>()))
    else {
        bail!(InvalidInput, "a Linux bpf attribute has no u64 at {offset}")
    };
    field.copy_from_slice(&value.to_ne_bytes());
    Ok(())
}

struct Read32<'a> {
    buffer: &'a [u8],
    offset: usize,
}

fn read_u32(request: Read32<'_>) -> Result<u32> {
    let Read32 { buffer, offset } = request;
    let Some(field) =
        buffer.get(offset..offset.saturating_add(size_of::<u32>()))
    else {
        bail!(InvalidInput, "a Linux bpf attribute has no u32 at {offset}")
    };
    let field: [u8; size_of::<u32>()] = field.try_into().map_err(|_| {
        ::wasm_direct_core::error::Error::from_kind(
            ::wasm_direct_core::error::ErrorKind::InvalidData,
        )
    })?;
    Ok(u32::from_ne_bytes(field))
}
