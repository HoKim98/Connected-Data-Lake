//! Linux `bpf` ownership without a C runtime.

mod syscall;

use ::alloc::{string::String, vec, vec::Vec};
use ::core::mem::size_of;
use ::std::{
    fs, io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    path::Path,
};

use ::wasm_direct_core::{error::bail, result::Result};

use crate::Program;

const ATTRIBUTE_BYTES: usize = 160;
const BPF_ATTACH_TYPE_XDP: u32 = 37;
const BPF_LINK_CREATE: usize = 28;
const BPF_PROG_LOAD: usize = 5;
const BPF_PROG_TEST_RUN: usize = 10;
const LICENSE: &[u8] = b"GPL\0";
const LOG_BYTES: usize = 64 * 1024;

/// Which Linux verifier context an eBPF image is loaded for.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum ProgramType {
    /// A classic socket-filter context.
    SocketFilter = 1,
    /// An XDP packet context.
    Xdp = 6,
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

/// Everything a verifier load is handed.
pub struct Load<'a> {
    /// The emitted eBPF image.
    pub program: &'a Program,
    /// The verifier context the image is written for.
    pub program_type: ProgramType,
}

/// Everything one `BPF_PROG_TEST_RUN` invocation is handed.
pub struct TestRun<'a> {
    /// Packet or context bytes passed to the program.
    pub input: &'a [u8],
    /// How many times Linux repeats the program in one call.
    pub repeat: u32,
}

/// What Linux reports after a program test run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TestRunOutput {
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
            bail!(InvalidInput, "{name:?} is not one Linux interface name")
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

/// One verifier-accepted Linux eBPF program.
#[derive(Debug)]
pub struct LinuxProgram {
    descriptor: OwnedFd,
    program_type: ProgramType,
}

impl LinuxProgram {
    /// Loads and verifies one emitted image.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "linux_bpf_load",
        level = tracing::Level::INFO,
        skip(request),
        fields(program_type = ?request.program_type),
        err(Display),
    ))]
    pub fn load(request: Load<'_>) -> Result<Self> {
        let Load {
            program,
            program_type,
        } = request;
        let code = program.encode();
        let count =
            u32::try_from(program.instructions().len()).map_err(|_| {
                ::wasm_direct_core::error::Error::from_kind(
                    ::wasm_direct_core::error::ErrorKind::OutOfMemory,
                )
            })?;
        let mut attribute = [0_u8; ATTRIBUTE_BYTES];
        let mut log = vec![0_u8; LOG_BYTES];
        write_u32(&mut attribute, 0, program_type as u32)?;
        write_u32(&mut attribute, 4, count)?;
        write_pointer(&mut attribute, 8, code.as_ptr().addr())?;
        write_pointer(&mut attribute, 16, LICENSE.as_ptr().addr())?;
        write_u32(&mut attribute, 24, 1)?;
        write_u32(&mut attribute, 28, LOG_BYTES as u32)?;
        write_pointer(&mut attribute, 32, log.as_mut_ptr().addr())?;

        let descriptor = call_bpf(BPF_PROG_LOAD, &mut attribute).map_err(|error| {
            #[cfg(feature = "tracing")]
            ::tracing::error!(%error, verifier = %verifier_log(&log), "Linux refused an eBPF program");
            #[cfg(not(feature = "tracing"))]
            let _ = error;
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::PermissionDenied,
            )
        })?;
        let descriptor = i32::try_from(descriptor).map_err(|_| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidData,
            )
        })?;
        // SAFETY: `BPF_PROG_LOAD` returned this new descriptor and ownership
        // has not crossed another boundary.
        let descriptor = unsafe { OwnedFd::from_raw_fd(descriptor) };
        Ok(Self {
            descriptor,
            program_type,
        })
    }

    /// Answers the verifier context this descriptor was loaded for.
    #[inline]
    pub const fn program_type(&self) -> ProgramType {
        self.program_type
    }

    /// Executes a verifier-accepted program through the kernel test boundary.
    pub fn test_run(&self, request: TestRun<'_>) -> Result<TestRunOutput> {
        let TestRun { input, repeat } = request;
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
        write_u32(&mut attribute, 0, descriptor)?;
        write_u32(&mut attribute, 8, input_len)?;
        write_u32(&mut attribute, 12, output_len)?;
        write_pointer(&mut attribute, 16, input.as_ptr().addr())?;
        write_pointer(&mut attribute, 24, output.as_mut_ptr().addr())?;
        write_u32(&mut attribute, 32, repeat.max(1))?;
        call_bpf(BPF_PROG_TEST_RUN, &mut attribute)
            .map_err(map_system_error)?;
        let written =
            usize::try_from(read_u32(&attribute, 12)?).map_err(|_| {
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
        Ok(TestRunOutput {
            bytes: output,
            duration_ns: read_u32(&attribute, 36)?,
            return_value: read_u32(&attribute, 4)?,
        })
    }

    /// Attaches this program through an owned `BPF_LINK_CREATE` descriptor.
    pub fn attach_xdp(&self, request: AttachXdp<'_>) -> Result<XdpLink> {
        if self.program_type != ProgramType::Xdp {
            bail!(InvalidInput, "only an XDP program can own an XDP link")
        }
        let AttachXdp { interface, mode } = request;
        let mut attribute = [0_u8; ATTRIBUTE_BYTES];
        let descriptor =
            u32::try_from(self.descriptor.as_raw_fd()).map_err(|_| {
                ::wasm_direct_core::error::Error::from_kind(
                    ::wasm_direct_core::error::ErrorKind::InvalidData,
                )
            })?;
        write_u32(&mut attribute, 0, descriptor)?;
        write_u32(&mut attribute, 4, interface.index())?;
        write_u32(&mut attribute, 8, BPF_ATTACH_TYPE_XDP)?;
        write_u32(&mut attribute, 12, mode as u32)?;
        let descriptor = call_bpf(BPF_LINK_CREATE, &mut attribute)
            .map_err(map_system_error)?;
        let descriptor = i32::try_from(descriptor).map_err(|_| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidData,
            )
        })?;
        // SAFETY: `BPF_LINK_CREATE` returned this new descriptor and ownership
        // has not crossed another boundary.
        let descriptor = unsafe { OwnedFd::from_raw_fd(descriptor) };
        Ok(XdpLink {
            descriptor,
            interface_index: interface.index(),
            mode,
        })
    }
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

fn call_bpf(command: usize, attribute: &mut [u8]) -> io::Result<usize> {
    // SAFETY: every caller builds the command-specific prefix of `bpf_attr`
    // in `attribute`, and referenced buffers remain live across this call.
    let result = unsafe {
        syscall::bpf(command, attribute.as_mut_ptr(), attribute.len())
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

fn map_system_error(_error: io::Error) -> ::wasm_direct_core::error::Error {
    ::wasm_direct_core::error::Error::from_kind(
        ::wasm_direct_core::error::ErrorKind::PermissionDenied,
    )
}

#[cfg(feature = "tracing")]
fn verifier_log(log: &[u8]) -> String {
    let end = log.iter().position(|byte| *byte == 0).unwrap_or(log.len());
    String::from_utf8_lossy(&log[..end]).into_owned()
}

fn write_pointer(
    buffer: &mut [u8],
    offset: usize,
    address: usize,
) -> Result<()> {
    let address = u64::try_from(address).map_err(|_| {
        ::wasm_direct_core::error::Error::from_kind(
            ::wasm_direct_core::error::ErrorKind::InvalidInput,
        )
    })?;
    write_u64(buffer, offset, address)
}

fn write_u32(buffer: &mut [u8], offset: usize, value: u32) -> Result<()> {
    let Some(field) =
        buffer.get_mut(offset..offset.saturating_add(size_of::<u32>()))
    else {
        bail!(InvalidInput, "a Linux bpf attribute has no u32 at {offset}")
    };
    field.copy_from_slice(&value.to_ne_bytes());
    Ok(())
}

fn write_u64(buffer: &mut [u8], offset: usize, value: u64) -> Result<()> {
    let Some(field) =
        buffer.get_mut(offset..offset.saturating_add(size_of::<u64>()))
    else {
        bail!(InvalidInput, "a Linux bpf attribute has no u64 at {offset}")
    };
    field.copy_from_slice(&value.to_ne_bytes());
    Ok(())
}

fn read_u32(buffer: &[u8], offset: usize) -> Result<u32> {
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
