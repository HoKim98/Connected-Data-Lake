//! C entry points for a QEMU compute namespace. The owning device serializes
//! calls and lends its mapped command payload for the duration of each call.

use alloc::{boxed::Box, format, string::ToString, vec::Vec};
use core::{ffi::c_void, ptr, slice};
use std::{
    fs,
    io::{self, Read},
    panic::{AssertUnwindSafe, catch_unwind},
    path::Path,
};

use wasm_direct_core::primitive::{ShortPrimitive, U64Primitive};

use crate::{
    Memory,
    compute::{Execution, Firmware, Limits, Namespace},
    kernel::{Kernel, KernelProgram},
    slm,
    wire::{Command, Status},
};

enum Endpoint {
    Compute {
        namespace: Box<Namespace<Kernel>>,
        topology: Vec<(u32, u64)>,
        factory: Vec<(u16, Vec<u8>)>,
    },
    Memory(slm::Namespace),
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct Mapping {
    namespace: u32,
    group: u32,
    data: *mut u8,
    length: usize,
    generation: u64,
}

struct Invocation {
    execution: Execution<KernelProgram>,
    runtime: Kernel,
    mappings: Vec<Mapping>,
    data: *mut u8,
    length: usize,
    written: Vec<u32>,
}

fn topology(
    namespace: &mut Namespace<Kernel>,
    previous: &mut Vec<(u32, u64)>,
    mappings: &[Mapping],
    group: u32,
) {
    let current: Vec<_> = mappings
        .iter()
        .filter(|m| m.group == group)
        .map(|m| (m.namespace, m.generation))
        .collect();
    if *previous != current {
        namespace
            .replace_memory_namespaces(current.iter().map(|m| m.0).collect());
        *previous = current;
    }
}

/// Admit a command in the serialized device context. The caller retains the
/// payload, namespace, and mapped RAM until sigbpf_nvme_end, and serializes
/// memory commands against the worker while allowing program management.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sigbpf_nvme_begin(
    endpoint: *mut c_void,
    command: *const u8,
    data: *mut u8,
    length: usize,
    mappings: *const Mapping,
    count: usize,
    group: u32,
    invocation: *mut *mut c_void,
) -> u16 {
    if endpoint.is_null()
        || command.is_null()
        || invocation.is_null()
        || (length != 0 && data.is_null())
        || length > 1024 * 1024
        || count > 256
        || (count != 0 && mappings.is_null())
    {
        return Status::FIELD.0;
    }
    unsafe { invocation.write(ptr::null_mut()) };
    catch_unwind(AssertUnwindSafe(|| {
        let Endpoint::Compute {
            namespace,
            topology: previous,
            ..
        } = (unsafe { &mut *endpoint.cast::<Endpoint>() })
        else {
            return Status::FIELD.0;
        };
        let mappings = if count == 0 {
            &[]
        } else {
            unsafe { slice::from_raw_parts(mappings, count) }
        };
        if mappings
            .iter()
            .any(|m| m.data.is_null() || m.length > isize::MAX.unsigned_abs())
        {
            return Status::FIELD.0;
        }
        topology(namespace, previous, mappings, group);
        let command =
            Command::from_bytes(unsafe { &*command.cast::<[u8; 64]>() });
        let payload = if length == 0 {
            &[]
        } else {
            unsafe { slice::from_raw_parts(data, length) }
        };
        let execution = match namespace.begin(
            &command,
            payload,
            &LocalMemory(mappings, None),
        ) {
            Ok(execution) => execution,
            Err(status) => return status.0,
        };
        let job = Box::new(Invocation {
            execution,
            runtime: namespace.runtime().worker(),
            mappings: mappings.to_vec(),
            data,
            length,
            written: Vec::new(),
        });
        unsafe { invocation.write(Box::into_raw(job).cast()) };
        0
    }))
    .unwrap_or(Status::INTERNAL.0)
}

/// The owning device thread or one joined worker invokes this entry once.
/// The caller retains the invocation, payload, and memory through completion.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sigbpf_nvme_run(
    invocation: *mut c_void,
    result: *mut u64,
) -> u16 {
    if invocation.is_null() || result.is_null() {
        return Status::FIELD.0;
    }
    unsafe { result.write(0) };
    catch_unwind(AssertUnwindSafe(|| {
        let job = unsafe { &mut *invocation.cast::<Invocation>() };
        let data = if job.length == 0 {
            &mut []
        } else {
            unsafe { slice::from_raw_parts_mut(job.data, job.length) }
        };
        let completion = job.execution.run(
            &mut job.runtime,
            data,
            &mut LocalMemory(&job.mappings, Some(&mut job.written)),
        );
        unsafe { result.write(completion.result) };
        completion.status.0
    }))
    .unwrap_or(Status::INTERNAL.0)
}

/// Report the admitted program's forward execution bound for device scheduling.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sigbpf_nvme_work_limit(invocation: *const c_void) -> u64 {
    if invocation.is_null() {
        return u64::MAX;
    }
    let job = unsafe { &*invocation.cast::<Invocation>() };
    job.execution.work_limit(&job.runtime).unwrap_or(u64::MAX)
}

/// Inspect the admitted range set and the completed invocation's mutable loans.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sigbpf_nvme_access(
    invocation: *const c_void,
    namespace: u32,
) -> u8 {
    if invocation.is_null() {
        return 0;
    }
    let job = unsafe { &*invocation.cast::<Invocation>() };
    u8::from(job.execution.references(namespace))
        | (u8::from(job.written.contains(&namespace)) << 1)
}

/// Describe one retained memory range for the owning device scheduler.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sigbpf_nvme_span(
    invocation: *const c_void,
    index: usize,
    namespace: *mut u32,
    start: *mut u64,
    length: *mut u64,
) -> u8 {
    if invocation.is_null() || namespace.is_null() || start.is_null() || length.is_null() {
        return 2;
    }
    let job = unsafe { &*invocation.cast::<Invocation>() };
    let Some(range) = job.execution.memory_ranges().get(index) else { return 0; };
    // The invocation retains this immutable range set until end(). The caller
    // supplies three exclusive scalar output locations for this call.
    unsafe {
        namespace.write(range.namespace);
        start.write(range.start);
        length.write(u64::from(range.length));
    }
    1
}

/// Release the program and range loans after completion or joined cancellation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sigbpf_nvme_end(invocation: *mut c_void) {
    if !invocation.is_null() {
        unsafe { drop(Box::from_raw(invocation.cast::<Invocation>())) };
    }
}

struct LocalMemory<'a>(&'a [Mapping], Option<&'a mut Vec<u32>>);

impl LocalMemory<'_> {
    fn mapping(&self, namespace: u32) -> Option<&Mapping> {
        self.0.iter().find(|m| m.namespace == namespace)
    }

    fn address(
        &self,
        namespace: u32,
        start: u64,
        length: usize,
    ) -> Option<*mut u8> {
        let m = self.mapping(namespace)?;
        let start = usize::try_from(start).ok()?;
        if start.checked_add(length)? > m.length {
            return None;
        }
        Some(unsafe { m.data.add(start) })
    }
}

impl Memory for LocalMemory<'_> {
    fn length(&self, namespace: u32) -> Option<u64> {
        self.mapping(namespace).map(|m| m.length.to_u64())
    }

    fn bytes(
        &mut self,
        namespace: u32,
        start: u64,
        length: usize,
    ) -> Option<&mut [u8]> {
        let address = self.address(namespace, start, length)?;
        if length != 0 {
            if let Some(written) = self.1.as_mut() {
                if !written.contains(&namespace) {
                    written.push(namespace);
                }
            }
        }
        Some(unsafe { slice::from_raw_parts_mut(address, length) })
    }

    fn reachable(&self, source: u32, destination: u32) -> bool {
        match (self.mapping(source), self.mapping(destination)) {
            (Some(a), Some(b)) => a.group == b.group,
            _ => false,
        }
    }

    fn copy(
        &mut self,
        source: u32,
        start: u64,
        destination: u32,
        target: u64,
        length: usize,
    ) -> Option<()> {
        let from = self.address(source, start, length)?;
        let to = self.address(destination, target, length)?;
        if length != 0 {
            if let Some(written) = self.1.as_mut() {
                if !written.contains(&destination) {
                    written.push(destination);
                }
            }
        }
        unsafe {
            ptr::copy(from, to, length);
        }
        Some(())
    }
}

/// The operator supplies immutable device images outside the guest's NVMe
/// address space. Each namespace directory contains canonical PIND filenames,
/// such as `2/254.sigbpf`. Host commands retain the normal fixed-slot rules.
fn device_programs(
    namespace: u32,
    limits: Limits,
) -> io::Result<Vec<(u16, Vec<u8>)>> {
    let Some(root) = std::env::var_os("SIGBPF_DEVICE_PROGRAM_DIR") else {
        return Ok(Vec::new());
    };
    let root = Path::new(&root);
    if !root.metadata()?.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "device program directory",
        ));
    }
    let entries = match fs::read_dir(root.join(namespace.to_string())) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(Vec::new());
        }
        Err(error) => return Err(error),
    };
    let mut programs = Vec::new();
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let index = name
            .to_str()
            .and_then(|name| name.strip_suffix(".sigbpf"))
            .and_then(|name| name.parse::<u16>().ok())
            .filter(|index| *index < limits.program_slots)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "device program index",
                )
            })?;
        if name != format!("{index}.sigbpf").as_str()
            || !entry.file_type()?.is_file()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "device program image path",
            ));
        }
        let mut bytes = Vec::new();
        fs::File::open(entry.path())?
            .take(u64::from(limits.program_bytes) + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > limits.program_bytes.to_usize() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "device program image size",
            ));
        }
        programs.push((index, bytes));
    }
    Ok(programs)
}

#[unsafe(no_mangle)]
pub extern "C" fn sigbpf_nvme_open(namespace: u32, csi: u8) -> *mut c_void {
    catch_unwind(|| {
        let endpoint = if csi == slm::CSI {
            Endpoint::Memory(slm::Namespace::new(namespace).ok()?)
        } else if csi == crate::compute::CSI {
            let runtime = Kernel::open(Path::new("/dev/sigbpf")).ok()?;
            let limits = Limits::default();
            let factory = device_programs(namespace, limits).ok()?;
            let mut namespace =
                Namespace::new(namespace, limits, runtime, Vec::new()).ok()?;
            for (index, bytes) in &factory {
                namespace.device_program(*index, 0, 0, bytes.clone()).ok()?;
            }
            Endpoint::Compute {
                namespace: Box::new(namespace),
                topology: Vec::new(),
                factory,
            }
        } else {
            return None;
        };
        Some(Box::into_raw(Box::new(endpoint)).cast::<c_void>())
    })
    .ok()
    .flatten()
    .unwrap_or(ptr::null_mut())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sigbpf_nvme_close(endpoint: *mut c_void) {
    if !endpoint.is_null() {
        unsafe {
            drop(Box::from_raw(endpoint.cast::<Endpoint>()));
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sigbpf_nvme_reset(endpoint: *mut c_void) {
    if let Some(endpoint) = unsafe { endpoint.cast::<Endpoint>().as_mut() }
        && let Endpoint::Compute { namespace, .. } = endpoint
    {
        namespace.power_on();
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sigbpf_nvme_sanitize(endpoint: *mut c_void) -> u16 {
    match unsafe { endpoint.cast::<Endpoint>().as_mut() } {
        Some(Endpoint::Compute { namespace, .. }) => {
            namespace.sanitize().err().map_or(0, |status| status.0)
        }
        Some(Endpoint::Memory(_)) => 0,
        None => Status::FIELD.0,
    }
}

/// Stage device-defined compute microcode. The caller owns subsystem admission
/// throughout staging and installation. The image has a 64-byte SIGBFW01
/// header (revision at 8, byte length at 16, record count at 20), followed by
/// sorted 16-byte records (NSID, PIND, reserved, length, reserved) and
/// SIGB/SIGM programs. Firmware changes executable device programs through the
/// normal kernel admission path; the host service library retains its own
/// ownership.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sigbpf_nvme_firmware_prepare(
    endpoint: *mut c_void,
    data: *const u8,
    length: usize,
    namespaces: *const u32,
    count: usize,
    prepared: *mut *mut c_void,
) -> u16 {
    if endpoint.is_null()
        || prepared.is_null()
        || count == 0
        || count > 256
        || namespaces.is_null()
        || length > 16 * 1024 * 1024
        || (length != 0 && data.is_null())
    {
        return Status::FIELD.0;
    }
    unsafe { prepared.write(ptr::null_mut()) };
    catch_unwind(AssertUnwindSafe(|| {
        let Endpoint::Compute {
            namespace, factory, ..
        } = (unsafe { &mut *endpoint.cast::<Endpoint>() })
        else {
            return Status::FIELD.0;
        };
        let ids = unsafe { slice::from_raw_parts(namespaces, count) };
        let images = if length == 0 {
            factory.clone()
        } else {
            let bytes = unsafe { slice::from_raw_parts(data, length) };
            let u32_at =
                |at| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
            if length < 64
                || &bytes[..8] != b"SIGBFW01"
                || !bytes[8..16].iter().all(|b| (0x20..=0x7e).contains(b))
                || u32_at(16) as usize != length
                || bytes[24..64].iter().any(|b| *b != 0)
            {
                return Status::PROGRAM_DATA.0;
            }
            let records = u32_at(20) as usize;
            if records == 0 || records > 65536 {
                return Status::PROGRAM_DATA.0;
            }
            let mut images = Vec::new();
            let mut at = 64;
            let mut previous = (0, 0);
            for _ in 0..records {
                if at + 16 > length {
                    return Status::PROGRAM_DATA.0;
                }
                let id = u32_at(at);
                let index = u16::from_le_bytes(
                    bytes[at + 4..at + 6].try_into().unwrap(),
                );
                let size = u32_at(at + 8) as usize;
                if (id, index) <= previous
                    || !ids.contains(&id)
                    || index >= Limits::default().program_slots
                    || bytes[at + 6..at + 8] != [0; 2]
                    || u32_at(at + 12) != 0
                    || size == 0
                    || size > Limits::default().program_bytes as usize
                    || size % 8 != 0
                    || at + 16 + size > length
                {
                    return Status::PROGRAM_DATA.0;
                }
                previous = (id, index);
                if id == namespace.id() {
                    images
                        .push((index, bytes[at + 16..at + 16 + size].to_vec()));
                }
                at += 16 + size;
            }
            if at != length {
                return Status::PROGRAM_DATA.0;
            }
            images
        };
        match namespace.stage_firmware(images) {
            Ok(image) => {
                unsafe {
                    prepared.write(Box::into_raw(Box::new(image)).cast())
                };
                0
            }
            Err(status) => status.0,
        }
    }))
    .unwrap_or(Status::INTERNAL.0)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sigbpf_nvme_firmware_release(prepared: *mut c_void) {
    if !prepared.is_null() {
        drop(unsafe {
            Box::from_raw(prepared.cast::<Firmware<KernelProgram>>())
        });
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sigbpf_nvme_firmware_install(
    endpoint: *mut c_void,
    prepared: *mut c_void,
) {
    if let Some(Endpoint::Compute { namespace, .. }) =
        unsafe { endpoint.cast::<Endpoint>().as_mut() }
        && !prepared.is_null()
    {
        namespace.install_firmware(*unsafe {
            Box::from_raw(prepared.cast::<Firmware<KernelProgram>>())
        });
    }
}

/// The caller supplies a live endpoint, 64 command bytes, a distinct writable
/// result word, and a writable payload allocation of at least `length` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sigbpf_nvme_command(
    endpoint: *mut c_void,
    admin: bool,
    command: *const u8,
    data: *mut u8,
    length: usize,
    mappings: *const Mapping,
    count: usize,
    group: u32,
    result: *mut u64,
) -> u16 {
    if endpoint.is_null()
        || command.is_null()
        || result.is_null()
        || (length != 0 && data.is_null())
        || length > 1024 * 1024
        || count > 256
        || (count != 0 && mappings.is_null())
    {
        return Status::FIELD.0;
    }
    unsafe {
        result.write(0);
    }
    catch_unwind(AssertUnwindSafe(|| {
        let endpoint = unsafe { &mut *endpoint.cast::<Endpoint>() };
        let command =
            Command::from_bytes(unsafe { &*command.cast::<[u8; 64]>() });
        let data = if length == 0 {
            &mut []
        } else {
            unsafe { slice::from_raw_parts_mut(data, length) }
        };
        let mappings = if count == 0 {
            &[]
        } else {
            unsafe { slice::from_raw_parts(mappings, count) }
        };
        if mappings
            .iter()
            .any(|m| m.data.is_null() || m.length > isize::MAX.unsigned_abs())
        {
            return Status::FIELD.0;
        }
        let mut memory = LocalMemory(mappings, None);
        let completion = match endpoint {
            Endpoint::Compute {
                namespace,
                topology: previous,
                ..
            } => {
                topology(namespace, previous, mappings, group);
                if admin {
                    namespace.admin(&command, data, &memory)
                } else {
                    match namespace.begin(&command, data, &memory) {
                        Ok(execution) => {
                            namespace.execute(execution, data, &mut memory)
                        }
                        Err(status) => Err(status).into(),
                    }
                }
            }
            Endpoint::Memory(namespace) => {
                if admin {
                    namespace.admin(&command, data, &mut memory)
                } else {
                    namespace.command(&command, data, &mut memory)
                }
            }
        };
        unsafe {
            result.write(completion.result);
        }
        completion.status.0
    }))
    .unwrap_or(Status::INTERNAL.0)
}
