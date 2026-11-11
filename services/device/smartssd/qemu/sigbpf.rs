// SPDX-License-Identifier: GPL-2.0-or-later
//! NVMe namespace ownership and the SmartSSD endpoint ABI.
//!
//! QEMU calls these entry points from its serialized NVMe device context.
//! Namespace and controller pointers belong to QEMU throughout each call;
//! this module uses raw field accesses rather than exclusive QOM references.
//! The namespace owns its boxed endpoint state between realize and unrealize.

#![deny(unsafe_op_in_unsafe_fn)]

#[allow(
    non_camel_case_types,
    non_snake_case,
    non_upper_case_globals,
    dead_code
)]
mod ffi {
    include!("sigbpf-bindings.rs");
}

mod arbitration;
mod consts;
mod copy;
mod crypto;
mod diagnostic;
mod dispatch;
mod errors;
mod events;
mod execution;
mod firmware;
mod interrupts;
mod namespace;
mod persistent;
mod power;
mod sanitize;
mod telemetry;

use std::{
    ffi::{c_void, CStr},
    ptr,
    sync::atomic::{AtomicU64, Ordering},
};

use self::{
    consts::{INVALID_FIELD, NAMESPACES},
    ffi::{
        Error, HostMemoryBackend, MemoryRegion, NvmeCmd, NvmeCtrl,
        NvmeNamespace,
    },
};

static GENERATION: AtomicU64 = AtomicU64::new(0);

#[repr(C)]
#[derive(Copy, Clone)]
struct Mapping {
    namespace: u32,
    group: u32,
    data: *mut u8,
    length: usize,
    generation: u64,
}

type Open = unsafe extern "C" fn(u32, u8) -> *mut c_void;
type Close = unsafe extern "C" fn(*mut c_void);
type Reset = unsafe extern "C" fn(*mut c_void);
type Sanitize = unsafe extern "C" fn(*mut c_void) -> u16;
type Command = unsafe extern "C" fn(
    *mut c_void,
    bool,
    *const u8,
    *mut u8,
    usize,
    *const Mapping,
    usize,
    u32,
    *mut u64,
) -> u16;
type Begin = unsafe extern "C" fn(
    *mut c_void,
    *const u8,
    *mut u8,
    usize,
    *const Mapping,
    usize,
    u32,
    *mut *mut c_void,
) -> u16;
type Run = unsafe extern "C" fn(*mut c_void, *mut u64) -> u16;
type Access = unsafe extern "C" fn(*const c_void, u32) -> u8;
type Span = unsafe extern "C" fn(*const c_void, usize, *mut u32, *mut u64, *mut u64) -> u8;
type WorkLimit = unsafe extern "C" fn(*const c_void) -> u64;
type End = unsafe extern "C" fn(*mut c_void);
type FirmwarePrepare = unsafe extern "C" fn(
    *mut c_void,
    *const u8,
    usize,
    *const u32,
    usize,
    *mut *mut c_void,
) -> u16;
type FirmwareInstall = unsafe extern "C" fn(*mut c_void, *mut c_void);

struct Endpoint {
    library: *mut ffi::GModule,
    endpoint: *mut c_void,
    migration: *mut Error,
    backend: *mut HostMemoryBackend,
    memory: *mut MemoryRegion,
    generation: u64,
    close: Option<Close>,
    reset: Option<Reset>,
    sanitize: Option<Sanitize>,
    command: Option<Command>,
    begin: Option<Begin>,
    run: Option<Run>,
    access: Option<Access>,
    span: Option<Span>,
    work_limit: Option<WorkLimit>,
    end: Option<End>,
    firmware_prepare: Option<FirmwarePrepare>,
    firmware_install: Option<FirmwareInstall>,
    firmware_release: Option<End>,
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        // SAFETY: This owner releases the endpoint while its library and RAM
        // remain live. QEMU retains the backend link through unrealize.
        unsafe {
            if let Some(close) = self.close {
                if !self.endpoint.is_null() {
                    close(self.endpoint);
                }
            }
            if !self.backend.is_null() {
                ffi::host_memory_backend_set_mapped(self.backend, false);
            }
            ffi::migrate_del_blocker(&mut self.migration);
            if !self.library.is_null() {
                ffi::g_module_close(self.library);
            }
        }
    }
}

unsafe fn error(errp: *mut *mut Error, message: &CStr) {
    // SAFETY: QEMU owns errp; the format and message remain live during FFI.
    unsafe {
        ffi::error_setg_internal(
            errp,
            c"sigbpf.rs".as_ptr(),
            line!() as i32,
            c"nvme_sigbpf".as_ptr(),
            c"%s".as_ptr(),
            message.as_ptr(),
        );
    }
}

unsafe fn symbol(
    library: *mut ffi::GModule,
    name: &CStr,
) -> Result<*mut c_void, ()> {
    let mut pointer = ptr::null_mut();
    // SAFETY: The library handle belongs to the constructing endpoint.
    if unsafe { ffi::g_module_symbol(library, name.as_ptr(), &mut pointer) }
        == 0
        || pointer.is_null()
    {
        Err(())
    } else {
        Ok(pointer)
    }
}

unsafe fn open(
    ns: *mut NvmeNamespace,
    errp: *mut *mut Error,
) -> Result<(), ()> {
    // SAFETY: QEMU supplies a live, exclusively realized namespace under BQL.
    unsafe {
        (*ns).id_ns_ind.endgrpid = 1_u16.to_le();
        if (*ns).sigbpf_path.is_null() {
            return if (*ns).sigbpf_memory.is_null() {
                Ok(())
            } else {
                error(errp, c"sigbpf-memory requires the sigbpf library");
                Err(())
            };
        }
        if !(*ns).sigbpf.is_null() {
            error(errp, c"sigBPF namespace already owns an endpoint");
            return Err(());
        }
        if (*ns).params.nsid == 0
            || (*ns).params.zoned
            || (*ns).params.shared
            || (*ns).params.ms != 0
            || (*ns).params.pi != 0
            || (*ns).sigbpf_group == 0
        {
            error(
                errp,
                c"sigBPF requires an explicit private compute namespace",
            );
            return Err(());
        }
        let mut state = Box::new(Endpoint {
            library: ptr::null_mut(),
            endpoint: ptr::null_mut(),
            migration: ptr::null_mut(),
            backend: ptr::null_mut(),
            memory: ptr::null_mut(),
            generation: 0,
            close: None,
            reset: None,
            sanitize: None,
            command: None,
            begin: None,
            run: None,
            access: None,
            span: None,
            work_limit: None,
            end: None,
            firmware_prepare: None,
            firmware_install: None,
            firmware_release: None,
        });
        let backend = (*ns).sigbpf_memory;
        if !backend.is_null() {
            if ffi::host_memory_backend_is_mapped(backend) {
                error(
                    errp,
                    c"sigBPF memory backend already belongs to a device",
                );
                return Err(());
            }
            let memory = ffi::host_memory_backend_get_memory(backend);
            let size = ffi::memory_region_size(memory);
            if !(*memory).ram
                || size == 0
                || size > isize::MAX as u64
                || size & 3 != 0
            {
                error(errp, c"sigBPF memory requires addressable dword-sized RAM storage");
                return Err(());
            }
            ffi::host_memory_backend_set_mapped(backend, true);
            state.backend = backend;
            state.memory = memory;
        }
        // GLib's LOCAL flag keeps endpoint symbols scoped to this handle.
        state.library = ffi::g_module_open(
            (*ns).sigbpf_path,
            ffi::GModuleFlags_G_MODULE_BIND_LOCAL,
        );
        if state.library.is_null() {
            error(errp, CStr::from_ptr(ffi::g_module_error()));
            return Err(());
        }
        macro_rules! entry {
            ($name:literal, $ty:ty) => {{
                let pointer = symbol(state.library, $name).map_err(|()| {
                    error(errp, CStr::from_ptr(ffi::g_module_error()));
                })?;
                std::mem::transmute::<*mut c_void, $ty>(pointer)
            }};
        }
        let create = entry!(c"sigbpf_nvme_open", Open);
        state.close = Some(entry!(c"sigbpf_nvme_close", Close));
        state.reset = Some(entry!(c"sigbpf_nvme_reset", Reset));
        state.sanitize = Some(entry!(c"sigbpf_nvme_sanitize", Sanitize));
        state.command = Some(entry!(c"sigbpf_nvme_command", Command));
        state.begin = Some(entry!(c"sigbpf_nvme_begin", Begin));
        state.run = Some(entry!(c"sigbpf_nvme_run", Run));
        state.access = Some(entry!(c"sigbpf_nvme_access", Access));
        state.span = symbol(state.library, c"sigbpf_nvme_span")
            .ok()
            .map(|pointer| std::mem::transmute::<*mut c_void, Span>(pointer));
        state.work_limit = symbol(state.library, c"sigbpf_nvme_work_limit")
            .ok()
            .map(|pointer| std::mem::transmute::<*mut c_void, WorkLimit>(pointer));
        state.end = Some(entry!(c"sigbpf_nvme_end", End));
        state.firmware_prepare =
            Some(entry!(c"sigbpf_nvme_firmware_prepare", FirmwarePrepare));
        state.firmware_install =
            Some(entry!(c"sigbpf_nvme_firmware_install", FirmwareInstall));
        state.firmware_release =
            Some(entry!(c"sigbpf_nvme_firmware_release", End));
        let csi = if state.memory.is_null() { 4 } else { 3 };
        state.endpoint = create((*ns).params.nsid, csi);
        if state.endpoint.is_null() {
            error(errp, c"sigBPF namespace initialization failed");
            return Err(());
        }
        error(
            &mut state.migration,
            c"sigBPF kernel programs belong to this VM host",
        );
        if ffi::migrate_add_blocker(&mut state.migration, errp) != 0 {
            return Err(());
        }
        #[allow(deprecated)]
        // Keep the bridge compatible with QEMU's Rust minimum.
        let generation = GENERATION
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                value.checked_add(1)
            })
            .map_err(|_| {
                error(errp, c"sigBPF namespace generation capacity reached");
            })?
            + 1;
        state.generation = generation;
        (*ns).csi = csi;
        (*ns).id_ns_ind.endgrpid = 0;
        (*ns).id_ns_ind.nstat = 1;
        (*ns).sigbpf = Box::into_raw(state).cast();
        Ok(())
    }
}

#[no_mangle]
pub unsafe extern "C" fn nvme_sigbpf_open(
    ns: *mut NvmeNamespace,
    errp: *mut *mut Error,
) -> bool {
    // SAFETY: Forward QEMU's realize lifetime to the scoped constructor.
    unsafe { open(ns, errp).is_ok() }
}

#[no_mangle]
pub unsafe extern "C" fn nvme_sigbpf_close(ns: *mut NvmeNamespace) {
    // SAFETY: Detach the unique box before dropping resources. Repeated close
    // calls observe the empty field, including realize-error cleanup.
    unsafe {
        let state = (*ns).sigbpf.cast::<Endpoint>();
        (*ns).sigbpf = ptr::null_mut();
        if !state.is_null() {
            drop(Box::from_raw(state));
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn nvme_sigbpf_reset(ns: *mut NvmeNamespace) {
    // SAFETY: Reset runs in QEMU's serialized device context with live state.
    unsafe {
        let state = (*ns).sigbpf.cast::<Endpoint>();
        if !state.is_null() {
            if let Some(reset) = (*state).reset {
                reset((*state).endpoint);
            }
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn nvme_sigbpf_call(
    controller: *mut NvmeCtrl,
    ns: *mut NvmeNamespace,
    admin: bool,
    command: *mut NvmeCmd,
    data: *mut u8,
    length: usize,
    result: *mut u64,
) -> u16 {
    let mut mappings = [Mapping {
        namespace: 0,
        group: 0,
        data: ptr::null_mut(),
        length: 0,
        generation: 0,
    }; NAMESPACES];
    let mut count = 0;
    // SAFETY: The caller holds all attached namespaces and mapped guest RAM
    // live until the endpoint finishes this synchronous command.
    unsafe {
        let state = (*ns).sigbpf.cast::<Endpoint>();
        if state.is_null() {
            return INVALID_FIELD;
        }
        for index in 1..=NAMESPACES {
            let peer = (*controller).namespaces[index];
            if peer.is_null() {
                continue;
            }
            let memory = (*peer).sigbpf.cast::<Endpoint>();
            if memory.is_null() || (*memory).memory.is_null() {
                continue;
            }
            mappings[count] = Mapping {
                namespace: index as u32,
                group: (*peer).sigbpf_group,
                data: ffi::memory_region_get_ram_ptr((*memory).memory).cast(),
                length: ffi::memory_region_size((*memory).memory) as usize,
                generation: (*memory).generation,
            };
            count += 1;
        }
        match (*state).command {
            Some(call) => call(
                (*state).endpoint,
                admin,
                command.cast(),
                data,
                length,
                mappings.as_ptr(),
                count,
                (*ns).sigbpf_group,
                result,
            ),
            None => INVALID_FIELD,
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn nvme_sigbpf_present(
    controller: *mut NvmeCtrl,
) -> bool {
    // SAFETY: Attached namespace pointers remain live throughout this scan.
    unsafe {
        (1..=NAMESPACES).any(|index| {
            let ns = (*controller).namespaces[index];
            !ns.is_null() && !(*ns).sigbpf.is_null()
        })
    }
}

#[no_mangle]
pub unsafe extern "C" fn nvme_sigbpf_reachability(
    controller: *mut NvmeCtrl,
    associations: bool,
    identifiers: bool,
    length: *mut usize,
) -> *mut u8 {
    let mut groups = [0u32; NAMESPACES];
    let mut count = 0;
    // SAFETY: QEMU serializes topology changes and owns the returned GLib
    // allocation. The maximum payload holds a header, every group, and every
    // namespace identifier, bounded by the controller's namespace array.
    unsafe {
        for index in 1..=NAMESPACES {
            let ns = (*controller).namespaces[index];
            if !ns.is_null() {
                groups[count] = (*ns).sigbpf_group;
                count += 1;
            }
        }
        groups[..count].sort_unstable();
        let mut unique = 0;
        for index in 0..count {
            if unique == 0 || groups[index] != groups[unique - 1] {
                groups[unique] = groups[index];
                unique += 1;
            }
        }
        let pointer = ffi::g_malloc0((16 + NAMESPACES * 40) as _).cast::<u8>();
        let bytes =
            std::slice::from_raw_parts_mut(pointer, 16 + NAMESPACES * 40);
        let changes = if associations {
            events::association_count(controller)
        } else {
            (*controller).sigbpf_change_count
        };
        bytes[..8].copy_from_slice(&changes.to_le_bytes());
        bytes[8..10].copy_from_slice(&(unique as u16).to_le_bytes());
        let mut offset = 16;
        for group in groups[..unique].iter().copied() {
            let header = offset;
            let mut members = 0u32;
            bytes[header..header + 4].copy_from_slice(&group.to_le_bytes());
            offset += 32;
            if associations {
                bytes[header + 16] = 1;
                if !identifiers {
                    bytes[offset..offset + 4]
                        .copy_from_slice(&group.to_le_bytes());
                    offset += 4;
                    members = 1;
                }
            } else if !identifiers {
                for index in 1..=NAMESPACES {
                    let ns = (*controller).namespaces[index];
                    if !ns.is_null() && (*ns).sigbpf_group == group {
                        bytes[offset..offset + 4]
                            .copy_from_slice(&(index as u32).to_le_bytes());
                        offset += 4;
                        members += 1;
                    }
                }
            }
            bytes[header + 4..header + 8]
                .copy_from_slice(&members.to_le_bytes());
        }
        *length = offset;
        pointer
    }
}
