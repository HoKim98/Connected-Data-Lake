//! The binding of an emitted image's call sites to the machines that serve
//! them beside the host.
//!
//! `open` binds the host-hinted callees a native kernel agrees with
//! ([`native`]) and, with the `npu` feature on Linux, every call site the
//! RNGD card's machine (`polytime-machine-npu`) binds. The card is reached
//! through its impl struct and its trait impls alone: its settings are the
//! fields of [`RngdMachine`], iterating it opens it over the image and
//! answers its call-site bindings, [`Environment::write_at`] brings device
//! bytes back on the guest ranges a host operation touches (the whole
//! memory as a work leaves it), [`Environment::returned`] marks an answered
//! work, [`Environment::retired`] a host operator row, and
//! [`Observer::hosted`] sees every host call the guest makes.

#[cfg(all(feature = "npu", target_os = "linux"))]
use alloc::sync::{Arc, Weak};
use alloc::{string::String, vec, vec::Vec};
#[cfg(all(feature = "npu", target_os = "linux"))]
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

#[cfg(all(feature = "npu", target_os = "linux"))]
use polytime_core::{
    environment::{Environment, Ranged},
    observe::Observer,
};
#[cfg(all(feature = "npu", target_os = "linux"))]
use polytime_machine_npu::RngdMachine;
#[cfg(all(feature = "npu", target_os = "linux"))]
use wasm_direct_core::primitive::{Primitive, U64Primitive};

use crate::consts::offload::RETURN_SPAN;
use crate::object::OffloadBinding;

pub(crate) mod native;
pub(crate) mod origin;
pub(crate) mod reback;

/// Open modules whose machine binds call sites: object reads keep anonymous
/// pages while one does.
static DEVICES: AtomicUsize = AtomicUsize::new(0);

/// The RNGD machines of the open modules: every host call and host row of
/// the guest reaches each.
#[cfg(all(feature = "npu", target_os = "linux"))]
static MACHINES: Mutex<Vec<Weak<Mutex<RngdMachine>>>> = Mutex::new(Vec::new());

/// Whether a module holds a machine with device bytes behind guest pages.
pub(crate) fn devices_active() -> bool {
    DEVICES.load(Ordering::Acquire) != 0
}

/// Hands every machine of an open module to `visit`.
#[cfg(all(feature = "npu", target_os = "linux"))]
fn each(mut visit: impl FnMut(&mut RngdMachine)) {
    let live = MACHINES
        .lock()
        .map(|machines| {
            machines
                .iter()
                .filter_map(Weak::upgrade)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    for machine in live {
        if let Ok(mut machine) = machine.lock() {
            visit(&mut machine);
        }
    }
}

/// An operator row runs on this thread: a machine observing warm-up joins
/// its host kernel time to the open call that computes it.
#[cfg(all(feature = "npu", target_os = "linux"))]
pub(crate) fn observe_row() {
    each(|machine| Environment::retired(machine, 0, 0));
}

/// One host call of the guest, before the host serves it: every machine
/// observes it.
#[cfg(all(feature = "npu", target_os = "linux"))]
pub(crate) fn observe_host_call(id: polyasm_format::syscall::Id, args: &[u64]) {
    each(|machine| {
        Observer::hosted(machine, u32::from(id.to_byte()), args, &[]);
    });
}

/// Guest ranges `(offset, bytes)` one registered host operation reads or
/// writes: its result slot and each buffer its arguments name. `None` for an
/// operation whose ranges its arguments leave open.
pub(crate) fn host_call_ranges(
    id: polyasm_format::syscall::Id,
    args: &[u64],
) -> Option<Vec<(u64, u64)>> {
    use polyasm_format::syscall::Id;
    let span = |pointer: usize, bytes: usize| {
        Some((*args.get(pointer)?, *args.get(bytes)?))
    };
    let ret = (*args.first()?, RETURN_SPAN);
    Some(match id {
        Id::PipePreadRaw => vec![ret, span(3, 4)?],
        Id::PipePwriteRaw => vec![ret, span(1, 4)?],
        Id::PipeReadRaw | Id::SocketRecvRaw => vec![ret, span(2, 3)?],
        Id::PipeWriteRaw | Id::SocketSendRaw => vec![ret, span(1, 3)?],
        Id::FilesystemOpenFileRaw
        | Id::FilesystemOpenFileWithStatxRaw
        | Id::FilesystemStatxRaw
        | Id::FilesystemMkdirRaw
        | Id::FilesystemUnlinkRaw
        | Id::FilesystemRmdirRaw
        | Id::FilesystemStreamListdirRaw
        | Id::ClockFillRandomRaw
        | Id::SocketConnectUnixRaw
        | Id::SocketBindUnixRaw => vec![ret, span(1, 2)?],
        Id::FilesystemReadLinkRaw | Id::FilesystemRenameRaw => {
            vec![ret, span(1, 2)?, span(3, 4)?]
        }
        Id::ProcessSpawnRaw => vec![
            ret,
            span(1, 2)?,
            span(3, 4)?,
            span(5, 6)?,
            span(7, 8)?,
            span(9, 10)?,
        ],
        Id::PipeCopyPiped
        | Id::PipeClose
        | Id::PipeGetMaxPipeSize
        | Id::PipeGetPipeSize
        // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
        | Id::Pipe2Raw
        | Id::SocketAcceptMultishotRaw
        | Id::SocketAcceptRaw
        | Id::SocketBindTcpRaw
        | Id::SocketConnectTcpRaw
        | Id::SocketBindUdpRaw
        | Id::SocketConnectUdpRaw
        | Id::SocketListen
        | Id::FilesystemFsync
        | Id::FilesystemFlock
        | Id::ClockWallClockNowRaw
        | Id::TimeSleepRaw
        | Id::ProcessStatus
        | Id::ProcessWait
        | Id::ProcessTerminate
        | Id::ProcessRelease => vec![ret],
        _ => return None,
    })
}

/// Brings device bytes back on every page one host operation reads or
/// writes, before the host serves it: each machine answers the guest ranges
/// the operation names, and the whole guest memory for an operation whose
/// ranges its arguments leave open.
#[cfg(all(feature = "npu", target_os = "linux"))]
pub(crate) fn gate_host_call(
    id: polyasm_format::syscall::Id,
    args: &[u64],
    _memory: *mut u8,
) -> Result<(), String> {
    if !devices_active() {
        return Ok(());
    }
    let ranges = host_call_ranges(id, args).unwrap_or_else(|| {
        vec![(
            0,
            crate::global::guest_memory_bytes()
                .map_or(u64::MAX >> 1, |bytes| bytes.to_u64()),
        )]
    });
    each(|machine| {
        for &(offset, bytes) in &ranges {
            if bytes != 0 {
                let _ = machine.write_at(Ranged {
                    at: offset,
                    len: bytes.to_usize_or_max().min(usize::MAX >> 1),
                });
            }
        }
    });
    Ok(())
}

/// The bound call sites of one emitted image and the machines behind them.
pub(crate) struct OffloadModule {
    /// The bindings the emitted image takes: the card's port bindings
    /// first, since the emitted access gates read the first binding.
    bindings: Vec<OffloadBinding>,
    #[cfg(all(feature = "npu", target_os = "linux"))]
    machine: Option<Arc<Mutex<RngdMachine>>>,
    _native: Option<native::NativeModule>,
}

/// Binds the call sites of one image: host-hinted callees a native kernel
/// agrees with ([`native`]) and every call site the RNGD machine binds; an
/// image with a bound call answers a module. `linear` names a lane whose
/// call sites hand every argument register and the guest stack pointer (the
/// linear call protocol); the card binds over the register file every lane
/// hands its call sites, so its linear class runs beside its port class on
/// either. `wait` holds each work boundary until the deployment serves.
pub(crate) fn open(
    bytes: &[u8],
    lazy: bool,
    linear: bool,
    wait: bool,
) -> Result<Option<OffloadModule>, String> {
    let container = polytime_core::portable::container::decode(bytes)
        .map_err(|error| alloc::format!("PolyASM container: {error:?}"))?;
    let image =
        polytime_core::ir::Image::try_linked(polytime_core::ir::LinkedBytes {
            bytes: bytes.to_vec(),
            heap_end: Some(container.header.memory_bytes),
        })
        .map_err(|error| alloc::format!("PolyASM linked image: {error:?}"))?;
    let native = native::open(bytes, &image);
    let mut bindings = Vec::new();
    #[cfg(all(feature = "npu", target_os = "linux"))]
    let machine = {
        let settings = crate::settings::settings();
        let mut machine = RngdMachine::default();
        machine.source = Arc::from(bytes);
        machine.lazy = lazy;
        machine.linear = linear;
        machine.wait = wait;
        // A call site a native kernel serves stays with it.
        machine.served = native
            .iter()
            .flat_map(native::NativeModule::bindings)
            .map(|binding| (binding.caller_record, binding.call_pc))
            .collect();
        if let Some(pes) = settings.npu_pes {
            machine.pes = pes;
        }
        machine.dump = settings.npu_dump.clone();
        machine.profile_share = settings.profile_share;
        machine.host_visibility_trace = settings.host_visibility_trace;
        machine.resident_timing = settings.resident_timing;
        machine.profile_kinds = settings.profile_kinds;
        machine.resident_trace = settings.resident_trace;
        machine.residency_decisions = settings.residency_decisions;
        machine.seal_log = settings.seal_log;
        machine.own_pages = settings.own_pages;
        machine.resident_whole = settings.resident_whole;
        machine.opened_pages = settings.opened_pages;
        machine.eager_reads = settings.eager_reads;
        bindings.extend(&machine);
        (!bindings.is_empty()).then(|| Arc::new(Mutex::new(machine)))
    };
    cfg_select! {
        all(feature = "npu", target_os = "linux") => {}
        _ => {
            let _ = (lazy, linear, wait);
        }
    }
    if let Some(native) = &native {
        bindings.extend_from_slice(native.bindings());
    }
    if bindings.is_empty() {
        return Ok(None);
    }
    #[cfg(all(feature = "npu", target_os = "linux"))]
    if let Some(machine) = &machine {
        if let Ok(mut machines) = MACHINES.lock() {
            machines.retain(|held| held.strong_count() > 0);
            machines.push(Arc::downgrade(machine));
        }
        DEVICES.fetch_add(1, Ordering::AcqRel);
    }
    Ok(Some(OffloadModule {
        bindings,
        #[cfg(all(feature = "npu", target_os = "linux"))]
        machine,
        _native: native,
    }))
}

impl OffloadModule {
    pub(crate) fn bindings(&self) -> &[OffloadBinding] {
        &self.bindings
    }

    /// The device placement behind this module: a module whose card binds
    /// call sites warms, serves or falls back inside its machine, and
    /// answers [`crate::ResidentPhase::Warming`] here.
    pub(crate) fn resident_phase(&self) -> crate::ResidentPhase {
        cfg_select! {
            all(feature = "npu", target_os = "linux") => {
                if self.machine.is_some() {
                    crate::ResidentPhase::Warming
                } else {
                    crate::ResidentPhase::Cpu
                }
            }
            _ => crate::ResidentPhase::Cpu,
        }
    }

    /// The guest answered one work.
    pub(crate) fn answered(&self) {
        #[cfg(all(feature = "npu", target_os = "linux"))]
        if let Some(machine) = &self.machine
            && let Ok(mut machine) = machine.lock()
        {
            Environment::returned(&mut *machine);
        }
    }

    /// A guest work ends: device bytes it left on its memory come back;
    /// with `last`, the memory itself leaves.
    pub(crate) fn release_guest_memory(
        &self,
        _memory: *mut u8,
        capacity: usize,
        last: bool,
    ) -> Result<(), String> {
        cfg_select! {
            all(feature = "npu", target_os = "linux") => {
                if let Some(machine) = &self.machine
                    && let Ok(mut machine) = machine.lock()
                {
                    let _ = machine.write_at(Ranged {
                        at: 0,
                        len: if last {
                            usize::MAX
                        } else {
                            capacity.min(usize::MAX >> 1)
                        },
                    });
                }
            }
            _ => {
                let _ = (capacity, last);
            }
        }
        Ok(())
    }
}

impl Drop for OffloadModule {
    fn drop(&mut self) {
        #[cfg(all(feature = "npu", target_os = "linux"))]
        if self.machine.is_some() {
            DEVICES.fetch_sub(1, Ordering::AcqRel);
        }
    }
}
