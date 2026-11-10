// SPDX-License-Identifier: GPL-2.0
//! BAR4 peer memory provider and the two installed P2PMEM ioctls.
//!
//! The provider is registered only after the PCI resource, memory hotplug
//! range and firmware reservation have all been checked. Its allocation is
//! released before PCI teardown. The mmap path maps the allocated BAR4
//! extent as uncached PCI pages, retaining the provider's page accounting.
//! The two information ioctls have a complete lifetime through the node gate.

use core::ptr;
use core::sync::atomic::{AtomicPtr, Ordering};

use kernel::bindings;
use kernel::ffi::{c_int, c_long, c_ulong, c_void};
use kernel::prelude::*;

use crate::consts::p2pmem::{
    BAR, HELD, NO_ACCESS, NO_DEVICE, NO_MEMORY, OUTSIDE, P2P_OFFSET,
};

#[repr(C)]
struct Range {
    start: u64,
    end: u64,
}

// Linux 7.0 exports these GPL P2PDMA and hotplug interfaces. They are absent
// from this kernel's generated Rust bindings, so the ABI is declared here.
unsafe extern "C" {
    fn rngd_node_p2pmem_extent(bar4_len: u64) -> i64;
    fn rngd_node_parse_bdf(
        input: *const u8,
        domain: *mut u32,
        bus: *mut u32,
        device: *mut u32,
        function: *mut u32,
    ) -> c_int;
    fn mhp_get_pluggable_range(need_mapping: bool) -> Range;
    fn pci_p2pdma_add_resource(
        provider: *mut bindings::pci_dev,
        bar: c_int,
        size: usize,
        offset: u64,
    ) -> c_int;
    fn pci_alloc_p2pmem(
        provider: *mut bindings::pci_dev,
        size: usize,
    ) -> *mut c_void;
    fn pci_free_p2pmem(
        provider: *mut bindings::pci_dev,
        memory: *mut c_void,
        size: usize,
    );
    fn pci_get_domain_bus_and_slot(
        domain: c_int,
        bus: u32,
        devfn: u32,
    ) -> *mut bindings::pci_dev;
    fn pci_dev_put(device: *mut bindings::pci_dev);
    fn pci_p2pdma_distance_many(
        provider: *mut bindings::pci_dev,
        clients: *mut *mut bindings::device,
        count: c_int,
        verbose: bool,
    ) -> c_int;
}

fn long(value: c_int) -> c_long {
    c_long::try_from(value).unwrap_or(-1)
}

struct Pool {
    provider: *mut bindings::pci_dev,
    allocation: *mut c_void,
    size: usize,
    physical: u64,
    bdf: [u8; 16],
}

/// Every function's provider pool, by management index.
static POOLS: crate::table::Table<AtomicPtr<Pool>> =
    crate::table::Table::new(|| AtomicPtr::new(ptr::null_mut()));

fn slot(chip: u32) -> Option<&'static AtomicPtr<Pool>> {
    POOLS.get(chip)
}

/// Frees every pool page at module unload.
pub(crate) fn release() {
    // SAFETY: the module root calls this after every function detached.
    unsafe { POOLS.release() };
}

/// Publishes the PCI function as a P2PDMA provider. Failure is local to this
/// node; the vendor's management probe likewise continues when P2PMEM init
/// reports an error (`npu_mgmt.c:1039-1044`).
pub(crate) fn attach(chip: u32, provider: *mut bindings::pci_dev) -> c_int {
    if provider.is_null() {
        return 0;
    }
    let Ok(slot) = POOLS.ensure(chip) else {
        return OUTSIDE;
    };
    if !slot.load(Ordering::Acquire).is_null() {
        return HELD;
    }
    // SAFETY: identity calls attach during PCI probe while this function is
    // enabled, BAR4 has been reserved and no other probe owns this chip.
    unsafe {
        let bar_len = bindings::pci_resource_len(provider, BAR);
        let Ok(size) = u64::try_from(rngd_node_p2pmem_extent(bar_len)) else {
            return OUTSIDE;
        };
        let base = bindings::pci_resource_start(provider, BAR);
        let Some(physical) = base.checked_add(P2P_OFFSET) else {
            return OUTSIDE;
        };
        let Some(end) = physical.checked_add(size) else {
            return OUTSIDE;
        };
        let allowed = mhp_get_pluggable_range(true);
        if physical >= end || physical < allowed.start || end - 1 > allowed.end
        {
            return OUTSIDE;
        }
        let Ok(size) = usize::try_from(size) else {
            return OUTSIDE;
        };
        let created = pci_p2pdma_add_resource(provider, BAR, size, P2P_OFFSET);
        if created < 0 {
            return created;
        }
        let allocation = pci_alloc_p2pmem(provider, size);
        if allocation.is_null() {
            return NO_MEMORY;
        }
        let mut bdf = [0u8; 16];
        let name = (*provider).dev.kobj.name.cast::<u8>();
        if name.is_null() {
            pci_free_p2pmem(provider, allocation, size);
            return NO_DEVICE;
        }
        for (index, byte) in bdf.iter_mut().take(15).enumerate() {
            let value = *name.add(index);
            if value == 0 {
                break;
            }
            *byte = value;
        }
        let Ok(pool) = KBox::new(
            Pool {
                provider,
                allocation,
                size,
                physical,
                bdf,
            },
            GFP_KERNEL,
        ) else {
            pci_free_p2pmem(provider, allocation, size);
            return NO_MEMORY;
        };
        slot.store(KBox::into_raw(pool), Ordering::Release);
        0
    }
}

/// Releases the provider allocation before the PCI core tears the device's
/// managed P2PDMA page map down. The node stream has withdrawn its cdev and
/// serialized the final ioctl before calling this.
pub(crate) fn detach(chip: u32) {
    let Some(slot) = slot(chip) else { return };
    let pool = slot.swap(ptr::null_mut(), Ordering::AcqRel);
    if pool.is_null() {
        return;
    }
    // SAFETY: this slot owns the allocation and no ioctl is active after the
    // node stream's withdraw gate. PCI teardown invalidates the provider
    // pages, as with the installed driver's BAR-backed mappings.
    unsafe {
        pci_free_p2pmem((*pool).provider, (*pool).allocation, (*pool).size);
        drop(KBox::from_raw(pool));
    }
}

/// Length admitted by the P2PMEM node's range checker. A missing provider
/// has no mappable extent.
pub(crate) fn extent(chip: u32) -> u64 {
    let Some(slot) = slot(chip) else { return 0 };
    let pool = slot.load(Ordering::Acquire);
    if pool.is_null() {
        0
    } else {
        unsafe { (*pool).size as u64 }
    }
}

/// Answer `NPU_P2PMEM_GET_INFO` or `NPU_P2PMEM_GET_DISTANCE`. The caller
/// holds the matching node's gate, which excludes detach and PCI removal.
pub(crate) unsafe fn ioctl(
    chip: u32,
    number: i32,
    argument: c_ulong,
) -> c_long {
    if argument == 0 {
        return long(NO_ACCESS);
    }
    let Some(slot) = slot(chip) else {
        return long(OUTSIDE);
    };
    let pool = slot.load(Ordering::Acquire);
    if pool.is_null() {
        return long(NO_DEVICE);
    }
    // SAFETY: the node gate keeps `pool` and its provider live for this call.
    unsafe {
        match number {
            0 => {
                let mut info = [0u8; 32];
                info[..16].copy_from_slice(&(*pool).bdf);
                info[16..24].copy_from_slice(&(*pool).physical.to_ne_bytes());
                info[24..32]
                    .copy_from_slice(&((*pool).size as u64).to_ne_bytes());
                let left = bindings::copy_to_user(
                    ptr::with_exposed_provenance_mut::<c_void>(argument),
                    info.as_ptr().cast::<c_void>(),
                    info.len(),
                );
                if left == 0 { 0 } else { long(NO_ACCESS) }
            }
            1 => {
                let mut bytes = [0u8; 16];
                let left = bindings::copy_from_user(
                    bytes.as_mut_ptr().cast::<c_void>(),
                    ptr::with_exposed_provenance::<c_void>(argument),
                    bytes.len(),
                );
                if left != 0 {
                    return long(NO_ACCESS);
                }
                bytes[15] = 0;
                let (mut domain, mut bus, mut device_id, mut function) =
                    (0u32, 0u32, 0u32, 0u32);
                let parsed = rngd_node_parse_bdf(
                    bytes.as_ptr(),
                    &raw mut domain,
                    &raw mut bus,
                    &raw mut device_id,
                    &raw mut function,
                );
                if parsed < 0 {
                    return long(parsed);
                }
                let Some(devfn) = device_id
                    .checked_mul(8)
                    .and_then(|base| base.checked_add(function))
                else {
                    return long(OUTSIDE);
                };
                let Ok(domain) = c_int::try_from(domain) else {
                    return long(OUTSIDE);
                };
                let client = pci_get_domain_bus_and_slot(domain, bus, devfn);
                if client.is_null() {
                    return long(OUTSIDE);
                }
                let mut device = &raw mut (*client).dev;
                let distance = pci_p2pdma_distance_many(
                    (*pool).provider,
                    &raw mut device,
                    1,
                    true,
                );
                pci_dev_put(client);
                long(distance)
            }
            _ => long(OUTSIDE),
        }
    }
}

/// Maps allocated BAR4 physical pages into the caller's shared VMA.
/// This uses the PCI PFN path of the BAR nodes and leaves P2PDMA page
/// accounting with the pool's single owner.
pub(crate) unsafe fn mmap(
    chip: u32,
    vma: *mut bindings::vm_area_struct,
) -> c_int {
    let Some(slot) = slot(chip) else {
        return OUTSIDE;
    };
    let pool = slot.load(Ordering::Acquire);
    if pool.is_null() {
        return NO_DEVICE;
    }
    unsafe {
        if (*vma).__bindgen_anon_2.vm_flags & bindings::VM_MAYSHARE == 0 {
            return OUTSIDE;
        }
        let start = (*vma).__bindgen_anon_1.__bindgen_anon_1.vm_start;
        let end = (*vma).__bindgen_anon_1.__bindgen_anon_1.vm_end;
        let Some(length) = end.checked_sub(start) else {
            return OUTSIDE;
        };
        let Some(offset) = (*vma).vm_pgoff.checked_shl(bindings::PAGE_SHIFT)
        else {
            return OUTSIDE;
        };
        if length > (*pool).size || offset > (*pool).size - length {
            return OUTSIDE;
        }
        let Some(physical) = (*pool).physical.checked_add(offset as u64) else {
            return OUTSIDE;
        };
        let Ok(frame) = c_ulong::try_from(physical >> bindings::PAGE_SHIFT)
        else {
            return OUTSIDE;
        };
        (*vma).vm_page_prot.pgprot |= bindings::cachemode2protval(
            bindings::page_cache_mode__PAGE_CACHE_MODE_UC_MINUS,
        );
        (*vma).__bindgen_anon_2.vm_flags |=
            bindings::VM_IO | bindings::VM_DONTEXPAND | bindings::VM_DONTDUMP;
        bindings::remap_pfn_range(
            vma,
            start,
            frame,
            length,
            (*vma).vm_page_prot,
        )
    }
}
