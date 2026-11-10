// SPDX-License-Identifier: GPL-2.0
//! Per-function peer BAR mappings for the RNGD dmar group and PE DMA tasks.
//!
//! The 2026.3.1 `npu_dmar_ncdev.c` UAPI describes at most seven remotes.
//! These tables keep mapped IOVAs alive until the dmar group is released and
//! all PE opens have ended. The global gate serializes PCI registration,
//! group changes, peer address admission and PCI removal; an inflight count
//! per function keeps admitted IOVAs mapped through each DMA.

use core::cell::UnsafeCell;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use kernel::bindings;
use kernel::prelude::*;

use crate::consts::peer::{
    DEFAULT_SLAVE_BYTES, EBUSY, EINVAL, EIO, ENODEV, ENTRIES, HBM_OFFSET,
    HBM_SPAN, PE_BASE, REMOTE_BASE, REMOTE_END, REMOTES,
};

#[repr(C)]
#[derive(Copy, Clone)]
pub(crate) struct PeerDesc {
    pub(crate) file_id: u32,
    pub(crate) npu_id: u32,
    pub(crate) dram_addr: u64,
    pub(crate) dram_size: u64,
}

impl PeerDesc {
    pub(crate) const EMPTY: Self = Self {
        file_id: 0,
        npu_id: 0,
        dram_addr: 0,
        dram_size: 0,
    };
}

#[derive(Copy, Clone)]
struct Mapping {
    address: u64,
    size: u64,
    mapped: bool,
}

impl Mapping {
    const EMPTY: Self = Self {
        address: 0,
        size: 0,
        mapped: false,
    };
}

#[derive(Copy, Clone)]
struct Member {
    chip: u32,
    vid: u32,
    file_id: u32,
    bar2: Mapping,
    bar4: Mapping,
}

impl Member {
    const EMPTY: Self = Self {
        chip: u32::MAX,
        vid: 0,
        file_id: 0,
        bar2: Mapping::EMPTY,
        bar4: Mapping::EMPTY,
    };
}

#[derive(Copy, Clone)]
struct Group {
    members: [Member; REMOTES],
    count: usize,
    local_vid: u32,
    local_file_id: u32,
    entries: [u64; ENTRIES],
    atu_base: [u64; 8],
    atu_size: [u64; 8],
    active: bool,
    uncertain: bool,
    pending_clear: bool,
    ats: u16,
    /// This function's own BAR2 and BAR4 windows as its group programs them.
    own: Member,
}

impl Group {
    const EMPTY: Self = Self {
        members: [Member::EMPTY; REMOTES],
        count: 0,
        local_vid: 0,
        local_file_id: 0,
        entries: [0; ENTRIES],
        atu_base: [0; 8],
        atu_size: [0; 8],
        active: false,
        uncertain: false,
        pending_clear: false,
        ats: 0,
        own: Member::EMPTY,
    };
}

/// One function's peer state: its PCI device, its group and the DMA count
/// that keeps the group's IOVAs mapped.
struct Peer {
    device: UnsafeCell<*mut bindings::pci_dev>,
    group: UnsafeCell<Group>,
    inflight: AtomicU32,
    /// The host buffer the function's outbound accesses outside every window
    /// land in, named to the firmware at group formation.
    slave: UnsafeCell<Option<crate::transfer::Coherent>>,
}

// Every read/write of the two cells occurs while `GATE` is held.
unsafe impl Sync for Peer {}

impl Peer {
    fn new() -> Self {
        Self {
            device: UnsafeCell::new(ptr::null_mut()),
            group: UnsafeCell::new(Group::EMPTY),
            inflight: AtomicU32::new(0),
            slave: UnsafeCell::new(None),
        }
    }

    /// The function's PCI device.
    ///
    /// # Safety
    ///
    /// The caller holds `GATE`.
    unsafe fn device(&self) -> *mut bindings::pci_dev {
        unsafe { *self.device.get() }
    }

    /// The function's group.
    ///
    /// # Safety
    ///
    /// The caller holds `GATE` and keeps no other reference to this group.
    #[allow(clippy::mut_from_ref)]
    unsafe fn group(&self) -> &mut Group {
        unsafe { &mut *self.group.get() }
    }
}

/// Serializes PCI registration, group changes, peer address admission and
/// PCI removal over every function's peer state.
static GATE: AtomicBool = AtomicBool::new(false);

/// Every function's peer state, by management index.
static PEERS: crate::table::Table<Peer> = crate::table::Table::new(Peer::new);

struct Guard;

impl Drop for Guard {
    fn drop(&mut self) {
        GATE.store(false, Ordering::Release);
    }
}

fn take() -> Guard {
    loop {
        if GATE
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            return Guard;
        }
        // Group changes and PCI removal happen in sleepable kernel context.
        unsafe { bindings::msleep(1) };
    }
}

fn index(chip: u32) -> Result<&'static Peer, i32> {
    PEERS.get(chip).ok_or(ENODEV)
}

/// Frees every peer page at module unload.
pub(crate) fn release() {
    // SAFETY: the module root calls this after every function withdrew.
    unsafe { PEERS.release() };
}

/// Pins a group's peer IOVAs while a PE DMA command owns its addresses.
pub(crate) struct PeerMapLease {
    slot: &'static Peer,
    pub(crate) source: u64,
    pub(crate) destination: u64,
    pub(crate) size: u32,
}

impl Drop for PeerMapLease {
    fn drop(&mut self) {
        self.slot.inflight.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(crate) fn lease_transfer(
    chip: u32,
    pe: usize,
    words: &[u64; 3],
) -> Result<PeerMapLease, i32> {
    let slot = index(chip)?;
    if pe >= 8 {
        return Err(EINVAL);
    }
    let [source, destination, size] = *words;
    if destination < REMOTE_BASE
        || destination >= REMOTE_END
        || size == 0
        || size >= (1u64 << 32)
    {
        return Err(EINVAL);
    }
    if GATE
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        return Err(EBUSY);
    }
    let _guard = Guard;
    let group = &*unsafe { slot.group() };
    if !group.active || group.uncertain {
        return Err(ENODEV);
    }
    let entry = ((destination - REMOTE_BASE) >> 32) as usize;
    let address = group.entries[entry];
    if address == 0
        || (destination & 0xffff_ffff)
            .checked_add(size)
            .is_none_or(|end| end > (1u64 << 32))
    {
        return Err(EINVAL);
    }
    let base = group.atu_base[pe];
    let window_size = group.atu_size[pe];
    if base != 0
        && source
            .checked_sub(PE_BASE + (512u64 << 20))
            .and_then(|offset| offset.checked_add(size))
            .is_none_or(|end| end > window_size)
    {
        return Err(EINVAL);
    }
    let inward = if base == 0 {
        Some(source)
    } else {
        source
            .checked_sub(PE_BASE + (512u64 << 20))
            .and_then(|offset| base.checked_add(offset))
    }
    .ok_or(EINVAL)?;
    if inward < PE_BASE
        || inward
            .checked_add(size)
            .is_none_or(|end| end > PE_BASE + HBM_SPAN)
    {
        return Err(EINVAL);
    }
    // Vendor pe_pdma.c:77 hands this PE-view address to npu_pdma_submit,
    // which programs `NPU_DRAM_BASE + src` (npu_pdma_remote.c:145): the PF
    // PLDA engine reaches PE-view HBM 256 MiB into BAR4, as H2D and D2H do.
    let local = inward.checked_add(HBM_OFFSET).ok_or(EINVAL)?;
    let remote = address
        .checked_add(destination & 0xffff_ffff)
        .ok_or(EINVAL)?;
    slot.inflight.fetch_add(1, Ordering::AcqRel);
    Ok(PeerMapLease {
        slot,
        source: local,
        destination: remote,
        size: size as u32,
    })
}

pub(crate) fn register(
    chip: u32,
    device: *mut bindings::pci_dev,
) -> Result<(), i32> {
    if device.is_null() {
        return Err(ENODEV);
    }
    let slot = PEERS.ensure(chip)?;
    let _guard = take();
    if !unsafe { slot.device() }.is_null() {
        return Err(EBUSY);
    }
    // SAFETY: the gate is held.
    unsafe { *slot.device.get() = device };
    Ok(())
}

unsafe fn unmap(local: *mut bindings::pci_dev, group: &mut Group) {
    if local.is_null() {
        return;
    }
    let dev = unsafe { &raw mut (*local).dev };
    let count = group.count;
    for member in Iterator::chain(
        group.members[..count].iter_mut(),
        core::iter::once(&mut group.own),
    ) {
        for mapping in [&mut member.bar2, &mut member.bar4] {
            if mapping.mapped {
                unsafe {
                    bindings::dma_unmap_resource(
                        dev,
                        mapping.address,
                        mapping.size as usize,
                        bindings::dma_data_direction_DMA_BIDIRECTIONAL,
                        bindings::DMA_ATTR_FORCE_CONTIGUOUS as _,
                    )
                };
            }
            *mapping = Mapping::EMPTY;
        }
    }
    group.count = 0;
    group.entries = [0; ENTRIES];
    group.active = false;
    group.pending_clear = false;
}

/// Called after node withdrawal and PE deinit, before PCI resources leave.
pub(crate) fn withdraw(chip: u32) {
    let Ok(slot) = index(chip) else {
        return;
    };
    let _guard = take();
    PEERS.each(|owner, peer| {
        // SAFETY: the gate is held for every group this walk reaches.
        let group = unsafe { peer.group() };
        let affected = owner == chip
            || group.members[..group.count]
                .iter()
                .any(|member| member.chip == chip);
        if affected {
            while peer.inflight.load(Ordering::Acquire) != 0 {
                unsafe { bindings::msleep(1) };
            }
            unsafe { unmap(peer.device(), group) };
            group.uncertain = owner != chip;
        }
    });
    // SAFETY: the gate is held; the function's PCI resources stay until
    // this call returns, so its default slave buffer frees here.
    unsafe {
        *slot.group() = Group::EMPTY;
        *slot.slave.get() = None;
        *slot.device.get() = ptr::null_mut();
    }
}

fn map_bar(
    local: *mut bindings::pci_dev,
    remote: *mut bindings::pci_dev,
    bar: usize,
    offset: u64,
    size: u64,
    ats: u16,
) -> Result<Mapping, i32> {
    let resource = unsafe { &(*remote).resource[bar] };
    let length = resource
        .end
        .checked_sub(resource.start)
        .and_then(|value| value.checked_add(1))
        .ok_or(EINVAL)?;
    if offset.checked_add(size).is_none_or(|end| end > length) {
        pr_err!(
            "peer: BAR{bar} extent invalid offset={offset:#x} size={size:#x} length={length:#x}\n"
        );
        return Err(EINVAL);
    }
    let physical = resource.start.checked_add(offset).ok_or(EINVAL)?;
    if ats == 1 {
        if physical
            .checked_add(size)
            .is_none_or(|end| end > (1u64 << 47))
        {
            pr_err!(
                "peer: BAR{bar} ATS physical range invalid base={physical:#x} size={size:#x}\n"
            );
            return Err(EINVAL);
        }
        return Ok(Mapping {
            address: physical,
            size,
            mapped: false,
        });
    }
    let dev = unsafe { &raw mut (*local).dev };
    let address = unsafe {
        bindings::dma_map_resource(
            dev,
            physical,
            size as usize,
            bindings::dma_data_direction_DMA_BIDIRECTIONAL,
            bindings::DMA_ATTR_FORCE_CONTIGUOUS as _,
        )
    };
    if address == 0 || address == u64::MAX {
        pr_err!(
            "peer: BAR{bar} dma_map_resource failed physical={physical:#x} size={size:#x} result={address:#x}\n"
        );
        return Err(EIO);
    }
    if address
        .checked_add(size)
        .is_none_or(|end| end > (1u64 << 47))
    {
        pr_err!(
            "peer: BAR{bar} mapped IOVA outside 47 bits address={address:#x} size={size:#x}\n"
        );
        unsafe {
            bindings::dma_unmap_resource(
                dev,
                address,
                size as usize,
                bindings::dma_data_direction_DMA_BIDIRECTIONAL,
                bindings::DMA_ATTR_FORCE_CONTIGUOUS as _,
            )
        };
        return Err(EINVAL);
    }
    Ok(Mapping {
        address,
        size,
        mapped: true,
    })
}

/// Reuses an established group without changing a firmware-visible IOVA.
/// The SDK opens two PE groups per card and repeats the same DMAR request
/// after the first PE group is active. Vendor SET_GROUP reuses populated
/// `p2p_map2[vid]` entries; this path requires an exact member match.
fn reuse_identical_group(
    chip: u32,
    local_file_id: u32,
    ats: u16,
    remotes: &mut [PeerDesc],
) -> Result<bool, i32> {
    if crate::pe::uncertain(chip) {
        return Err(EIO);
    }
    let slot = index(chip)?;
    let _guard = take();
    let group = unsafe { slot.group() };
    if group.uncertain {
        return Err(EIO);
    }
    if !group.active
        || group.ats != ats
        || group.local_file_id != local_file_id
        || group.count != remotes.len()
    {
        return Ok(false);
    }
    let mut seen = 0u8;
    for remote in remotes.iter() {
        let Some((position, _)) = group.members[..group.count]
            .iter()
            .enumerate()
            .find(|(_, member)| {
                member.chip == remote.npu_id && member.file_id == remote.file_id
            })
        else {
            return Ok(false);
        };
        let bit = 1u8 << position;
        if seen & bit != 0 {
            return Ok(false);
        }
        seen |= bit;
    }
    for remote in remotes {
        let Some(member) = group.members[..group.count].iter().find(|member| {
            member.chip == remote.npu_id && member.file_id == remote.file_id
        }) else {
            return Ok(false);
        };
        remote.dram_addr = member.bar4.address;
        remote.dram_size = member.bar4.size;
    }
    // An earlier explicit UNSET defers teardown until PE close.
    // A new, identical SET from a live dmar file retains the same IOVAs.
    group.pending_clear = false;
    pr_info!(
        "peer: npu{chip} reused identical group with {} remotes\n",
        group.count
    );
    Ok(true)
}

/// Installs one dmar group, mapping peer BAR2/BAR4 and programming ID 5.
/// A failed management exchange retains its IOVAs, since firmware consumes
/// the command before the host observed its completion.
pub(crate) fn set_group(
    chip: u32,
    local_file_id: u32,
    ats: u16,
    remotes: &mut [PeerDesc],
) -> Result<(), i32> {
    if remotes.len() > REMOTES || ats > 1 {
        pr_err!(
            "peer: npu{chip} invalid group remotes={} ats={ats}\n",
            remotes.len()
        );
        return Err(EINVAL);
    }
    pr_info!(
        "peer: npu{chip} group start local_file_id={local_file_id} remotes={} ats={ats}\n",
        remotes.len()
    );
    if reuse_identical_group(chip, local_file_id, ats, remotes)? {
        return Ok(());
    }
    let result = crate::pe::quiescent(chip, || {
        let slot = index(chip)?;
        let _guard = take();
        let local = unsafe { slot.device() };
        let current = unsafe { slot.group() };
        if local.is_null() || current.uncertain {
            pr_err!(
                "peer: npu{chip} group unavailable local_null={} uncertain={}\n",
                local.is_null(),
                current.uncertain
            );
            return Err(ENODEV);
        }
        if slot.inflight.load(Ordering::Acquire) != 0 {
            return Err(EBUSY);
        }
        let nnpu = remotes.len() + 1;
        let mut order = [PeerDesc::EMPTY; REMOTES + 1];
        order[0] = PeerDesc {
            file_id: local_file_id,
            npu_id: chip,
            dram_addr: 0,
            dram_size: 0,
        };
        order[1..nnpu].copy_from_slice(remotes);
        for left in 0..nnpu {
            for right in left + 1..nnpu {
                if order[right].file_id < order[left].file_id {
                    order.swap(left, right);
                }
            }
        }
        for position in 0..nnpu {
            if position > 0
                && order[position].file_id == order[position - 1].file_id
            {
                pr_err!(
                    "peer: npu{chip} duplicate file_id={} position={position}\n",
                    order[position].file_id
                );
                return Err(EINVAL);
            }
            let peer = match index(order[position].npu_id) {
                Ok(peer) => peer,
                Err(code) => {
                    pr_err!(
                        "peer: npu{chip} remote npu_id={} outside registered range\n",
                        order[position].npu_id
                    );
                    return Err(code);
                }
            };
            if unsafe { peer.device() }.is_null() {
                pr_err!(
                    "peer: npu{chip} remote npu_id={} has no PCI device\n",
                    order[position].npu_id
                );
                return Err(ENODEV);
            }
            if order[..position]
                .iter()
                .any(|item| item.npu_id == order[position].npu_id)
            {
                pr_err!(
                    "peer: npu{chip} duplicate npu_id={} position={position}\n",
                    order[position].npu_id
                );
                return Err(EINVAL);
            }
        }
        let local_vid = order[..nnpu]
            .iter()
            .position(|item| item.npu_id == chip)
            .ok_or(EINVAL)?;
        if current.active {
            unsafe { unmap(local, current) };
        }
        let mut next = Group {
            local_vid: local_vid as u32,
            local_file_id,
            ats,
            ..Group::EMPTY
        };
        let mut published = false;
        let entries_each = (ENTRIES - nnpu) / nnpu;
        for vid in 0..nnpu {
            if vid == local_vid {
                continue;
            }
            let peer_chip = order[vid].npu_id;
            let remote = unsafe { index(peer_chip)?.device() };
            let mut member = Member {
                chip: peer_chip,
                vid: vid as u32,
                file_id: order[vid].file_id,
                ..Member::EMPTY
            };
            member.bar2 = match map_bar(local, remote, 2, 0, 4u64 << 30, ats) {
                Ok(value) => value,
                Err(code) => {
                    pr_err!(
                        "peer: npu{chip} remote={} BAR2 map returned {code}\n",
                        peer_chip
                    );
                    if published {
                        next.uncertain = true;
                        *current = next;
                    } else {
                        unsafe { unmap(local, &mut next) };
                    }
                    return Err(code);
                }
            };
            next.members[next.count] = member;
            next.count += 1;
            member.bar4 = match map_bar(
                local, remote, 4, HBM_OFFSET, HBM_SPAN, ats,
            ) {
                Ok(value) => value,
                Err(code) => {
                    pr_err!(
                        "peer: npu{chip} remote={} BAR4 map returned {code}\n",
                        peer_chip
                    );
                    if published {
                        next.uncertain = true;
                        *current = next;
                    } else {
                        unsafe { unmap(local, &mut next) };
                    }
                    return Err(code);
                }
            };
            next.members[next.count - 1] = member;
            let translated = if ats == 0 { 0 } else { 2 };
            let payload = [
                vid as u32,
                nnpu as u32,
                translated,
                member.bar2.address as u32,
                (member.bar2.address >> 32) as u32,
                member.bar4.address as u32,
                (member.bar4.address >> 32) as u32,
            ];
            if let Err(code) = crate::admin::exchange(chip, 5, &payload) {
                pr_err!(
                    "peer: npu{chip} remote={} management ID5 returned {code}\n",
                    peer_chip
                );
                next.uncertain = true;
                *current = next;
                return Err(code);
            }
            published = true;
            let entry_start = nnpu + entries_each * vid;
            for entry in entry_start..entry_start + entries_each {
                next.entries[entry] = member.bar4.address;
            }
            if let Some(reply) =
                remotes.iter_mut().find(|item| item.npu_id == peer_chip)
            {
                reply.dram_addr = member.bar4.address;
                reply.dram_size = HBM_SPAN;
            }
        }
        // The function's own window and default slave follow the group as
        // every peer's window does, so the firmware's device lookup and its
        // outbound fallback name this group rather than an earlier owner's.
        if let Err(code) =
            own_window(chip, slot, local, &mut next, local_vid, nnpu, ats)
        {
            pr_err!("peer: npu{chip} own window returned {code}\n");
            next.uncertain = true;
            *current = next;
            return Err(code);
        }
        next.active = true;
        *current = next;
        pr_info!(
            "peer: npu{chip} group ready members={} local_vid={local_vid}\n",
            nnpu
        );
        Ok(())
    });
    if let Err(code) = result {
        pr_err!("peer: npu{chip} group returned {code}\n");
    }
    result
}

/// Programs the function's own BAR2/BAR4 window under its own virtual id
/// (command 5, as for every peer), its device-lookup entries, and its
/// default slave (command 6, function id and the bus address of a host
/// buffer).
fn own_window(
    chip: u32,
    slot: &Peer,
    local: *mut bindings::pci_dev,
    next: &mut Group,
    vid: usize,
    nnpu: usize,
    ats: u16,
) -> Result<(), i32> {
    next.own = Member {
        chip,
        vid: vid as u32,
        file_id: next.local_file_id,
        ..Member::EMPTY
    };
    next.own.bar2 = map_bar(local, local, 2, 0, 4u64 << 30, ats)?;
    next.own.bar4 = map_bar(local, local, 4, HBM_OFFSET, HBM_SPAN, ats)?;
    let translated = if ats == 0 { 0 } else { 2 };
    let own = next.own;
    let payload = [
        vid as u32,
        nnpu as u32,
        translated,
        own.bar2.address as u32,
        (own.bar2.address >> 32) as u32,
        own.bar4.address as u32,
        (own.bar4.address >> 32) as u32,
    ];
    crate::admin::exchange(chip, 5, &payload)?;
    let entries_each = (ENTRIES - nnpu) / nnpu;
    let entry_start = nnpu + entries_each * vid;
    for entry in entry_start..entry_start + entries_each {
        next.entries[entry] = own.bar4.address;
    }
    // SAFETY: the caller holds the gate over this function's slot.
    let slave = unsafe { &mut *slot.slave.get() };
    if slave.is_none() {
        let dev =
            unsafe { (&raw mut (*local).dev).cast::<core::ffi::c_void>() };
        // SAFETY: `local` is the registered, enabled PCI function.
        *slave = Some(unsafe {
            crate::transfer::Coherent::allocate(dev, DEFAULT_SLAVE_BYTES)?
        });
    }
    let bus = slave.as_ref().map_or(0, crate::transfer::Coherent::bus);
    let function = crate::admin::memory_word(chip, 16)?;
    crate::admin::exchange(
        chip,
        6,
        &[function, bus as u32, (bus >> 32) as u32],
    )?;
    Ok(())
}

pub(crate) fn unset_group(chip: u32) -> Result<(), i32> {
    let slot = index(chip)?;
    let _guard = take();
    let group = unsafe { slot.group() };
    if crate::pe::uncertain(chip) {
        group.uncertain = true;
        return Err(EIO);
    }
    if group.uncertain {
        return Err(EIO);
    }
    if crate::node::held(chip) != 0
        || slot.inflight.load(Ordering::Acquire) != 0
    {
        group.pending_clear = true;
        return Ok(());
    }
    unsafe { unmap(slot.device(), group) };
    group.local_vid = 0;
    Ok(())
}

pub(crate) fn maybe_clear(chip: u32) {
    let Ok(slot) = index(chip) else {
        return;
    };
    let _guard = take();
    let group = unsafe { slot.group() };
    if group.pending_clear
        && !group.uncertain
        && !crate::pe::uncertain(chip)
        && crate::node::held(chip) == 0
        && slot.inflight.load(Ordering::Acquire) == 0
    {
        unsafe { unmap(slot.device(), group) };
        group.local_vid = 0;
    }
}

pub(crate) fn vid(chip: u32) -> Result<u32, i32> {
    let slot = index(chip)?;
    let _guard = take();
    let group = unsafe { slot.group() };
    if group.uncertain {
        return Err(EIO);
    }
    Ok(group.local_vid)
}

pub(crate) fn program_atu(
    chip: u32,
    mask: u8,
    base: u64,
    size: u64,
    payload: &[u32],
) -> Result<(), i32> {
    let slot = index(chip)?;
    if mask == 0 {
        return Err(EINVAL);
    }
    // Firmware ID 0 changes only the PEs selected by this mask. A disjoint
    // PE group stays open while the second group's ATU is placed.
    crate::pe::quiescent_mask(chip, mask, || {
        let _guard = take();
        let group = unsafe { slot.group() };
        if group.uncertain {
            return Err(EIO);
        }
        let result = match crate::admin::exchange(chip, 0, payload) {
            Err(EBUSY) => {
                // A previous VM leaves PE firmware active across VFIO's
                // PCI reset. Recovery sends one ID 103, then repeats ID 0.
                // The card belongs exclusively to this VM.
                crate::admin::exchange(chip, 103, &[u32::from(mask)])
                    .and_then(|_| crate::admin::exchange(chip, 0, payload))
            }
            other => other,
        };
        if let Err(code) = result {
            group.uncertain = true;
            return Err(code);
        }
        for pe in 0..8 {
            if mask & (1 << pe) != 0 {
                group.atu_base[pe] = base;
                group.atu_size[pe] = size;
            }
        }
        Ok(())
    })
}

/// Pins the active group's peer IOVAs for one remote request. The global
/// gate covers the map lookup alone; the inflight count keeps every IOVA
/// mapped through the DMA, as `lease_transfer` does for PE PDMA, so remote
/// requests of all cards, PE PDMA, DMAR replay and PE ATU proceed together.
/// Vendor `npu_pdma_remote_uring_cmd` holds its node channel lock alone
/// (npu_pdma_remote.c:497-532).
pub(crate) fn admit_remote(
    chip: u32,
    spans: &[(u64, u64)],
) -> Result<PeerMapLease, i32> {
    let slot = index(chip)?;
    let _guard = take();
    let group = &*unsafe { slot.group() };
    if !group.active || group.uncertain {
        return Err(ENODEV);
    }
    for &(peer, span) in spans {
        let end = peer.checked_add(span).ok_or(EINVAL)?;
        if !group.members[..group.count].iter().any(|member| {
            let base = member.bar4.address;
            let Some(limit) = base.checked_add(member.bar4.size) else {
                return false;
            };
            peer >= base && end <= limit
        }) {
            pr_err!(
                "peer: npu{chip} remote DMA address outside active BAR4 maps peer={peer:#x} size={span}\n"
            );
            return Err(EINVAL);
        }
    }
    slot.inflight.fetch_add(1, Ordering::AcqRel);
    Ok(PeerMapLease {
        slot,
        source: 0,
        destination: 0,
        size: 0,
    })
}

/// Renders `peer_windows`: this function's BAR2 and BAR4 bus windows, the
/// `start+length` the holding kernel assigned, which is the host physical
/// address on bare metal and the guest physical address inside a VM.
pub(crate) fn render_windows(
    chip: u32,
    text: &mut crate::record::Text<'_>,
) -> Result<(), i32> {
    let slot = index(chip)?;
    let _guard = take();
    let device = unsafe { slot.device() };
    if device.is_null() {
        return Err(ENODEV);
    }
    for (name, bar) in [("bar2", 2usize), ("bar4", 4usize)] {
        // SAFETY: a registered device stays live until `withdraw`, which
        // takes the same gate.
        let resource = unsafe { &(*device).resource[bar] };
        let length = resource
            .end
            .checked_sub(resource.start)
            .and_then(|value| value.checked_add(1))
            .unwrap_or(0);
        text.key(name).hex(resource.start).raw(b"+").hex(length);
    }
    Ok(())
}

/// Renders `atu_state`: the peer group, the OATU entries and the PE ATU
/// windows this module programmed into the function.
pub(crate) fn render_state(
    chip: u32,
    text: &mut crate::record::Text<'_>,
) -> Result<(), i32> {
    let slot = index(chip)?;
    let _guard = take();
    let group = &*unsafe { slot.group() };
    text.key("active").decimal(u64::from(group.active));
    text.key("uncertain").decimal(u64::from(group.uncertain));
    text.key("vid").decimal(u64::from(group.local_vid));
    text.key("nnpu").decimal(if group.active {
        group.count as u64 + 1
    } else {
        0
    });
    text.key("ats").decimal(u64::from(group.ats));
    if group.own.bar4.size != 0 {
        text.key("own")
            .decimal(u64::from(group.own.vid))
            .raw(b":")
            .hex(group.own.bar2.address)
            .raw(b":")
            .hex(group.own.bar4.address);
    }
    for member in &group.members[..group.count] {
        text.key("peer")
            .decimal(u64::from(member.vid))
            .raw(b":npu")
            .decimal(u64::from(member.chip))
            .raw(b":")
            .hex(member.bar2.address)
            .raw(b":")
            .hex(member.bar4.address);
    }
    for (entry, address) in group.entries.iter().enumerate() {
        if *address != 0 {
            text.key("oatu")
                .decimal(entry as u64)
                .raw(b":")
                .hex(*address);
        }
    }
    for (pe, (base, size)) in
        group.atu_base.iter().zip(group.atu_size.iter()).enumerate()
    {
        if *size != 0 {
            text.key("pe")
                .decimal(pe as u64)
                .raw(b":")
                .hex(*base)
                .raw(b"+")
                .hex(*size);
        }
    }
    Ok(())
}

/// Retains a group's IOVAs after a remote STOP left DMA ownership open.
pub(crate) fn mark_uncertain(chip: u32) {
    let Ok(slot) = index(chip) else {
        return;
    };
    let _guard = take();
    unsafe { slot.group() }.uncertain = true;
}

pub(crate) fn copy_peer(
    chip: u32,
    direction: u32,
    source: u64,
    destination: u64,
    length: usize,
    ats: bool,
) -> Result<usize, i32> {
    if direction > 1 {
        return Err(EINVAL);
    }
    let span = u64::try_from(length).map_err(|_| EINVAL)?;
    let peer = if direction == 1 { destination } else { source };
    let _mapping = admit_remote(chip, &[(peer, span)])?;
    let lease = crate::admin::lease_channel(chip)?;
    let result = unsafe {
        lease.bridge().copy_remote_device(
            lease.channel(),
            direction,
            source,
            destination,
            length,
            ats,
        )
    };
    drop(lease);
    if matches!(result, Err(-117)) {
        mark_uncertain(chip);
    }
    result
}
