// SPDX-License-Identifier: GPL-2.0
//! Per-function peer BAR mappings for the RNGD dmar group and PE DMA tasks.
//!
//! The 2026.3.1 `npu_dmar_ncdev.c` UAPI describes at most seven remotes.
//! These tables keep mapped IOVAs alive until the dmar group is released and
//! all PE opens have ended. The global gate serializes PCI registration,
//! group changes, peer transfer and PCI removal.

use core::cell::UnsafeCell;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use kernel::bindings;
use kernel::prelude::*;

const FUNCTIONS: usize = 8;
const REMOTES: usize = 7;
const ENTRIES: usize = 16;
const HBM_OFFSET: u64 = 0x1000_0000;
const HBM_SPAN: u64 = (48u64 << 30) - (512u64 << 20);
const REMOTE_BASE: u64 = 0x80_0000_0000;
const REMOTE_END: u64 = 0x90_0000_0000;
const PE_BASE: u64 = 0xc0_0000_0000;
const EINVAL: i32 = -22;
const EBUSY: i32 = -16;
const ENODEV: i32 = -19;
const EIO: i32 = -5;

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct PeerDesc {
    pub(crate) file_id: u32,
    pub(crate) npu_id: u32,
    pub(crate) dram_addr: u64,
    pub(crate) dram_size: u64,
}

impl PeerDesc {
    pub(crate) const EMPTY: Self = Self { file_id: 0, npu_id: 0, dram_addr: 0, dram_size: 0 };
}

const _: () = assert!(core::mem::size_of::<PeerDesc>() == 24);

#[derive(Clone, Copy)]
struct Mapping { address: u64, size: u64, mapped: bool }

impl Mapping {
    const EMPTY: Self = Self { address: 0, size: 0, mapped: false };
}

#[derive(Clone, Copy)]
struct Member { chip: u32, vid: u32, file_id: u32, bar2: Mapping, bar4: Mapping }

impl Member {
    const EMPTY: Self = Self { chip: u32::MAX, vid: 0, file_id: 0, bar2: Mapping::EMPTY, bar4: Mapping::EMPTY };
}

#[derive(Clone, Copy)]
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
}

impl Group {
    const EMPTY: Self = Self {
        members: [Member::EMPTY; REMOTES], count: 0, local_vid: 0, local_file_id: 0,
        entries: [0; ENTRIES], atu_base: [0; 8], atu_size: [0; 8],
        active: false, uncertain: false, pending_clear: false, ats: 0,
    };
}

struct State {
    gate: AtomicBool,
    devices: UnsafeCell<[*mut bindings::pci_dev; FUNCTIONS]>,
    groups: UnsafeCell<[Group; FUNCTIONS]>,
    inflight: [AtomicU32; FUNCTIONS],
}

// Every read/write of the two cells occurs while `gate` is held.
unsafe impl Sync for State {}

static STATE: State = State {
    gate: AtomicBool::new(false),
    devices: UnsafeCell::new([ptr::null_mut(); FUNCTIONS]),
    groups: UnsafeCell::new([Group::EMPTY; FUNCTIONS]),
    inflight: [const { AtomicU32::new(0) }; FUNCTIONS],
};

struct Guard;

impl Drop for Guard {
    fn drop(&mut self) { STATE.gate.store(false, Ordering::Release); }
}

fn take() -> Guard {
    loop {
        if STATE.gate.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_ok() {
            return Guard;
        }
        // Group changes and PCI removal happen in sleepable kernel context.
        unsafe { bindings::msleep(1) };
    }
}

fn index(chip: u32) -> Result<usize, i32> {
    usize::try_from(chip).ok().filter(|value| *value < FUNCTIONS).ok_or(ENODEV)
}

/// Pins a group's peer IOVAs while a PE DMA command owns its addresses.
pub(crate) struct PeerMapLease {
    slot: usize,
    pub(crate) source: u64,
    pub(crate) destination: u64,
    pub(crate) size: u32,
}

impl Drop for PeerMapLease {
    fn drop(&mut self) { STATE.inflight[self.slot].fetch_sub(1, Ordering::AcqRel); }
}

pub(crate) fn lease_transfer(chip: u32, pe: usize, words: &[u64; 3]) -> Result<PeerMapLease, i32> {
    let slot = index(chip)?;
    if pe >= 8 { return Err(EINVAL); }
    let [source, destination, size] = *words;
    if destination < REMOTE_BASE || destination >= REMOTE_END || size == 0 || size >= (1u64 << 32) {
        return Err(EINVAL);
    }
    if STATE.gate.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        return Err(EBUSY);
    }
    let _guard = Guard;
    let groups = unsafe { &*STATE.groups.get() };
    let group = &groups[slot];
    if !group.active || group.uncertain { return Err(ENODEV); }
    let entry = ((destination - REMOTE_BASE) >> 32) as usize;
    let address = group.entries[entry];
    if address == 0 || (destination & 0xffff_ffff).checked_add(size).is_none_or(|end| end > (1u64 << 32)) {
        return Err(EINVAL);
    }
    let base = group.atu_base[pe];
    let window_size = group.atu_size[pe];
    if base != 0 && source.checked_sub(PE_BASE + (512u64 << 20))
        .and_then(|offset| offset.checked_add(size)).is_none_or(|end| end > window_size)
    {
        return Err(EINVAL);
    }
    let inward = if base == 0 { Some(source) } else {
        source.checked_sub(PE_BASE + (512u64 << 20)).and_then(|offset| base.checked_add(offset))
    }.ok_or(EINVAL)?;
    if inward < PE_BASE || inward.checked_add(size).is_none_or(|end| end > PE_BASE + (48u64 << 30)) {
        return Err(EINVAL);
    }
    let remote = address.checked_add(destination & 0xffff_ffff).ok_or(EINVAL)?;
    STATE.inflight[slot].fetch_add(1, Ordering::AcqRel);
    Ok(PeerMapLease { slot, source: inward, destination: remote, size: size as u32 })
}

pub(crate) fn register(chip: u32, device: *mut bindings::pci_dev) -> Result<(), i32> {
    let index = index(chip)?;
    if device.is_null() { return Err(ENODEV); }
    let _guard = take();
    let devices = unsafe { &mut *STATE.devices.get() };
    if !devices[index].is_null() { return Err(EBUSY); }
    devices[index] = device;
    Ok(())
}

unsafe fn unmap(local: *mut bindings::pci_dev, group: &mut Group) {
    if local.is_null() { return; }
    let dev = unsafe { &raw mut (*local).dev };
    for member in &mut group.members[..group.count] {
        for mapping in [&mut member.bar2, &mut member.bar4] {
            if mapping.mapped {
                unsafe {
                    bindings::dma_unmap_resource(
                        dev, mapping.address, mapping.size as usize,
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
    let Ok(index) = index(chip) else { return; };
    let _guard = take();
    let devices = unsafe { &mut *STATE.devices.get() };
    let groups = unsafe { &mut *STATE.groups.get() };
    for owner in 0..FUNCTIONS {
        let affected = owner == index || groups[owner].members[..groups[owner].count]
            .iter().any(|member| member.chip == chip);
        if affected {
            while STATE.inflight[owner].load(Ordering::Acquire) != 0 {
                unsafe { bindings::msleep(1) };
            }
            let local = devices[owner];
            unsafe { unmap(local, &mut groups[owner]) };
            groups[owner].uncertain = owner != index;
        }
    }
    groups[index] = Group::EMPTY;
    devices[index] = ptr::null_mut();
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
    let length = resource.end.checked_sub(resource.start).and_then(|value| value.checked_add(1)).ok_or(EINVAL)?;
    if offset.checked_add(size).is_none_or(|end| end > length) {
        pr_err!("peer: BAR{bar} extent invalid offset={offset:#x} size={size:#x} length={length:#x}\n");
        return Err(EINVAL);
    }
    let physical = resource.start.checked_add(offset).ok_or(EINVAL)?;
    if ats == 1 {
        if physical.checked_add(size).is_none_or(|end| end > (1u64 << 47)) {
            pr_err!("peer: BAR{bar} ATS physical range invalid base={physical:#x} size={size:#x}\n");
            return Err(EINVAL);
        }
        return Ok(Mapping { address: physical, size, mapped: false });
    }
    let dev = unsafe { &raw mut (*local).dev };
    let address = unsafe {
        bindings::dma_map_resource(
            dev, physical, size as usize, bindings::dma_data_direction_DMA_BIDIRECTIONAL,
            bindings::DMA_ATTR_FORCE_CONTIGUOUS as _,
        )
    };
    if address == 0 || address == u64::MAX {
        pr_err!("peer: BAR{bar} dma_map_resource failed physical={physical:#x} size={size:#x} result={address:#x}\n");
        return Err(EIO);
    }
    if address.checked_add(size).is_none_or(|end| end > (1u64 << 47)) {
        pr_err!("peer: BAR{bar} mapped IOVA outside 47 bits address={address:#x} size={size:#x}\n");
        unsafe {
            bindings::dma_unmap_resource(
                dev, address, size as usize,
                bindings::dma_data_direction_DMA_BIDIRECTIONAL,
                bindings::DMA_ATTR_FORCE_CONTIGUOUS as _,
            )
        };
        return Err(EINVAL);
    }
    Ok(Mapping { address, size, mapped: true })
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
    let groups = unsafe { &mut *STATE.groups.get() };
    let group = &mut groups[slot];
    if group.uncertain {
        return Err(EIO);
    }
    if !group.active || group.ats != ats || group.local_file_id != local_file_id
        || group.count != remotes.len()
    {
        return Ok(false);
    }
    let mut seen = 0u8;
    for remote in remotes.iter() {
        let Some((position, _)) = group.members[..group.count].iter().enumerate()
            .find(|(_, member)| member.chip == remote.npu_id && member.file_id == remote.file_id)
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
        let Some(member) = group.members[..group.count].iter()
            .find(|member| member.chip == remote.npu_id && member.file_id == remote.file_id)
        else {
            return Ok(false);
        };
        remote.dram_addr = member.bar4.address;
        remote.dram_size = member.bar4.size;
    }
    // An earlier explicit UNSET may have deferred teardown until PE close.
    // A new, identical SET from a live dmar file retains the same IOVAs.
    group.pending_clear = false;
    pr_info!("peer: npu{chip} reused identical group with {} remotes\n", group.count);
    Ok(true)
}

/// Installs one dmar group, mapping peer BAR2/BAR4 and programming ID 5.
/// A failed management exchange retains its IOVAs, since firmware may have
/// consumed the command before the host observed its completion.
pub(crate) fn set_group(
    chip: u32,
    local_file_id: u32,
    ats: u16,
    remotes: &mut [PeerDesc],
) -> Result<(), i32> {
    if remotes.len() > REMOTES || ats > 1 {
        pr_err!("peer: npu{chip} invalid group remotes={} ats={ats}\n", remotes.len());
        return Err(EINVAL);
    }
    pr_info!("peer: npu{chip} group start local_file_id={local_file_id} remotes={} ats={ats}\n", remotes.len());
    if reuse_identical_group(chip, local_file_id, ats, remotes)? {
        return Ok(());
    }
    let result = crate::pe::quiescent(chip, || {
        let slot = index(chip)?;
        let _guard = take();
        let devices = unsafe { &*STATE.devices.get() };
        let groups = unsafe { &mut *STATE.groups.get() };
        let local = devices[slot];
        if local.is_null() || groups[slot].uncertain {
            pr_err!("peer: npu{chip} group unavailable local_null={} uncertain={}\n", local.is_null(), groups[slot].uncertain);
            return Err(ENODEV);
        }
        if STATE.inflight[slot].load(Ordering::Acquire) != 0 { return Err(EBUSY); }
        let nnpu = remotes.len() + 1;
        let mut order = [PeerDesc::EMPTY; FUNCTIONS];
        order[0] = PeerDesc { file_id: local_file_id, npu_id: chip, dram_addr: 0, dram_size: 0 };
        order[1..nnpu].copy_from_slice(remotes);
        for left in 0..nnpu {
            for right in left + 1..nnpu {
                if order[right].file_id < order[left].file_id { order.swap(left, right); }
            }
        }
        for position in 0..nnpu {
            if position > 0 && order[position].file_id == order[position - 1].file_id {
                pr_err!("peer: npu{chip} duplicate file_id={} position={position}\n", order[position].file_id);
                return Err(EINVAL);
            }
            let peer = match index(order[position].npu_id) {
                Ok(peer) => peer,
                Err(code) => {
                    pr_err!("peer: npu{chip} remote npu_id={} outside registered range\n", order[position].npu_id);
                    return Err(code);
                }
            };
            if devices[peer].is_null() {
                pr_err!("peer: npu{chip} remote npu_id={} has no PCI device\n", order[position].npu_id);
                return Err(ENODEV);
            }
            if order[..position].iter().any(|item| item.npu_id == order[position].npu_id) {
                pr_err!("peer: npu{chip} duplicate npu_id={} position={position}\n", order[position].npu_id);
                return Err(EINVAL);
            }
        }
        let local_vid = order[..nnpu].iter().position(|item| item.npu_id == chip).ok_or(EINVAL)?;
        if groups[slot].active { unsafe { unmap(local, &mut groups[slot]) }; }
        let mut next = Group { local_vid: local_vid as u32, local_file_id, ats, ..Group::EMPTY };
        let mut published = false;
        let entries_each = (ENTRIES - nnpu) / nnpu;
        for vid in 0..nnpu {
            if vid == local_vid { continue; }
            let peer_chip = order[vid].npu_id;
            let remote = devices[index(peer_chip)?];
            let mut member = Member { chip: peer_chip, vid: vid as u32, file_id: order[vid].file_id, ..Member::EMPTY };
            member.bar2 = match map_bar(local, remote, 2, 0, 4u64 << 30, ats) {
                Ok(value) => value,
                Err(code) => {
                    pr_err!("peer: npu{chip} remote={} BAR2 map returned {code}\n", peer_chip);
                    if published {
                        next.uncertain = true;
                        groups[slot] = next;
                    } else {
                        unsafe { unmap(local, &mut next) };
                    }
                    return Err(code);
                }
            };
            next.members[next.count] = member;
            next.count += 1;
            member.bar4 = match map_bar(local, remote, 4, HBM_OFFSET, HBM_SPAN, ats) {
                Ok(value) => value,
                Err(code) => {
                    pr_err!("peer: npu{chip} remote={} BAR4 map returned {code}\n", peer_chip);
                    if published {
                        next.uncertain = true;
                        groups[slot] = next;
                    } else {
                        unsafe { unmap(local, &mut next) };
                    }
                    return Err(code);
                }
            };
            next.members[next.count - 1] = member;
            let translated = if ats == 0 { 0 } else { 2 };
            let payload = [
                vid as u32, nnpu as u32, translated,
                member.bar2.address as u32, (member.bar2.address >> 32) as u32,
                member.bar4.address as u32, (member.bar4.address >> 32) as u32,
            ];
            if let Err(code) = crate::admin::exchange(chip, 5, &payload) {
                pr_err!("peer: npu{chip} remote={} management ID5 returned {code}\n", peer_chip);
                next.uncertain = true;
                groups[slot] = next;
                return Err(code);
            }
            published = true;
            let entry_start = nnpu + entries_each * vid;
            for entry in entry_start..entry_start + entries_each {
                next.entries[entry] = member.bar4.address;
            }
            if let Some(reply) = remotes.iter_mut().find(|item| item.npu_id == peer_chip) {
                reply.dram_addr = member.bar4.address;
                reply.dram_size = HBM_SPAN;
            }
        }
        next.active = true;
        groups[slot] = next;
        pr_info!("peer: npu{chip} group ready members={} local_vid={local_vid}\n", nnpu);
        Ok(())
    });
    if let Err(code) = result {
        pr_err!("peer: npu{chip} group returned {code}\n");
    }
    result
}

pub(crate) fn unset_group(chip: u32) -> Result<(), i32> {
    let slot = index(chip)?;
    let _guard = take();
    let devices = unsafe { &*STATE.devices.get() };
    let groups = unsafe { &mut *STATE.groups.get() };
    if crate::pe::uncertain(chip) {
        groups[slot].uncertain = true;
        return Err(EIO);
    }
    if groups[slot].uncertain { return Err(EIO); }
    if crate::node::held(chip) != 0 || STATE.inflight[slot].load(Ordering::Acquire) != 0 {
        groups[slot].pending_clear = true;
        return Ok(());
    }
    unsafe { unmap(devices[slot], &mut groups[slot]) };
    groups[slot].local_vid = 0;
    Ok(())
}

pub(crate) fn maybe_clear(chip: u32) {
    let Ok(slot) = index(chip) else { return; };
    let _guard = take();
    let devices = unsafe { &*STATE.devices.get() };
    let groups = unsafe { &mut *STATE.groups.get() };
    if groups[slot].pending_clear && !groups[slot].uncertain
        && !crate::pe::uncertain(chip) && crate::node::held(chip) == 0
        && STATE.inflight[slot].load(Ordering::Acquire) == 0 {
        unsafe { unmap(devices[slot], &mut groups[slot]) };
        groups[slot].local_vid = 0;
    }
}

pub(crate) fn vid(chip: u32) -> Result<u32, i32> {
    let slot = index(chip)?;
    let _guard = take();
    let groups = unsafe { &*STATE.groups.get() };
    if groups[slot].uncertain { return Err(EIO); }
    Ok(groups[slot].local_vid)
}

pub(crate) fn program_atu(chip: u32, mask: u8, base: u64, size: u64, payload: &[u32]) -> Result<(), i32> {
    let slot = index(chip)?;
    if mask == 0 { return Err(EINVAL); }
    // Firmware ID 0 changes only the PEs selected by this mask. A disjoint
    // PE group can remain open while the second group's ATU is placed.
    crate::pe::quiescent_mask(chip, mask, || {
        let _guard = take();
        let groups = unsafe { &mut *STATE.groups.get() };
        if groups[slot].uncertain { return Err(EIO); }
        let result = match crate::admin::exchange(chip, 0, payload) {
            Err(EBUSY) => {
                // A previous VM can leave PE firmware active across VFIO's
                // PCI reset. The isolated 9e recovery used one ID 103, then
                // repeated ID 0. The card belongs exclusively to this VM.
                crate::admin::exchange(chip, 103, &[u32::from(mask)])
                    .and_then(|_| crate::admin::exchange(chip, 0, payload))
            }
            other => other,
        };
        if let Err(code) = result {
            groups[slot].uncertain = true;
            return Err(code);
        }
        for pe in 0..8 {
            if mask & (1 << pe) != 0 {
                groups[slot].atu_base[pe] = base;
                groups[slot].atu_size[pe] = size;
            }
        }
        Ok(())
    })
}

pub(crate) fn transfer(chip: u32, pe: usize, words: &[u64; 3]) -> i64 {
    let result = transfer_checked(chip, pe, words);
    pr_info!(
        "peer: PDMA npu{chip} pe={pe} src={:#x} dst={:#x} size={} result={result}\n",
        words[0], words[1], words[2]
    );
    result
}

/// Copies local HBM to one BAR4 IOVA published by this active peer group.
/// The remote PDMA UAPI carries the already mapped DMA address; it does not
/// use PE firmware's 0x80..0x90 encoded remote-address window.
pub(crate) fn copy_to_remote(
    chip: u32,
    channel: usize,
    source: u64,
    destination: u64,
    length: usize,
) -> Result<usize, i32> {
    copy_peer(chip, channel, 1, source, destination, length, false)
}

pub(crate) fn copy_peer(
    chip: u32,
    channel: usize,
    direction: u32,
    source: u64,
    destination: u64,
    length: usize,
    ats: bool,
) -> Result<usize, i32> {
    if direction > 1 { return Err(EINVAL); }
    let slot = index(chip)?;
    let span = u64::try_from(length).map_err(|_| EINVAL)?;
    let peer = if direction == 1 { destination } else { source };
    let end = peer.checked_add(span).ok_or(EINVAL)?;
    let _guard = take();
    let group = &mut unsafe { &mut *STATE.groups.get() }[slot];
    if !group.active || group.uncertain { return Err(ENODEV); }
    if !group.members[..group.count].iter().any(|member| {
        let base = member.bar4.address;
        let Some(limit) = base.checked_add(member.bar4.size) else { return false; };
        peer >= base && end <= limit
    }) {
        pr_err!("peer: npu{chip} remote DMA address outside active BAR4 maps peer={peer:#x} size={length}\n");
        return Err(EINVAL);
    }
    let result = crate::admin::with_bridge(chip, channel, |bridge| unsafe {
        bridge.copy_remote_device(channel, direction, source, destination, length, ats)
    });
    if matches!(result, Err(-117)) { group.uncertain = true; }
    result
}

fn transfer_checked(chip: u32, pe: usize, words: &[u64; 3]) -> i64 {
    let Ok(slot) = index(chip) else { return i64::from(ENODEV); };
    if pe >= 8 { return i64::from(EINVAL); }
    let [source, destination, size] = *words;
    if destination < REMOTE_BASE || destination >= REMOTE_END || size == 0 || size >= (1u64 << 32) {
        return i64::from(EINVAL);
    }
    let _guard = take();
    let groups = unsafe { &*STATE.groups.get() };
    let group = &groups[slot];
    if !group.active || group.uncertain { return i64::from(ENODEV); }
    let entry = ((destination - REMOTE_BASE) >> 32) as usize;
    let address = group.entries[entry];
    if address == 0 || (destination & 0xffff_ffff).checked_add(size).is_none_or(|end| end > (1u64 << 32)) {
        return i64::from(EINVAL);
    }
    let base = group.atu_base[pe];
    let window_size = group.atu_size[pe];
    if base != 0 && source.checked_sub(PE_BASE + (512u64 << 20))
        .and_then(|offset| offset.checked_add(size))
        .is_none_or(|end| end > window_size)
    {
        return i64::from(EINVAL);
    }
    // Vendor pe_pdma.c:155-159 passes desc->src unchanged without an ATU,
    // or applies the ATU base after subtracting the PE HBM base and the
    // 512 MiB firmware reservation. BAR4's 256 MiB offset applies only to
    // peer resource mapping and must not be added to this PLDA source.
    let inward = if base == 0 {
        Some(source)
    } else {
        source.checked_sub(PE_BASE + (512u64 << 20))
            .and_then(|offset| base.checked_add(offset))
    };
    let Some(inward) = inward else { return i64::from(EINVAL); };
    if inward < PE_BASE || inward.checked_add(size).is_none_or(|end| end > PE_BASE + (48u64 << 30)) {
        return i64::from(EINVAL);
    }
    let Some(remote) = address.checked_add(destination & 0xffff_ffff) else { return i64::from(EINVAL); };
    pr_info!("peer: PDMA mapped npu{chip} pe={pe} src={inward:#x} dst={remote:#x} size={size}\n");
    match crate::admin::with_bridge(chip, 0, |bridge| {
        // SAFETY: peer gate holds the IOVA mapping, while with_bridge holds
        // the bound PCI bridge and serializes its DMA channels.
        unsafe { bridge.copy_device(0, inward, remote, size as usize) }
    }) {
        Ok(_) => 0,
        Err(code) => i64::from(code),
    }
}
