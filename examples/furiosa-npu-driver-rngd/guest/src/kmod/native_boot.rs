// SPDX-License-Identifier: GPL-2.0
//! Management-CPU PE SRAM placement and register boot for authored images.

use kernel::bindings;
use kernel::prelude::*;

const IMAGE_BASE: u64 = 0xffff_ffc0_1000_0000;
const SRAM_BYTES: usize = 8 * 1024 * 1024;
const PE_BAR_BYTES: u64 = 0x2000_0000;
const PE_SPM_PHYSICAL: u64 = 0x1_0000_0000;
const PE_SPM_RESOURCE_BYTES: u64 = 0x0038_0000;
const HBM_IMAGE_BASE: u64 = 0xc0_1000_0000;
const HBM_IMAGE_STRIDE: u64 = 0x0040_0000;
const INVALID: i32 = -22;
const DEVICE: i32 = -19;
const IO: i32 = -5;
const TIMEOUT: i32 = -110;

unsafe extern "C" {
    fn msleep(msecs: u32);
}

#[derive(Clone, Copy)]
struct Layout {
    silicon: u64,
    nec: u64,
    state: u64,
    reserved: u64,
    pec: u64,
    core: u64,
    sram_resource: u64,
    pec_enable: u32,
}

const RELEASE_2026_2: Layout = Layout {
    silicon: 0x834250, nec: 0x834268, state: 0x838178,
    reserved: 0x836f80, pec: 0x836d70, core: 0x836db8,
    sram_resource: 0x836e00,
    pec_enable: 0x00c0_000f,
};

const RELEASE_2026_3: Layout = Layout {
    silicon: 0x833250, nec: 0x833268, state: 0x8370d0,
    reserved: 0x835ed8, pec: 0x835cb8, core: 0x835d00,
    sram_resource: 0x835d58,
    pec_enable: 0x00c0_0007,
};

fn read32(chip: u32, address: u64) -> Result<u32, i32> {
    let reply = crate::admin::exchange(
        chip, 100, &[address as u32, (address >> 32) as u32],
    )?;
    if reply.count != 1 { return Err(IO); }
    Ok(reply.data[0])
}

fn write32(chip: u32, address: u64, value: u32) -> Result<(), i32> {
    let reply = crate::admin::exchange(
        chip, 101, &[address as u32, (address >> 32) as u32, value],
    ).map_err(|code| {
        pr_err!("native boot: npu{chip} admin101 address={address:#x} value={value:#x} returned {code}\n");
        code
    })?;
    if reply.count != 0 { return Err(IO); }
    Ok(())
}

fn read64(chip: u32, address: u64) -> Result<u64, i32> {
    let low = read32(chip, address)?;
    let high = read32(chip, address + 4)?;
    Ok(u64::from(low) | (u64::from(high) << 32))
}

fn update32(chip: u32, address: u64, clear: u32, set: u32) -> Result<(), i32> {
    let value = (read32(chip, address)? & !clear) | set;
    write32(chip, address, value)
}

fn pointer(chip: u32, image_offset: u64) -> Result<u64, i32> {
    let address = read64(chip, IMAGE_BASE + image_offset)?;
    if address == 0 || address & 3 != 0 { return Err(DEVICE); }
    Ok(address)
}

fn layout(chip: u32) -> Result<Layout, i32> {
    let reply = crate::admin::exchange(chip, 113, &[])?;
    if reply.count < 3 { return Err(DEVICE); }
    let mut release = [0u8; 12];
    for (index, word) in reply.data[..3].iter().enumerate() {
        release[index * 4..index * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    if release.starts_with(b"2026.2.2") { Ok(RELEASE_2026_2) }
    else if release.starts_with(b"2026.3.0") { Ok(RELEASE_2026_3) }
    else { Err(DEVICE) }
}

#[derive(Clone, Copy)]
struct Control {
    physical: u32,
    local: u32,
    cluster: u32,
    clock_index: usize,
    reserved: u32,
    nec: u64,
    pec: u64,
    core: u64,
}

fn control(chip: u32, map: Layout, pe: u32) -> Result<Control, i32> {
    let silicon = read32(chip, IMAGE_BASE + map.silicon)?;
    if silicon > 1 { return Err(DEVICE); }
    let nec = pointer(chip, map.nec)?;
    let reserved = pointer(chip, map.reserved)?;
    for index in 0..8u64 {
        let state = IMAGE_BASE + map.state + 48 * index;
        let physical = read32(chip, state)?;
        if physical != pe { continue; }
        let local = read32(chip, state + 4)?;
        let cluster = if silicon == 0 { read32(chip, state + 8)? } else { 1 };
        let reserved = read32(chip, reserved + index * 4)?;
        if local >= 4 || cluster >= 2 || reserved > 64 { return Err(DEVICE); }
        let clock_index = physical as usize + if silicon == 0 { 0 } else { 4 };
        let entry = u64::from(physical) * 8;
        return Ok(Control {
            physical, local, cluster, clock_index, reserved, nec,
            pec: pointer(chip, map.pec + entry)?,
            core: pointer(chip, map.core + entry)?,
        });
    }
    Err(DEVICE)
}

fn sram_mapping(chip: u32, map: Layout, pe: u32, bytes: usize) -> Result<(u64, u64, u64), i32> {
    let entry = IMAGE_BASE + map.sram_resource + u64::from(pe) * 24;
    let physical = read64(chip, entry)?;
    let mapped = read64(chip, entry + 8)?;
    let extent = read64(chip, entry + 16)?;
    if physical != PE_SPM_PHYSICAL + u64::from(pe) * PE_BAR_BYTES
        || mapped < 0xffff_ff80_0000_0000 || mapped >= u64::MAX - 4095
        || mapped & 3 != 0 || bytes as u64 > extent || extent != PE_SPM_RESOURCE_BYTES
    { return Err(DEVICE); }
    Ok((physical, mapped, extent))
}

fn clock_bit(pe: &Control) -> u32 { 1 << (pe.cluster * 5 + pe.local) }
fn idle_bit(pe: &Control) -> u32 { 1 << pe.local }
fn idle_base(pe: &Control) -> u64 { 0x2000 + u64::from(pe.cluster) * 0x400 }

fn park(chip: u32, pe: &Control) -> Result<(), i32> {
    let bit = clock_bit(pe);
    let clock = read32(chip, pe.nec + 0x10)?;
    if clock & bit != 0 {
        let idle = idle_base(pe);
        update32(chip, pe.nec + idle + 8, 0, idle_bit(pe))?;
        let mut ready = false;
        for _ in 0..1000 {
            if read32(chip, pe.nec + idle)? & idle_bit(pe) != 0 {
                ready = true;
                break;
            }
            unsafe { msleep(1) };
        }
        if !ready { return Err(TIMEOUT); }
    }
    update32(chip, pe.nec + 0x14, 0, bit)?;
    update32(chip, pe.nec + 0x10, bit, 0)
}

/// Returns a PE left running by an earlier owner to NEC reset with its clock
/// off. The idle handshake is bounded; reset follows it in every case.
fn hold(chip: u32, pe: &Control) -> Result<(), i32> {
    let bit = clock_bit(pe);
    if read32(chip, pe.nec + 0x10)? & bit != 0 {
        let idle = idle_base(pe);
        update32(chip, pe.nec + idle + 8, 0, idle_bit(pe))?;
        for _ in 0..1000 {
            if read32(chip, pe.nec + idle)? & idle_bit(pe) != 0 { break; }
            unsafe { msleep(1) };
        }
    }
    update32(chip, pe.nec + 0x14, 0, bit)?;
    update32(chip, pe.nec + 0x10, bit, 0)
}

fn release_idle(chip: u32, pe: &Control) -> Result<(), i32> {
    let idle = idle_base(pe);
    let bit = idle_bit(pe);
    if read32(chip, pe.nec + idle + 4)? & bit == 0 { return Ok(()); }
    update32(chip, pe.nec + idle + 8, bit, 0)?;
    for _ in 0..1000 {
        if read32(chip, pe.nec + idle)? & bit == 0 { return Ok(()); }
        unsafe { msleep(1) };
    }
    Err(TIMEOUT)
}

fn prepare_core(chip: u32, pe: &Control, clock: u32) -> Result<(), i32> {
    if clock & 0x3ff == 0 { return Err(INVALID); }
    let bit = clock_bit(pe);
    update32(chip, pe.nec + 0x10, 0, bit)?;
    update32(chip, pe.nec + 0x14, bit, 0)?;
    release_idle(chip, pe)?;
    update32(chip, pe.pec + 0xc04, 0, 7)?;
    update32(chip, pe.pec + 0xc08, 7, 0)?;
    write32(chip, pe.pec + 0xc00, clock & 0x3ff)?;
    if read32(chip, pe.pec + 0xd24)? & 7 == 7 {
        update32(chip, pe.pec + 0xd20, 7, 0)?;
        let mut settled = false;
        for _ in 0..1000 {
            if read32(chip, pe.pec + 0xd28)? & 7 == 0 {
                settled = true;
                break;
            }
            unsafe { msleep(1) };
        }
        if !settled { return Err(TIMEOUT); }
    }
    Ok(())
}

fn finish_prepare(chip: u32, pe: &Control, enable: u32) -> Result<(), i32> {
    for offset in [0xc90, 0xc94, 0xc98, 0xc9c] {
        write32(chip, pe.pec + offset, 0x0fff_ffff)?;
    }
    write32(chip, pe.pec + 0xcb8, 1)?;
    write32(chip, pe.pec + 0xc28, enable)
}

/// Establishes management-owned NEC and PEC state and returns each PE's
/// reserved slice index for the userspace 64-bit register publisher.
pub(crate) fn prepare(chip: u32, mask: u32, reserved: &mut [u32; 8]) -> Result<(), i32> {
    if mask == 0 || mask & !0xff != 0 { return Err(INVALID); }
    let map = layout(chip)?;
    let config = crate::admin::exchange(chip, 120, &[])?;
    if config.count < 8 { return Err(DEVICE); }
    for physical in 0..8 {
        if mask & (1 << physical) == 0 { continue; }
        let pe = control(chip, map, physical)?;
        if pe.clock_index >= config.count { return Err(DEVICE); }
        hold(chip, &pe)?;
        prepare_core(chip, &pe, config.data[pe.clock_index])?;
        // The core resets stay asserted until `start` releases the placed image.
        update32(chip, pe.core + 4, 0x1f, 0)?;
        reserved[physical as usize] = pe.reserved;
    }
    Ok(())
}

/// Places one authored image in the HBM input for management DMA into PE SPM.
///
/// # Safety
/// The channel node owns the PCI function and `user` names a live caller buffer.
pub(crate) unsafe fn stage(
    chip: u32, function: *mut bindings::pci_dev, mask: u32,
    user: u64, size: u32,
) -> Result<usize, i32> {
    let bytes = size as usize;
    if function.is_null() || mask == 0 || mask & !0xff != 0
        || bytes == 0 || bytes > SRAM_BYTES || bytes & 3 != 0
    { return Err(INVALID); }
    let map = layout(chip)?;
    let mut controls: [Option<(Control, u64)>; 8] = core::array::from_fn(|_| None);
    for pe in 0..8 {
        if mask & (1 << pe) != 0 {
            let selected = control(chip, map, pe)?;
            let (physical, mapped, extent) = sram_mapping(chip, map, pe, bytes)?;
            pr_info!("native boot: npu{chip} pe{pe} SPM physical={physical:#x} mapping={mapped:#x} length={extent:#x} image={size}\n");
            controls[pe as usize] = Some((selected, physical));
        }
    }
    let _ = user.checked_add(u64::from(size)).ok_or(INVALID)?;
    for pe in 0..8usize {
        let Some(_) = controls[pe] else { continue; };
        let source = HBM_IMAGE_BASE + pe as u64 * HBM_IMAGE_STRIDE;
        let copied = crate::admin::with_bridge(chip, 0, |bridge| unsafe {
            bridge.copy_user(0, 0, user, source, bytes)
        })?;
        if copied != bytes { return Err(IO); }
    }
    Ok(bytes)
}

fn release(chip: u32, pe: &Control) -> Result<(), i32> {
    update32(chip, pe.core + 4, 0, 0x1f)?;
    write32(chip, pe.core + 0x58, 8)?;
    write32(chip, pe.core + 0x38, 8)?;
    write32(chip, pe.core + 0x70, 0x3f)?;
    write32(chip, pe.core + 0x90, 0xc0)?;
    write32(chip, pe.core + 0x94, 0xff)?;
    update32(chip, pe.core + 8, 0xff, 0)
}

/// Registers remain owned by the same selected group as its PE node.
///
/// The group's lead is the lowest physical PE, and it enables its tensor
/// unit for the whole fused group as it starts. Its siblings publish their
/// own fused-group words as their first steps, so they leave reset first and
/// the lead last.
pub(crate) fn start(chip: u32, mask: u32) -> Result<(), i32> {
    if mask == 0 || mask & !0xff != 0 { return Err(INVALID); }
    let map = layout(chip)?;
    for physical in (0..8).rev() {
        if mask & (1 << physical) != 0 {
            let selected = control(chip, map, physical)?;
            release(chip, &selected)?;
            finish_prepare(chip, &selected, map.pec_enable)?;
        }
    }
    Ok(())
}

/// Quiesces every selected core before the host coherent CQ is withdrawn.
pub(crate) fn stop(chip: u32, mask: u32) -> Result<(), i32> {
    if mask == 0 || mask & !0xff != 0 { return Err(INVALID); }
    let map = layout(chip)?;
    for physical in 0..8 {
        if mask & (1 << physical) != 0 {
            park(chip, &control(chip, map, physical)?)?;
        }
    }
    Ok(())
}
