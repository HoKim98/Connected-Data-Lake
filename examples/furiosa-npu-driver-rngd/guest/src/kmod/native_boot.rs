// SPDX-License-Identifier: GPL-2.0
//! Management-CPU PE SRAM placement and register boot for authored images.
//!
//! Where the management firmware keeps its PE control tables differs between
//! firmware releases. An image loader writes the card's release descriptor
//! into the `boot_layout` attribute (`release=R silicon=O nec=O state=O
//! reserved=O pec=O core=O sram_resource=O pec_enable=W`), and every boot
//! step reads the descriptor whose release equals the one the card's
//! firmware answers (command 113). A card whose release has no descriptor
//! answers `-ENODEV` and names the release it runs.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

use kernel::bindings;
use kernel::prelude::*;

use crate::consts::native_boot::{
    BUSY, DEVICE, HBM_IMAGE_BASE, HBM_IMAGE_STRIDE, IMAGE_BASE, INVALID, IO,
    PE_BAR_BYTES, PE_SPM_PHYSICAL, PE_SPM_RESOURCE_BYTES, RELEASE_BYTES,
    SRAM_BYTES, TIMEOUT,
};

unsafe extern "C" {
    fn msleep(msecs: u32);
}

#[derive(Copy, Clone)]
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

/// One function's release descriptor: the release text and its layout.
struct Descriptor {
    busy: AtomicBool,
    value: UnsafeCell<Option<([u8; RELEASE_BYTES], usize, Layout)>>,
}

// SAFETY: `value` is read and written only while `busy` is held.
unsafe impl Sync for Descriptor {}

impl Descriptor {
    fn new() -> Self {
        Self {
            busy: AtomicBool::new(false),
            value: UnsafeCell::new(None),
        }
    }

    fn with<T>(
        &self,
        work: impl FnOnce(&mut Option<([u8; RELEASE_BYTES], usize, Layout)>) -> T,
    ) -> Result<T, i32> {
        if self
            .busy
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return Err(BUSY);
        }
        // SAFETY: `busy` admits one holder at a time.
        let answer = work(unsafe { &mut *self.value.get() });
        self.busy.store(false, Ordering::Release);
        Ok(answer)
    }
}

/// Every function's release descriptor, by management index.
static DESCRIPTORS: crate::table::Table<Descriptor> =
    crate::table::Table::new(Descriptor::new);

/// A decimal or `0x` hexadecimal number.
fn number(text: &[u8]) -> Result<u64, i32> {
    let (digits, radix) = match text {
        [b'0', b'x' | b'X', rest @ ..] => (rest, 16),
        _ => (text, 10),
    };
    if digits.is_empty() {
        return Err(INVALID);
    }
    let mut value = 0u64;
    for byte in digits {
        let digit = match byte {
            b'0'..=b'9' => u64::from(byte - b'0'),
            b'a'..=b'f' => u64::from(byte - b'a' + 10),
            b'A'..=b'F' => u64::from(byte - b'A' + 10),
            _ => return Err(INVALID),
        };
        if digit >= radix {
            return Err(INVALID);
        }
        value = value
            .checked_mul(radix)
            .and_then(|value| value.checked_add(digit))
            .ok_or(INVALID)?;
    }
    Ok(value)
}

/// Stores the release descriptor an image loader writes; an empty line
/// clears it.
pub(crate) fn store_layout(chip: u32, written: &[u8]) -> Result<(), i32> {
    let mut line = written;
    while let [rest @ .., b'\n' | b' '] = line {
        line = rest;
    }
    let slot = DESCRIPTORS.ensure(chip)?;
    if line.is_empty() {
        return slot.with(|value| *value = None);
    }
    let mut release = None;
    let mut fields = [None::<u64>; 8];
    for word in line
        .split(|byte| *byte == b' ')
        .filter(|word| !word.is_empty())
    {
        let position =
            word.iter().position(|byte| *byte == b'=').ok_or(INVALID)?;
        let (key, value) = (&word[..position], &word[position + 1..]);
        if key == b"release" {
            if value.is_empty() || value.len() > RELEASE_BYTES {
                return Err(INVALID);
            }
            release = Some(value);
            continue;
        }
        let index = match key {
            b"silicon" => 0,
            b"nec" => 1,
            b"state" => 2,
            b"reserved" => 3,
            b"pec" => 4,
            b"core" => 5,
            b"sram_resource" => 6,
            b"pec_enable" => 7,
            _ => return Err(INVALID),
        };
        fields[index] = Some(number(value)?);
    }
    let release = release.ok_or(INVALID)?;
    let [
        Some(silicon),
        Some(nec),
        Some(state),
        Some(reserved),
        Some(pec),
        Some(core),
        Some(sram_resource),
        Some(enable),
    ] = fields
    else {
        return Err(INVALID);
    };
    let pec_enable = u32::try_from(enable).map_err(|_| INVALID)?;
    let mut text = [0u8; RELEASE_BYTES];
    text[..release.len()].copy_from_slice(release);
    let layout = Layout {
        silicon,
        nec,
        state,
        reserved,
        pec,
        core,
        sram_resource,
        pec_enable,
    };
    slot.with(|value| *value = Some((text, release.len(), layout)))
}

/// Renders the stored release descriptor.
pub(crate) fn render_layout(
    chip: u32,
    text: &mut crate::record::Text<'_>,
) -> Result<(), i32> {
    let Some(slot) = DESCRIPTORS.get(chip) else {
        return Ok(());
    };
    slot.with(|value| {
        let Some((release, length, map)) = value else {
            return;
        };
        text.key("release").raw(&release[..*length]);
        for (key, field) in [
            ("silicon", map.silicon),
            ("nec", map.nec),
            ("state", map.state),
            ("reserved", map.reserved),
            ("pec", map.pec),
            ("core", map.core),
            ("sram_resource", map.sram_resource),
            ("pec_enable", u64::from(map.pec_enable)),
        ] {
            text.key(key).hex(field);
        }
    })
}

/// Forgets a function's descriptor when its management device leaves.
pub(crate) fn forget(chip: u32) {
    if let Some(slot) = DESCRIPTORS.get(chip) {
        if let Err(code) = slot.with(|value| *value = None) {
            pr_warn!("native boot: npu{chip} kept its descriptor: {code}\n");
        }
    }
}

/// Frees every descriptor page at module unload.
pub(crate) fn release_tables() {
    // SAFETY: the module root calls this after every function left.
    unsafe { DESCRIPTORS.release() };
}

fn read32(chip: u32, address: u64) -> Result<u32, i32> {
    let reply = crate::admin::exchange(
        chip,
        100,
        &[address as u32, (address >> 32) as u32],
    )?;
    if reply.count != 1 {
        return Err(IO);
    }
    Ok(reply.data[0])
}

fn write32(chip: u32, address: u64, value: u32) -> Result<(), i32> {
    let reply = crate::admin::exchange(
        chip, 101, &[address as u32, (address >> 32) as u32, value],
    ).map_err(|code| {
        pr_err!("native boot: npu{chip} admin101 address={address:#x} value={value:#x} returned {code}\n");
        code
    })?;
    if reply.count != 0 {
        return Err(IO);
    }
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
    if address == 0 || address & 3 != 0 {
        return Err(DEVICE);
    }
    Ok(address)
}

fn layout(chip: u32) -> Result<Layout, i32> {
    let reply = crate::admin::exchange(chip, 113, &[])?;
    if reply.count < 3 {
        return Err(DEVICE);
    }
    let mut release = [0u8; 12];
    for (index, word) in reply.data[..3].iter().enumerate() {
        release[index * 4..index * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    let answered = release
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(RELEASE_BYTES);
    let found = match DESCRIPTORS.get(chip) {
        Some(slot) => slot.with(|value| match value {
            Some((text, length, map))
                if release[..answered].starts_with(&text[..*length]) =>
            {
                Some(*map)
            }
            _ => None,
        })?,
        None => None,
    };
    found.ok_or_else(|| {
        let shown = core::str::from_utf8(&release[..answered]).unwrap_or("?");
        pr_err!("native boot: npu{chip} firmware {shown} has no boot_layout descriptor\n");
        DEVICE
    })
}

#[derive(Copy, Clone)]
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
    if silicon > 1 {
        return Err(DEVICE);
    }
    let nec = pointer(chip, map.nec)?;
    let reserved = pointer(chip, map.reserved)?;
    for index in 0..8u64 {
        let state = IMAGE_BASE + map.state + 48 * index;
        let physical = read32(chip, state)?;
        if physical != pe {
            continue;
        }
        let local = read32(chip, state + 4)?;
        let cluster = if silicon == 0 {
            read32(chip, state + 8)?
        } else {
            1
        };
        let reserved = read32(chip, reserved + index * 4)?;
        if local >= 4 || cluster >= 2 || reserved > 64 {
            return Err(DEVICE);
        }
        let clock_index = physical as usize + if silicon == 0 { 0 } else { 4 };
        let entry = u64::from(physical) * 8;
        return Ok(Control {
            physical,
            local,
            cluster,
            clock_index,
            reserved,
            nec,
            pec: pointer(chip, map.pec + entry)?,
            core: pointer(chip, map.core + entry)?,
        });
    }
    Err(DEVICE)
}

fn sram_mapping(
    chip: u32,
    map: Layout,
    pe: u32,
    bytes: usize,
) -> Result<(u64, u64, u64), i32> {
    let entry = IMAGE_BASE + map.sram_resource + u64::from(pe) * 24;
    let physical = read64(chip, entry)?;
    let mapped = read64(chip, entry + 8)?;
    let extent = read64(chip, entry + 16)?;
    if physical != PE_SPM_PHYSICAL + u64::from(pe) * PE_BAR_BYTES
        || mapped < 0xffff_ff80_0000_0000
        || mapped >= u64::MAX - 4095
        || mapped & 3 != 0
        || bytes as u64 > extent
        || extent != PE_SPM_RESOURCE_BYTES
    {
        return Err(DEVICE);
    }
    Ok((physical, mapped, extent))
}

fn clock_bit(pe: &Control) -> u32 {
    1 << (pe.cluster * 5 + pe.local)
}
fn idle_bit(pe: &Control) -> u32 {
    1 << pe.local
}
fn idle_base(pe: &Control) -> u64 {
    0x2000 + u64::from(pe.cluster) * 0x400
}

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
        if !ready {
            return Err(TIMEOUT);
        }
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
            if read32(chip, pe.nec + idle)? & idle_bit(pe) != 0 {
                break;
            }
            unsafe { msleep(1) };
        }
    }
    update32(chip, pe.nec + 0x14, 0, bit)?;
    update32(chip, pe.nec + 0x10, bit, 0)
}

fn release_idle(chip: u32, pe: &Control) -> Result<(), i32> {
    let idle = idle_base(pe);
    let bit = idle_bit(pe);
    if read32(chip, pe.nec + idle + 4)? & bit == 0 {
        return Ok(());
    }
    update32(chip, pe.nec + idle + 8, bit, 0)?;
    for _ in 0..1000 {
        if read32(chip, pe.nec + idle)? & bit == 0 {
            return Ok(());
        }
        unsafe { msleep(1) };
    }
    Err(TIMEOUT)
}

fn prepare_core(chip: u32, pe: &Control, clock: u32) -> Result<(), i32> {
    if clock & 0x3ff == 0 {
        return Err(INVALID);
    }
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
        if !settled {
            return Err(TIMEOUT);
        }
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
pub(crate) fn prepare(
    chip: u32,
    mask: u32,
    reserved: &mut [u32; 8],
) -> Result<(), i32> {
    if mask == 0 || mask & !0xff != 0 {
        return Err(INVALID);
    }
    let map = layout(chip)?;
    let config = crate::admin::exchange(chip, 120, &[])?;
    if config.count < 8 {
        return Err(DEVICE);
    }
    for physical in 0..8 {
        if mask & (1 << physical) == 0 {
            continue;
        }
        let pe = control(chip, map, physical)?;
        if pe.clock_index >= config.count {
            return Err(DEVICE);
        }
        hold(chip, &pe)?;
        prepare_core(chip, &pe, config.data[pe.clock_index])?;
        // The core resets stay asserted until `start` releases the placed
        // image.
        update32(chip, pe.core + 4, 0x1f, 0)?;
        reserved[physical as usize] = pe.reserved;
    }
    Ok(())
}

/// Places one authored image in the HBM input for management DMA into PE SPM.
///
/// # Safety
/// The channel node owns the PCI function and `user` names a live caller
/// buffer.
pub(crate) unsafe fn stage(
    chip: u32,
    function: *mut bindings::pci_dev,
    mask: u32,
    user: u64,
    size: u32,
) -> Result<usize, i32> {
    let bytes = size as usize;
    if function.is_null()
        || mask == 0
        || mask & !0xff != 0
        || bytes == 0
        || bytes > SRAM_BYTES
        || bytes & 3 != 0
    {
        return Err(INVALID);
    }
    let map = layout(chip)?;
    let mut controls: [Option<(Control, u64)>; 8] =
        core::array::from_fn(|_| None);
    for pe in 0..8 {
        if mask & (1 << pe) != 0 {
            let selected = control(chip, map, pe)?;
            let (physical, mapped, extent) =
                sram_mapping(chip, map, pe, bytes)?;
            pr_info!(
                "native boot: npu{chip} pe{pe} SPM physical={physical:#x} mapping={mapped:#x} length={extent:#x} image={size}\n"
            );
            controls[pe as usize] = Some((selected, physical));
        }
    }
    let _ = user.checked_add(u64::from(size)).ok_or(INVALID)?;
    for pe in 0..8usize {
        let Some(_) = controls[pe] else {
            continue;
        };
        let source = HBM_IMAGE_BASE + pe as u64 * HBM_IMAGE_STRIDE;
        let copied = crate::admin::with_bridge(chip, 0, |bridge| unsafe {
            bridge.copy_user(0, 0, user, source, bytes)
        })?;
        if copied != bytes {
            return Err(IO);
        }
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
    if mask == 0 || mask & !0xff != 0 {
        return Err(INVALID);
    }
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
    if mask == 0 || mask & !0xff != 0 {
        return Err(INVALID);
    }
    let map = layout(chip)?;
    for physical in 0..8 {
        if mask & (1 << physical) != 0 {
            park(chip, &control(chip, map, physical)?)?;
        }
    }
    Ok(())
}
