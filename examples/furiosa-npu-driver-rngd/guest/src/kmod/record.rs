// SPDX-License-Identifier: GPL-2.0
//! The device record of one function: what the compiler, the runtime and
//! polylogy read about the card behind a management device.
//!
//! Each attribute answers from the device or from the state this module
//! programmed into it. `pe_count` counts the elements the function's
//! configuration word in doorbell memory assigns it, `peer_windows` names the
//! function's BAR2 and BAR4 bus windows as the holding kernel sees them,
//! `atu_state` renders the peer group, the OATU entries and the PE ATU
//! windows this module programmed, and `firmware_slots` holds the call cells
//! of the PE runtime image the image loader installed, as that loader wrote
//! them. `hbm_bytes` is the device memory the elements address: the span the
//! firmware's memory map leaves above its own reservation.
//!
//! `hbm_bytes` and `pe_count` render one decimal number; the other
//! attributes render `key=value` words on one line. `polytime-npu-target` reads
//! the record, and the polylogy class names the attributes a lease
//! snapshots.

use core::{
    cell::UnsafeCell,
    sync::atomic::{AtomicBool, Ordering},
};

use crate::consts::record::{BUSY, INVALID, SLOT_BYTES};

/// One line of `key=value` words rendered into a sysfs page.
pub(crate) struct Text<'a> {
    bytes: &'a mut [u8],
    length: usize,
}

impl<'a> Text<'a> {
    pub(crate) fn new(bytes: &'a mut [u8]) -> Self {
        Self { bytes, length: 0 }
    }

    pub(crate) fn raw(&mut self, text: &[u8]) -> &mut Self {
        let room = self.bytes.len().saturating_sub(self.length);
        let taken = text.len().min(room);
        self.bytes[self.length..self.length + taken]
            .copy_from_slice(&text[..taken]);
        self.length += taken;
        self
    }

    /// Starts one `key=` word, separated from the previous word.
    pub(crate) fn key(&mut self, key: &str) -> &mut Self {
        if self.length != 0 {
            self.raw(b" ");
        }
        self.raw(key.as_bytes()).raw(b"=")
    }

    pub(crate) fn decimal(&mut self, value: u64) -> &mut Self {
        let mut digits = [0u8; 20];
        let mut at = digits.len();
        let mut rest = value;
        loop {
            at -= 1;
            digits[at] = b'0' + (rest % 10) as u8;
            rest /= 10;
            if rest == 0 {
                break;
            }
        }
        self.raw(&digits[at..])
    }

    pub(crate) fn hex(&mut self, value: u64) -> &mut Self {
        let mut digits = [0u8; 16];
        let mut at = digits.len();
        let mut rest = value;
        loop {
            at -= 1;
            digits[at] = b"0123456789abcdef"[(rest & 15) as usize];
            rest >>= 4;
            if rest == 0 {
                break;
            }
        }
        self.raw(b"0x").raw(&digits[at..])
    }

    /// Ends the line.
    pub(crate) fn end(&mut self) -> usize {
        self.raw(b"\n");
        self.length
    }
}

/// One `firmware_slots` record and the flag its writer and readers take.
struct Slots {
    busy: AtomicBool,
    text: UnsafeCell<([u8; SLOT_BYTES], usize)>,
}

// SAFETY: the text is read and written only while `busy` is held.
unsafe impl Sync for Slots {}

impl Slots {
    const fn new() -> Self {
        Self {
            busy: AtomicBool::new(false),
            text: UnsafeCell::new(([0; SLOT_BYTES], 0)),
        }
    }

    fn with<T>(
        &self,
        work: impl FnOnce(&mut ([u8; SLOT_BYTES], usize)) -> T,
    ) -> Result<T, i32> {
        if self
            .busy
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return Err(BUSY);
        }
        // SAFETY: `busy` admits one holder at a time.
        let answer = work(unsafe { &mut *self.text.get() });
        self.busy.store(false, Ordering::Release);
        Ok(answer)
    }
}

static SLOTS: crate::table::Table<Slots> = crate::table::Table::new(Slots::new);

/// `pe_count`: the elements the function's configuration word assigns it,
/// one decimal number.
pub(crate) fn pe_count(chip: u32, text: &mut Text<'_>) -> Result<(), i32> {
    let assigned = crate::admin::function_elements(chip)?;
    text.decimal(u64::from(assigned.count_ones()));
    Ok(())
}

/// `hbm_bytes`: device memory the elements address, one decimal number.
pub(crate) fn hbm_bytes(chip: u32, text: &mut Text<'_>) -> Result<(), i32> {
    let (_, bytes) = crate::admin::element_memory(chip)?;
    text.decimal(bytes);
    Ok(())
}

/// `peer_windows`: the function's BAR2 and BAR4 windows on the bus.
pub(crate) fn peer_windows(chip: u32, text: &mut Text<'_>) -> Result<(), i32> {
    crate::peer::render_windows(chip, text)
}

/// `atu_state`: the windows this module programmed.
pub(crate) fn atu_state(chip: u32, text: &mut Text<'_>) -> Result<(), i32> {
    crate::peer::render_state(chip, text)
}

/// `firmware_slots`: the call cells the installed PE runtime image carries.
pub(crate) fn firmware_slots(
    chip: u32,
    text: &mut Text<'_>,
) -> Result<(), i32> {
    let Some(slots) = SLOTS.get(chip) else {
        return Ok(());
    };
    slots.with(|(bytes, length)| {
        text.raw(&bytes[..*length]);
    })
}

/// Stores the `firmware_slots` record an image loader writes: one line of
/// `key=value` words, at most [`SLOT_BYTES`] bytes. An empty line clears it.
pub(crate) fn store_firmware_slots(
    chip: u32,
    written: &[u8],
) -> Result<(), i32> {
    let mut line = written;
    while let [rest @ .., b'\n' | b' '] = line {
        line = rest;
    }
    if line.len() > SLOT_BYTES {
        return Err(INVALID);
    }
    for word in line
        .split(|byte| *byte == b' ')
        .filter(|word| !line.is_empty() || !word.is_empty())
    {
        let printable = word.iter().all(|byte| byte.is_ascii_graphic());
        let paired = word.iter().filter(|byte| **byte == b'=').count() == 1;
        if !printable || !paired || word.first() == Some(&b'=') {
            return Err(INVALID);
        }
    }
    let slots = SLOTS.ensure(chip)?;
    slots.with(|(bytes, length)| {
        bytes[..line.len()].copy_from_slice(line);
        *length = line.len();
    })
}

/// Forgets a function's record when its management device leaves.
pub(crate) fn forget(chip: u32) {
    if let Some(slots) = SLOTS.get(chip) {
        if let Err(code) = slots.with(|(_, length)| *length = 0) {
            kernel::pr_warn!("record: npu{chip} kept its record: {code}\n");
        }
    }
}

/// Frees every record at module unload.
pub(crate) fn stop() {
    // SAFETY: the module root calls this after every management device left,
    // so no attribute reader holds a record.
    unsafe { SLOTS.release() };
}
