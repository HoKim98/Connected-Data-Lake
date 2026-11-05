//! PE bring-up stores: the SPM image through the management CPU's own SPM
//! mapping (commands 100/101) and IPC words through the function's BAR2 window.
//!
//! BAR2 offsets equal PE-local addresses for the IPC memory (`0x40_0000`) and
//! the PEC doorbells (`0x80_0800`), the two ranges the own module maps for SQ
//! entries. The PE itself publishes its slice, TUC and tensor-DMA words
//! (`pe_bootstrap::PeControls`).

use std::{
    fs::{File, OpenOptions},
    io,
    os::fd::AsRawFd,
    path::Path,
};

use super::{
    driver::RngdSession,
    pe_bootstrap::{BOOT_REPORT, TUC_RING_REPORT},
    sfr::ManagementBus,
};
use crate::consts::runtime::pe_window::{
    PAGE, PE_STRIDE, PEC_DOORBELL, SPM_BYTES,
};

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

/// The opened BAR2 node of one function.
pub(crate) struct PeWindow {
    file: File,
    length: u64,
}

/// One uncached mapping inside BAR2.
struct Span {
    base: *mut u8,
    length: usize,
}

impl Span {
    fn store(&self, offset: u64, value: u64) -> io::Result<()> {
        let offset =
            usize::try_from(offset).map_err(|_| invalid("PE window offset"))?;
        if offset % 8 != 0 || offset + 8 > self.length {
            return Err(invalid("PE window store extent"));
        }
        // The mapping is uncached; one aligned u64 store becomes one 8-byte
        // write.
        unsafe { self.base.add(offset).cast::<u64>().write_volatile(value) };
        Ok(())
    }

    fn load32(&self, offset: u64) -> io::Result<u32> {
        let offset =
            usize::try_from(offset).map_err(|_| invalid("PE window offset"))?;
        if offset % 4 != 0 || offset + 4 > self.length {
            return Err(invalid("PE window load extent"));
        }
        Ok(unsafe { self.base.add(offset).cast::<u32>().read_volatile() })
    }
}

impl Drop for Span {
    fn drop(&mut self) {
        unsafe { polytime_core::linux_abi::munmap(self.base.cast(), self.length) };
    }
}

impl PeWindow {
    pub(crate) fn open(session: &RngdSession) -> io::Result<Self> {
        let config = session.config();
        let path = config.devfs.join(format!("npu{}bar2", config.chip));
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("{}: {error}", path.display()),
                )
            })?;
        let class = Path::new("/sys/class/rngd_mgmt")
            .join(format!("rngd!npu{}mgmt", config.chip));
        let address = std::fs::read_to_string(class.join("busname"))?;
        let resources = std::fs::read_to_string(
            Path::new("/sys/bus/pci/devices")
                .join(address.trim())
                .join("resource"),
        )?;
        let bar = resources
            .lines()
            .nth(2)
            .ok_or_else(|| invalid("BAR2 resource line"))?;
        let mut fields = bar.split_whitespace().map(|field| {
            u64::from_str_radix(field.trim_start_matches("0x"), 16)
        });
        let (Some(Ok(start)), Some(Ok(end))) = (fields.next(), fields.next())
        else {
            return Err(invalid("BAR2 resource extent"));
        };
        let length = end
            .checked_sub(start)
            .and_then(|extent| extent.checked_add(1))
            .filter(|length| *length >= 8 * PE_STRIDE)
            .ok_or_else(|| invalid("BAR2 PE window extent"))?;
        Ok(Self { file, length })
    }

    fn map(&self, offset: u64, length: u64) -> io::Result<Span> {
        if !offset.is_multiple_of(PAGE)
            || length == 0
            || offset
                .checked_add(length)
                .is_none_or(|end| end > self.length)
        {
            return Err(invalid("PE window mapping extent"));
        }
        let length = usize::try_from(length.div_ceil(PAGE) * PAGE)
            .map_err(|_| invalid("PE window length"))?;
        let base = unsafe {
            polytime_core::linux_abi::mmap(
                core::ptr::null_mut(),
                length,
                polytime_core::linux_abi::PROT_READ | polytime_core::linux_abi::PROT_WRITE,
                polytime_core::linux_abi::MAP_SHARED,
                self.file.as_raw_fd(),
                offset as polytime_core::linux_abi::off_t,
            )
        };
        if base == polytime_core::linux_abi::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Span {
            base: base.cast(),
            length,
        })
    }

    /// Place `image` at PE `pe`'s SPM reset vector through the management CPU's
    /// own SPM mapping (command 101) and clear the PE's eight boot report
    /// words. IPC memory keeps its contents across PCI reset and VM
    /// restart, so the failed-command TUC words of an earlier session go
    /// with them.
    pub(crate) fn place_image(
        &self,
        session: &RngdSession,
        pe: u8,
        image: &[u8],
    ) -> io::Result<()> {
        if pe >= 8 || image.is_empty() || image.len() as u64 > SPM_BYTES {
            return Err(invalid("PE SPM image geometry"));
        }
        let mut bus = ManagementBus::new(session);
        let spm = bus.spm(pe)?;
        for (index, chunk) in image.chunks(4).enumerate() {
            let mut word = [0u8; 4];
            word[..chunk.len()].copy_from_slice(chunk);
            bus.write32(
                spm.offset(index as u64 * 4)?,
                u32::from_le_bytes(word),
            )?;
        }
        let report = u64::from(pe) * PE_STRIDE + BOOT_REPORT;
        let ipc = self.map(report & !(PAGE - 1), PAGE)?;
        for word in 0..8 {
            ipc.store((report & (PAGE - 1)) + word * 8, 0)?;
        }
        drop(ipc);
        self.order(pe)
    }

    /// Boot stage and exception words from the PE's IPC tail and SQ indices,
    /// both through BAR2, and the first SPM word through the management
    /// mapping.
    pub(crate) fn boot_report(
        &self,
        session: &RngdSession,
        pe: u8,
        queue: u32,
    ) -> io::Result<String> {
        let base = u64::from(pe) * PE_STRIDE;
        let report = base + BOOT_REPORT;
        let ipc = self.map(report & !(PAGE - 1), PAGE)?;
        let word = |index: u64| -> io::Result<u64> {
            let at = (report & (PAGE - 1)) + index * 8;
            Ok(u64::from(ipc.load32(at)?)
                | (u64::from(ipc.load32(at + 4)?) << 32))
        };
        let (esr, far, stage, elr) = (word(0)?, word(1)?, word(2)?, word(3)?);
        let (tuc_head, tuc_tail, tuc_control, tuc_fusion) =
            (word(4)?, word(5)?, word(6)?, word(7)?);
        let bus = ManagementBus::new(session);
        let first = bus.read32(bus.spm(pe)?)?;
        let doorbell = self.map(base + (PEC_DOORBELL & !(PAGE - 1)), PAGE)?;
        let tail = doorbell
            .load32((PEC_DOORBELL & (PAGE - 1)) + 4 * u64::from(queue))?;
        let head = doorbell.load32(
            (PEC_DOORBELL & (PAGE - 1)) + 0x100 + 4 * u64::from(queue),
        )?;
        let mut pending = String::new();
        if tuc_head != tuc_tail {
            let ring =
                self.map(base + (TUC_RING_REPORT & !(PAGE - 1)), PAGE)?;
            let cell = TUC_RING_REPORT & (PAGE - 1);
            for (name, at) in [
                ("events_head", 0x300u64),
                ("events_tail", 0x308),
                ("pec_c30", 0x310),
                ("pec_c34", 0x318),
                ("pec_c38", 0x320),
                ("pec_c10", 0x328),
            ] {
                pending.push_str(&format!(
                    " {name}={:#x}",
                    ring.load32(cell + at)?
                ));
            }
            let mut slot = tuc_head.wrapping_sub(12) & 63;
            while slot != (tuc_tail & 63) && pending.len() < 4000 {
                let command = ring.load32(cell + 4 * slot)?;
                let operand = |index: u64| -> io::Result<u64> {
                    let at = cell + 0x100 + 8 * (index & 63);
                    Ok(u64::from(ring.load32(at)?)
                        | (u64::from(ring.load32(at + 4)?) << 32))
                };
                let opcode = command >> 25;
                pending.push_str(&format!(" [{slot}:{command:#010x} op{opcode} {:#x} {:#x} {:#x} {:#x}]",
                    operand(u64::from((command >> 19) & 63))?, operand(u64::from((command >> 13) & 63))?,
                    operand(u64::from((command >> 7) & 63))?, operand(u64::from((command >> 1) & 63))?));
                slot = (slot + 1) & 63;
            }
        }
        Ok(format!(
            "pe{pe} stage={stage:#x} esr={esr:#x} far={far:#x} elr={elr:#x} spm0={first:#010x} \
            sq_head={head} sq_tail={tail} tuc_head={tuc_head:#x} tuc_tail={tuc_tail:#x} \
            tuc0={tuc_control:#x} tuc8={tuc_fusion:#x}{pending}"
        ))
    }

    /// The `{count, ticks}` pairs of PE `pe`'s IPC memory from `start` to
    /// `end` that hold a count, each with its offset past `start`.
    pub(crate) fn profile(
        &self,
        pe: u8,
        start: u64,
        end: u64,
    ) -> io::Result<Vec<(u64, u64, u64)>> {
        let base = u64::from(pe) * PE_STRIDE + (start & !(PAGE - 1));
        let ipc = self.map(base, end - (start & !(PAGE - 1)))?;
        let word = |at: u64| -> io::Result<u64> {
            Ok(u64::from(ipc.load32(at)?)
                | (u64::from(ipc.load32(at + 4)?) << 32))
        };
        let mut pairs = Vec::new();
        let mut at = start & (PAGE - 1);
        while at + 16 <= end - (start & !(PAGE - 1)) {
            let count = word(at)?;
            if count != 0 {
                pairs.push((at - (start & (PAGE - 1)), count, word(at + 8)?));
            }
            at += 16;
        }
        Ok(pairs)
    }

    /// A load from the PE's PEC doorbell completes after every earlier posted
    /// store.
    fn order(&self, pe: u8) -> io::Result<()> {
        let base = u64::from(pe) * PE_STRIDE + PEC_DOORBELL;
        self.map(base & !(PAGE - 1), PAGE)?
            .load32(base & (PAGE - 1))
            .map(|_| ())
    }
}
