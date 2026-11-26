//! The stores that open the processing elements: the resident image through
//! the management core's own mapping of PE local memory (Write Word) and the
//! report words through the BAR2 window of the function.
//!
//! BAR2 offsets equal PE local addresses for the IPC memory (`0x40_0000`) and
//! the PEC doorbells (`0x80_0800`), the two ranges the own driver maps for the
//! queue entries. The PE itself publishes its slice, TUC and transfer engine
//! words (`resident::Controls`).

use ::alloc::{format, string::String};
use ::core::ptr;
use ::std::{
    fs::{self, File, OpenOptions},
    os::fd::AsRawFd,
};

use ::polytime_core::Result;
use ::wasm_direct_core::error::{Error, bail};

use crate::consts::{
    BOOT_REPORT, MAP_SHARED, NODES, PE_STRIDE, PEC_DOORBELL, PROT_READ,
    PROT_WRITE, SPM_BYTES, WINDOW_PAGE,
};

use super::{Card, sfr::ManagementBus};

/// The opened BAR2 node of one function.
pub(super) struct PeWindow {
    file: File,
    length: u64,
}

/// One uncached mapping inside BAR2.
struct Span {
    base: *mut u8,
    length: usize,
}

impl Span {
    fn store(&self, offset: u64, value: u64) -> Result<()> {
        let offset = offset as usize;
        if !offset.is_multiple_of(8) || offset + 8 > self.length {
            bail!(InvalidInput, "a window store at {offset} passes its span")
        }
        // SAFETY: the mapping is uncached and spans the aligned word; one
        // aligned u64 store becomes one 8-byte write.
        unsafe { self.base.add(offset).cast::<u64>().write_volatile(value) };
        Ok(())
    }

    fn load32(&self, offset: u64) -> Result<u32> {
        let offset = offset as usize;
        if !offset.is_multiple_of(4) || offset + 4 > self.length {
            bail!(InvalidInput, "a window load at {offset} passes its span")
        }
        // SAFETY: the mapping spans the aligned word.
        Ok(unsafe { self.base.add(offset).cast::<u32>().read_volatile() })
    }
}

impl Drop for Span {
    fn drop(&mut self) {
        // SAFETY: the span owns the mapping of `length` bytes at `base`.
        unsafe { ::libc::munmap(self.base.cast(), self.length) };
    }
}

impl PeWindow {
    /// Opens the BAR2 node of card `chip` and reads the extent of BAR2 from
    /// the PCI resources of its function.
    pub(super) fn open(chip: u32) -> Result<Self> {
        let path = format!("{NODES}/npu{chip}bar2");
        let file = OpenOptions::new().read(true).write(true).open(&path)?;
        let class = format!("/sys/class/rngd_mgmt/rngd!npu{chip}mgmt/busname");
        let address = fs::read_to_string(class)?;
        let resources =
            format!("/sys/bus/pci/devices/{}/resource", address.trim());
        let resources = fs::read_to_string(resources)?;
        let mut fields = resources.lines().nth(2).into_iter().flat_map(|bar| {
            bar.split_whitespace().map(|field| {
                u64::from_str_radix(field.trim_start_matches("0x"), 16).ok()
            })
        });
        let (Some(Some(start)), Some(Some(end))) =
            (fields.next(), fields.next())
        else {
            bail!(InvalidData, "the BAR2 resource of npu{chip} reads empty")
        };
        let length = end
            .checked_sub(start)
            .and_then(|extent| extent.checked_add(1));
        let Some(length) = length.filter(|&length| length >= 8 * PE_STRIDE)
        else {
            bail!(
                InvalidData,
                "the BAR2 window of npu{chip} spans past eight PEs"
            )
        };
        Ok(Self { file, length })
    }

    fn map(&self, offset: u64, length: u64) -> Result<Span> {
        let end = offset.checked_add(length);
        if !offset.is_multiple_of(WINDOW_PAGE)
            || length == 0
            || end.is_none_or(|end| end > self.length)
        {
            bail!(InvalidInput, "a window map at {offset:#x} passes BAR2")
        }
        let length = (length.div_ceil(WINDOW_PAGE) * WINDOW_PAGE) as usize;
        // SAFETY: the node maps BAR2 of the card; the span owns the mapping.
        let base = unsafe {
            ::libc::mmap(
                ptr::null_mut(),
                length,
                PROT_READ | PROT_WRITE,
                MAP_SHARED,
                self.file.as_raw_fd(),
                offset as ::libc::off_t,
            )
        };
        if base == ::libc::MAP_FAILED {
            return Err(Error::last_os_error());
        }
        Ok(Span {
            base: base.cast(),
            length,
        })
    }

    /// Places `image` at the reset vector of PE `pe` through the management
    /// core's own mapping of PE local memory and clears the eight boot report
    /// words of the PE. IPC memory keeps its words across a PCI reset, so the
    /// report of an earlier session goes with them.
    pub(super) fn place_image(
        &self,
        card: &Card,
        pe: u8,
        image: &[u8],
    ) -> Result<()> {
        if pe >= 8 || image.is_empty() || image.len() as u64 > SPM_BYTES {
            bail!(
                InvalidInput,
                "an image of {} bytes for PE {pe}",
                image.len()
            )
        }
        let bus = ManagementBus::new(card);
        let spm = bus.spm(pe)?;
        for (index, chunk) in image.chunks(4).enumerate() {
            let mut word = [0_u8; 4];
            word[..chunk.len()].copy_from_slice(chunk);
            let at = spm.offset(index as u64 * 4)?;
            bus.write32(at, u32::from_le_bytes(word))?;
        }
        let report = u64::from(pe) * PE_STRIDE + BOOT_REPORT;
        let ipc = self.map(report & !(WINDOW_PAGE - 1), WINDOW_PAGE)?;
        for word in 0..8 {
            ipc.store((report & (WINDOW_PAGE - 1)) + word * 8, 0)?;
        }
        drop(ipc);
        self.order(pe)
    }

    /// Answers the boot report of PE `pe`: the exception syndrome, the fault
    /// address, the boot stage, the exception return address, the head and
    /// the tail of the TUC ring, and the head and the tail of the queue
    /// `queue`.
    pub(super) fn boot_report(&self, pe: u8, queue: u32) -> Result<String> {
        let base = u64::from(pe) * PE_STRIDE;
        let report = base + BOOT_REPORT;
        let ipc = self.map(report & !(WINDOW_PAGE - 1), WINDOW_PAGE)?;
        let word = |index: u64| -> Result<u64> {
            let at = (report & (WINDOW_PAGE - 1)) + index * 8;
            let low = u64::from(ipc.load32(at)?);
            Ok(low | (u64::from(ipc.load32(at + 4)?) << 32))
        };
        let (esr, far, stage, elr) = (word(0)?, word(1)?, word(2)?, word(3)?);
        let (head, tail) = (word(4)?, word(5)?);
        let doorbell = base + (PEC_DOORBELL & !(WINDOW_PAGE - 1));
        let doorbell = self.map(doorbell, WINDOW_PAGE)?;
        let at = (PEC_DOORBELL & (WINDOW_PAGE - 1)) + 4 * u64::from(queue);
        let (queue_tail, queue_head) =
            (doorbell.load32(at)?, doorbell.load32(at + 0x100)?);
        Ok(format!(
            "pe{pe} stage={stage:#x} esr={esr:#x} far={far:#x} elr={elr:#x} \
             queue={queue_head}/{queue_tail} tuc={head:#x}/{tail:#x}"
        ))
    }

    /// Loads the PEC doorbell of PE `pe`, which completes after every store
    /// posted ahead of it.
    fn order(&self, pe: u8) -> Result<()> {
        let at = u64::from(pe) * PE_STRIDE + PEC_DOORBELL;
        let span = self.map(at & !(WINDOW_PAGE - 1), WINDOW_PAGE)?;
        span.load32(at & (WINDOW_PAGE - 1)).map(|_| ())
    }
}
