//! The programs of the management core that open the secure address windows
//! of the processing elements and their run gate.
//!
//! The mailbox of the management core takes one shell command at a time in
//! its control region and answers its output in its data region; a program
//! reaches the management core as base64 text in parts and runs there through
//! the trusted execution device of the card.

use ::alloc::{format, string::String, vec::Vec};
use ::std::{thread, time::Instant};

use ::polytime_core::Result;
use ::wasm_direct_core::error::{Error, bail, error};

use crate::{
    arch::rngd::management::Command,
    consts::{
        BASE64, MAILBOX_CONTROL, MAILBOX_CONTROL_BYTES, MAILBOX_DATA,
        MAILBOX_DATA_BYTES, MAILBOX_INDICES, MAILBOX_KIND, MAILBOX_LIMIT,
        MAILBOX_OUTPUT, MAILBOX_PACKET, MAILBOX_PACKET_BYTES, MAILBOX_PART,
        MAILBOX_POLL, MAILBOX_SIGNATURE, MAILBOX_STATUS, MAILBOX_WAIT,
    },
};

use super::{
    Card, resident,
    sfr::{ManagementAddress, ManagementBus},
};

/// The mailbox of the management core of one card.
struct Mailbox<'a> {
    bus: ManagementBus<'a>,
    control: ManagementAddress,
    data: ManagementAddress,
}

impl<'a> Mailbox<'a> {
    fn open(card: &'a Card) -> Result<Self> {
        let bus = ManagementBus::new(card);
        let base = bus.management_mailbox_base()?;
        let region = |kind: u32, minimum: u32| -> Result<ManagementAddress> {
            let reply = card.manage(Command::GetSharedRegion, &[kind])?;
            let &[low, high, bytes] = reply.as_slice() else {
                bail!(InvalidData, "the shared region {kind} answers {reply:?}")
            };
            if bytes < minimum {
                bail!(InvalidData, "the shared region {kind} spans {bytes}")
            }
            base.offset(u64::from(low) | (u64::from(high) << 32))
        };
        let control = region(MAILBOX_CONTROL, MAILBOX_CONTROL_BYTES)?;
        let data = region(MAILBOX_DATA, MAILBOX_DATA_BYTES)?;
        Ok(Self { bus, control, data })
    }

    /// Runs `command` on the management core and answers its output. A
    /// completion an earlier owner left pending takes its acknowledgement
    /// here, and a command still in the firmware runs out first.
    fn execute(&mut self, command: &str) -> Result<String> {
        if command.len() >= MAILBOX_LIMIT || command.as_bytes().contains(&0) {
            bail!(InvalidInput, "a mailbox command of {} bytes", command.len())
        }
        let word = |offset: u64| self.bus.read32(self.control.offset(offset)?);
        let deadline = Instant::now() + MAILBOX_WAIT;
        let (tail, cq_head, cq_tail) = loop {
            let (head, tail) = (word(0)?, word(4)?);
            let (cq_head, cq_tail) = (word(8)?, word(12)?);
            if [tail, cq_head, cq_tail]
                .iter()
                .any(|&i| i >= MAILBOX_INDICES)
            {
                bail!(
                    InvalidData,
                    "the mailbox indices {tail}/{cq_head}/{cq_tail}"
                )
            }
            if head == tail && cq_head == cq_tail {
                break (tail, cq_head, cq_tail);
            }
            if head == tail {
                self.bus.write32(self.control.offset(8)?, cq_tail)?;
                continue;
            }
            if Instant::now() >= deadline {
                bail!(WouldBlock, "the mailbox holds {head}/{tail}")
            }
            thread::sleep(MAILBOX_POLL);
        };
        let mut packet = [0_u8; MAILBOX_PACKET_BYTES];
        packet[..4].copy_from_slice(&MAILBOX_KIND.to_le_bytes());
        packet[4..8].copy_from_slice(&(command.len() as u32).to_le_bytes());
        packet[8..8 + command.len()].copy_from_slice(command.as_bytes());
        for (index, bytes) in packet.as_chunks::<4>().0.iter().enumerate() {
            let at = self.control.offset(MAILBOX_PACKET + index as u64 * 4)?;
            self.bus.write32(at, u32::from_le_bytes(*bytes))?;
        }
        let next = (tail + 1) % MAILBOX_INDICES;
        self.bus.write32(self.control.offset(4)?, next)?;
        let deadline = Instant::now() + MAILBOX_WAIT;
        while word(12)? == cq_tail {
            if Instant::now() >= deadline {
                bail!(TimedOut, "the mailbox completes zero commands")
            }
            thread::sleep(MAILBOX_POLL);
        }
        let status = word(MAILBOX_STATUS)? as i32;
        let next = (cq_head + 1) % MAILBOX_INDICES;
        self.bus.write32(self.control.offset(8)?, next)?;
        if status != 0 {
            return Err(Error::from_raw_os_error(status.unsigned_abs() as i32));
        }
        let signature = self.bus.read32(self.data)?;
        let size = self.bus.read32(self.data.offset(4)?)?;
        let output = MAILBOX_OUTPUT..=MAILBOX_DATA_BYTES;
        if signature != MAILBOX_SIGNATURE || !output.contains(&size) {
            bail!(InvalidData, "the mailbox output spans {size} bytes")
        }
        let mut bytes = Vec::with_capacity((size - MAILBOX_OUTPUT) as usize);
        for at in (MAILBOX_OUTPUT..size).step_by(4) {
            let word = self.bus.read32(self.data.offset(u64::from(at))?)?;
            bytes.extend_from_slice(&word.to_le_bytes());
        }
        bytes.truncate((size - MAILBOX_OUTPUT) as usize);
        bytes.retain(|&byte| byte != 0);
        String::from_utf8(bytes).map_err(|_| error!(InvalidData, "{command}"))
    }

    /// Writes `image` to the file `name` of the management core in base64
    /// parts and marks it executable.
    fn upload(&mut self, image: &[u8], name: &str) -> Result<()> {
        let mut encoded = String::with_capacity(image.len().div_ceil(3) * 4);
        for chunk in image.chunks(3) {
            let byte = |k: usize| u32::from(chunk.get(k).copied().unwrap_or(0));
            let word = (byte(0) << 16) | (byte(1) << 8) | byte(2);
            for index in 0..4 {
                encoded.push(if index > chunk.len() {
                    '='
                } else {
                    char::from(
                        BASE64[((word >> (18 - index * 6)) & 63) as usize],
                    )
                });
            }
        }
        for (index, part) in encoded.as_bytes().chunks(MAILBOX_PART).enumerate()
        {
            let text = String::from_utf8_lossy(part);
            let redirect = if index == 0 { ">" } else { ">>" };
            self.execute(&format!("printf %s '{text}' {redirect}{name}.b64"))?;
        }
        let command =
            format!("base64 -d {name}.b64 >{name} && chmod 700 {name}");
        self.execute(&command).map(|_| ())
    }
}

/// Opens the secure windows of the PEs of `mask` on the card of virtual
/// identifier `virtual_id`.
pub(super) fn prepare(card: &Card, mask: u8, virtual_id: u32) -> Result<()> {
    let fusion_mask = ManagementBus::new(card).atu_fusion_mask(mask)?;
    let image = resident::management_atu(mask, virtual_id, fusion_mask)?;
    let name = format!("/tmp/polytime-atu-{mask}-{virtual_id}");
    self::execute_image(card, &image, &name, "PTATU 0 00000000")
}

/// Opens or closes the secure run gate of the PEs of `mask` once the own
/// driver releases their cores.
pub(super) fn set_run(card: &Card, mask: u8, enabled: bool) -> Result<()> {
    let image = resident::management_run(mask, enabled)?;
    let name = format!("/tmp/polytime-run-{mask}");
    self::execute_image(card, &image, &name, "PTRUN 0 00000000")
}

/// Uploads `image` as the file `name` of the management core, runs it and
/// answers the error of an output other than `success`.
fn execute_image(
    card: &Card,
    image: &[u8],
    name: &str,
    success: &str,
) -> Result<()> {
    let mut mailbox = Mailbox::open(card)?;
    let mut run = || -> Result<()> {
        mailbox.upload(image, name)?;
        let output = mailbox.execute(&format!("{{ {name} ; }} 2>&1; :"))?;
        if output.trim() != success {
            bail!(Other, "{name} answers {}", output.trim())
        }
        Ok(())
    };
    let execution = run();
    let cleanup = mailbox.execute(&format!("rm -f {name}.b64 {name}"));
    execution?;
    cleanup.map(|_| ())
}
