//! Management-CPU programs for the secure PE address windows and run gate.

use super::{
    driver::RngdSession,
    pe_bootstrap,
    sfr::{ManagementAddress, ManagementBus},
};
use std::{
    io, thread,
    time::{Duration, Instant},
};

struct Mailbox<'a> {
    bus: ManagementBus<'a>,
    control: ManagementAddress,
    data: ManagementAddress,
}

impl<'a> Mailbox<'a> {
    fn open(session: &'a RngdSession) -> io::Result<Self> {
        let bus = ManagementBus::new(session);
        let base = bus.management_mailbox_base()?;
        let region =
            |kind: u32, minimum: u32| -> io::Result<ManagementAddress> {
                let reply = session.admin(128, &[kind])?;
                if reply.raw != 128
                    || reply.data.len() != 3
                    || reply.data[2] < minimum
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "management shared region",
                    ));
                }
                base.offset(
                    u64::from(reply.data[0]) | (u64::from(reply.data[1]) << 32),
                )
            };
        let control = region(4, 0x62000)?;
        let data = region(5, 0x1000)?;
        Ok(Self { bus, control, data })
    }

    fn execute(&mut self, command: &str) -> io::Result<String> {
        if command.len() >= 256 || command.as_bytes().contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "management command extent",
            ));
        }
        // The firmware consumes commands up to `tail` and posts completions up
        // to `cq_tail`; a completion an earlier owner left pending is
        // acknowledged here, and a command still in the firmware runs out.
        let deadline = Instant::now() + Duration::from_secs(15);
        let (tail, cq_head, cq_tail) = loop {
            let head = self.bus.read32(self.control)?;
            let tail = self.bus.read32(self.control.offset(4)?)?;
            let cq_head = self.bus.read32(self.control.offset(8)?)?;
            let cq_tail = self.bus.read32(self.control.offset(12)?)?;
            if tail >= 1024 || cq_tail >= 1024 || cq_head >= 1024 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "management command channel indices {head}/{tail}/{cq_head}/{cq_tail}"
                    ),
                ));
            }
            if head == tail && cq_head == cq_tail {
                break (tail, cq_head, cq_tail);
            }
            if head == tail {
                self.bus.write32(self.control.offset(8)?, cq_tail)?;
                continue;
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    format!(
                        "management command channel occupied {head}/{tail}/{cq_head}/{cq_tail}"
                    ),
                ));
            }
            thread::sleep(Duration::from_millis(1));
        };
        let mut packet = [0u8; 264];
        packet[..4].copy_from_slice(&12u32.to_le_bytes());
        packet[4..8].copy_from_slice(&(command.len() as u32).to_le_bytes());
        packet[8..8 + command.len()].copy_from_slice(command.as_bytes());
        for (index, bytes) in packet.as_chunks::<4>().0.iter().enumerate() {
            self.bus.write32(
                self.control.offset(0x1000 + index as u64 * 4)?,
                u32::from_le_bytes(*bytes),
            )?;
        }
        self.bus
            .write32(self.control.offset(4)?, (tail + 1) & 1023)?;
        let deadline = Instant::now() + Duration::from_secs(15);
        while self.bus.read32(self.control.offset(12)?)? == cq_tail {
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "management command completion",
                ));
            }
            thread::sleep(Duration::from_millis(1));
        }
        let status = self.bus.read32(self.control.offset(0x61008)?)? as i32;
        self.bus
            .write32(self.control.offset(8)?, (cq_head + 1) & 1023)?;
        if status != 0 {
            return Err(io::Error::from_raw_os_error(
                status.unsigned_abs() as i32
            ));
        }
        let magic = self.bus.read32(self.data)?;
        let size = self.bus.read32(self.data.offset(4)?)?;
        if magic != 0xf254_2022 || !(320..=4096).contains(&size) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "management command output extent",
            ));
        }
        let mut bytes = Vec::with_capacity(size as usize - 320);
        for at in (320..size).step_by(4) {
            bytes.extend_from_slice(
                &self
                    .bus
                    .read32(self.data.offset(u64::from(at))?)?
                    .to_le_bytes(),
            );
        }
        bytes.truncate(size as usize - 320);
        bytes.retain(|byte| *byte != 0);
        String::from_utf8(bytes)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }

    fn upload(&mut self, image: &[u8], name: &str) -> io::Result<()> {
        let alphabet =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut encoded = String::with_capacity(image.len().div_ceil(3) * 4);
        for chunk in image.chunks(3) {
            let word = (u32::from(chunk[0]) << 16)
                | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
                | u32::from(*chunk.get(2).unwrap_or(&0));
            for index in 0..4 {
                encoded.push(if index > chunk.len() {
                    '='
                } else {
                    alphabet[((word >> (18 - index * 6)) & 63) as usize] as char
                });
            }
        }
        for (index, chunk) in encoded.as_bytes().chunks(160).enumerate() {
            let text = std::str::from_utf8(chunk).unwrap();
            let redirect = if index == 0 { ">" } else { ">>" };
            self.execute(&format!("printf %s '{text}' {redirect}{name}.b64"))
                .map_err(|error| {
                    io::Error::new(
                        error.kind(),
                        format!("{name} image chunk {index}: {error}"),
                    )
                })?;
        }
        self.execute(&format!(
            "base64 -d {name}.b64 >{name} && chmod 700 {name}"
        ))?;
        Ok(())
    }
}

/// Stage and execute the syscall-only AArch64 program during session
/// preparation.
pub(crate) fn prepare(
    session: &RngdSession,
    mask: u8,
    virtual_id: u32,
) -> io::Result<()> {
    let fusion_mask = ManagementBus::new(session).atu_fusion_mask(mask)?;
    let image =
        pe_bootstrap::emit_management_atu(mask, virtual_id, fusion_mask)
            .map_err(|error| {
                io::Error::new(io::ErrorKind::InvalidInput, error)
            })?;
    execute_image(
        session,
        &image,
        &format!("/tmp/polytime-atu-{mask}-{virtual_id}"),
        "PTATU 0 00000000",
    )
}

/// Read the secure ATU state through the management CPU's `sdevmem` TEE tool.
/// The dump covers the OATU NPU device lookup, per-PE self windows and default
/// slave, the PE ATU and the IATU, in the management firmware's register order.
pub(crate) fn dump_atu(session: &RngdSession, mask: u8) -> io::Result<String> {
    let mut mailbox = Mailbox::open(session)?;
    let mut text = String::new();
    let mut spans = vec![
        ("oatu", 0x0u32, 0x40u32),
        ("oatu", 0x1000, 0x40),
        ("oatu", 0x2000, 0x80),
        ("oatu", 0x3000, 0x20),
        ("iatu", 0x0, 0x40),
    ];
    for pe in (0..8u32).filter(|pe| mask >> pe & 1 == 1) {
        for (offset, count) in [
            (0x0u32, 0x40u32),
            (0x1000, 0x8),
            (0x1100, 0x4),
            (0x1200, 0x4),
            (0x2000, 0x40),
            (0x3000, 0x4),
        ] {
            spans.push(("peatu", (pe << 16) + offset, count));
        }
    }
    for (space, offset, count) in spans {
        let line = mailbox
            .execute(&format!("sdevmem {space} {offset:#x} {count} 2>&1"))
            .unwrap_or_else(|error| error.to_string());
        text.push_str(&format!(
            "{space}+{offset:#x}:{count} {}\n",
            line.split_whitespace().collect::<Vec<_>>().join(" ")
        ));
    }
    Ok(text)
}

/// Publish secure run state after the own driver releases the selected cores.
pub(crate) fn set_run(
    session: &RngdSession,
    mask: u8,
    enabled: bool,
) -> io::Result<()> {
    let image = pe_bootstrap::emit_management_run(mask, enabled)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    execute_image(
        session,
        &image,
        &format!("/tmp/polytime-run-{mask}"),
        "PTRUN 0 00000000",
    )
}

fn execute_image(
    session: &RngdSession,
    image: &[u8],
    name: &str,
    success: &str,
) -> io::Result<()> {
    execute_image_steps(session, image, name, success, &[String::new()])
}

fn execute_image_steps(
    session: &RngdSession,
    image: &[u8],
    name: &str,
    success: &str,
    steps: &[String],
) -> io::Result<()> {
    let mut mailbox = Mailbox::open(session).map_err(|error| {
        io::Error::new(error.kind(), format!("{name} mailbox: {error}"))
    })?;
    let execution = (|| {
        mailbox.upload(image, name)?;
        for step in steps {
            let output = mailbox
                .execute(&format!("{{ {name} {step}; }} 2>&1; :"))
                .map_err(|error| {
                    io::Error::new(
                        error.kind(),
                        format!("{name} step [{step}] execution: {error}"),
                    )
                })?;
            if output.trim() != success {
                return Err(io::Error::other(format!(
                    "management PE setup {name} [{step}]: {}",
                    output.trim()
                )));
            }
        }
        Ok(())
    })();
    let cleanup = mailbox.execute(&format!("rm -f {name}.b64 {name}"));
    execution?;
    cleanup?;
    Ok(())
}
