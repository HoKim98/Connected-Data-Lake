// SPDX-License-Identifier: GPL-2.0-or-later
use super::attach;
use alloc::{format, string::String, vec, vec::Vec};
use polytime::sigbpf::prelude::*;
use polytime::sigbpf::{Options, SigBpfImage};
use std::{
    fs, io,
    os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd},
    sync::Arc,
    time::{Duration, Instant},
};

#[repr(C, align(8))]
struct Attributes([u8; 144]);
impl Attributes {
    fn word(&mut self, offset: usize, value: u32) {
        self.0[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
    }

    fn wide(&mut self, offset: usize, value: u64) {
        self.0[offset..offset + 8].copy_from_slice(&value.to_ne_bytes());
    }

    fn call(&mut self, command: u32) -> io::Result<i64> {
        // SAFETY: The initialized UAPI union and its borrowed buffers remain
        // live.
        let result = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                command,
                self.0.as_mut_ptr(),
                self.0.len(),
            )
        };
        if result < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(result)
        }
    }

    fn descriptor(&mut self, command: u32) -> io::Result<OwnedFd> {
        // SAFETY: This command returns a newly owned descriptor on success.
        self.call(command)
            .map(|fd| unsafe { OwnedFd::from_raw_fd(fd as i32) })
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Sample {
    pub count: u64,
    pub arguments: [u64; 5],
    pub output: u64,
}

pub struct Events {
    links: Vec<OwnedFd>,
    map: OwnedFd,
    program: Option<OwnedFd>,
    program_id: u32,
    admissions: Vec<OwnedFd>,
    _device: Arc<attach::Device>,
    cpus: usize,
    images: usize,
}

fn cpus(path: &str) -> io::Result<Vec<u32>> {
    let mut ids = Vec::new();
    for part in fs::read_to_string(path)?.trim().split(',') {
        let (first, last) = part.split_once('-').unwrap_or((part, part));
        let first = first
            .parse::<u32>()
            .map_err(|_| io::ErrorKind::InvalidData)?;
        let last = last
            .parse::<u32>()
            .map_err(|_| io::ErrorKind::InvalidData)?;
        if last < first || last > 65535 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        ids.extend(first..=last);
    }
    Ok(ids)
}

struct Code(Vec<[u8; 8]>);
impl Code {
    fn push(
        &mut self,
        opcode: u8,
        destination: u8,
        source: u8,
        offset: i16,
        immediate: i32,
    ) -> usize {
        let mut instruction = [0; 8];
        instruction[0] = opcode;
        instruction[1] = destination | (source << 4);
        instruction[2..4].copy_from_slice(&offset.to_le_bytes());
        instruction[4..8].copy_from_slice(&immediate.to_le_bytes());
        self.0.push(instruction);
        self.0.len() - 1
    }

    fn branch(&mut self, at: usize, target: usize) -> io::Result<()> {
        let offset = i16::try_from(target as isize - at as isize - 1)
            .map_err(|_| io::ErrorKind::InvalidInput)?;
        self.0[at][2..4].copy_from_slice(&offset.to_le_bytes());
        Ok(())
    }

    fn inline(&mut self, image: &[u8]) -> io::Result<bool> {
        let count = image.len() / 8;
        // A stack-free leaf can share the wrapper's frame. Preserve every
        // internal branch displacement and route each return to its result
        // store.
        if image.len() % 8 != 0 || count > i16::MAX as usize {
            return Ok(false);
        }
        let mut positions = Vec::new();
        let mut pc = 0;
        while pc < count {
            let instruction = &image[pc * 8..(pc + 1) * 8];
            if instruction[0] == 0x85
                || instruction[0] == 0x8d
                || instruction[1] & 15 == 10
                || instruction[1] >> 4 == 10
            {
                return Ok(false);
            }
            positions.push(pc);
            pc += if instruction[0] == 0x18 { 2 } else { 1 };
        }
        if pc != count {
            return Ok(false);
        }
        let start = self.0.len();
        self.0.extend(
            image
                .chunks_exact(8)
                .map(|bytes| <[u8; 8]>::try_from(bytes).unwrap()),
        );
        let end = self.0.len();
        for index in positions.into_iter().map(|pc| start + pc) {
            if self.0[index][0] == 0x95 {
                self.0[index] = [0x05, 0, 0, 0, 0, 0, 0, 0];
                self.branch(index, end)?;
            }
        }
        Ok(true)
    }
}

impl Events {
    /// Run an admitted scalar image at native block request issue or
    /// completion. Arguments are sector, phase, Linux device number, bytes,
    /// and status. Payload pages stay entirely within the native storage
    /// path.
    pub fn attach(
        device: Arc<attach::Device>,
        images: &[(&SigBpfImage, u32)],
        major: u32,
        minor: u32,
        completion: bool,
    ) -> io::Result<Self> {
        if major >= 4096
            || minor >= 1 << 20
            || images.is_empty()
            || images.len() > 32
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let (event, [queue, disk, major_offset, minor_offset, sector, bytes]) =
            attach::block_event_layout(completion)?;
        let possible = cpus("/sys/devices/system/cpu/possible")?;
        if possible.iter().copied().ne(0..possible.len() as u32) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut log = vec![0u8; 65536];
        let mut admissions = Vec::new();
        for &(image, channel) in images {
            let circuit =
                image.circuit(Options::default()).map_err(|outcome| {
                    io::Error::other(format!(
                        "signal circuit status {}",
                        outcome.status
                    ))
                })?;
            admissions.push(
                attach::attach_circuit(
                    &device,
                    image.bytes(),
                    &circuit,
                    2,
                    channel,
                    image.rules(),
                    &mut log,
                )
                .map_err(|error| {
                    io::Error::new(
                        error.kind(),
                        format!("signal channel {channel}: {error}"),
                    )
                })?,
            );
        }
        let mut attributes = Attributes([0; 144]);
        attributes.word(0, 6);
        attributes.word(4, 4);
        attributes.word(8, 48 + images.len() as u32 * 8);
        attributes.word(12, 1);
        let map = attributes.descriptor(0)?;
        let mut code = Code(Vec::new());
        code.push(0xbf, 6, 1, 0, 0);
        code.push(0x79, 7, 6, 0, 0);
        code.push(0x79, 8, 7, queue, 0);
        code.push(0x79, 8, 8, disk, 0);
        let empty = code.push(0x15, 8, 0, 0, 0);
        code.push(0x61, 2, 8, major_offset, 0);
        let different_major = code.push(0x55, 2, 0, 0, major as i32);
        code.push(0x61, 2, 8, minor_offset, 0);
        let different_minor = code.push(0x55, 2, 0, 0, minor as i32);
        code.push(0x18, 1, 1, 0, map.as_raw_fd());
        code.push(0, 0, 0, 0, 0);
        code.push(0x62, 10, 0, -12, 0);
        code.push(0xbf, 2, 10, 0, 0);
        code.push(0x07, 2, 0, 0, -12);
        code.push(0x85, 0, 0, 0, 1);
        let missing = code.push(0x15, 0, 0, 0, 0);
        code.push(0xbf, 9, 0, 0, 0);
        code.push(0x7b, 10, 9, -8, 0);
        // This map belongs exclusively to this raw tracepoint program. Linux
        // pins execution to its CPU and excludes recursive invocation of it.
        code.push(0x79, 1, 9, 0, 0);
        code.push(0x07, 1, 0, 0, 1);
        code.push(0x7b, 9, 1, 0, 0);
        // The retained record is also the immutable five-word signal input.
        // Circuit admission restricts context access to reads within these
        // forty bytes. Each image receives the same record, including images
        // that need their own BPF stack frame. Publish samples after detach.
        code.push(0x79, 2, 7, sector, 0);
        code.push(0x7b, 9, 2, 8, 0);
        code.push(0x7a, 9, 0, 16, i32::from(completion));
        code.push(0xb4, 2, 0, 0, ((major << 20) | minor) as i32);
        code.push(0x7b, 9, 2, 24, 0);
        if completion {
            code.push(0x79, 2, 6, 16, 0);
        } else {
            code.push(0x61, 2, 7, bytes, 0);
        }
        code.push(0x7b, 9, 2, 32, 0);
        if completion {
            code.push(0x79, 2, 6, 8, 0);
            code.push(0x7b, 9, 2, 40, 0);
        } else {
            code.push(0x7a, 9, 0, 40, 0);
        }
        let mut calls = Vec::new();
        for (index, &(image, _)) in images.iter().enumerate() {
            code.push(0xbf, 1, 9, 0, 0);
            code.push(0x07, 1, 0, 0, 8);
            if !code.inline(image.bytes())? {
                calls.push((code.push(0x85, 0, 1, 0, 0), index));
            }
            code.push(0x79, 9, 10, -8, 0);
            code.push(0x7b, 9, 0, 48 + index as i16 * 8, 0);
        }
        let exit = code.push(0xb7, 0, 0, 0, 0);
        code.push(0x95, 0, 0, 0, 0);
        for branch in [empty, different_major, different_minor, missing] {
            code.branch(branch, exit)?;
        }
        for (call, index) in calls {
            let (image, _) = images[index];
            let displacement = i32::try_from(code.0.len() - call - 1)
                .map_err(|_| io::ErrorKind::InvalidInput)?;
            code.0[call][4..8].copy_from_slice(&displacement.to_le_bytes());
            code.0.extend(
                image
                    .bytes()
                    .chunks_exact(8)
                    .map(|bytes| <[u8; 8]>::try_from(bytes).unwrap()),
            );
        }
        let mut attributes = Attributes([0; 144]);
        attributes.word(0, 26);
        attributes.word(4, code.0.len() as u32);
        attributes.wide(8, code.0.as_ptr() as u64);
        attributes.wide(16, c"GPL".as_ptr() as u64);
        attributes.word(24, 1);
        attributes.word(28, log.len() as u32);
        attributes.wide(32, log.as_mut_ptr() as u64);
        attributes.word(68, 23);
        attributes.word(108, event);
        let program = attributes.descriptor(5).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "{error}: {}",
                    String::from_utf8_lossy(&log).trim_end_matches('\0')
                ),
            )
        })?;
        let mut information = [0u32; 2];
        let mut attributes = Attributes([0; 144]);
        attributes.word(0, program.as_raw_fd() as u32);
        attributes.word(4, 8);
        attributes.wide(8, information.as_mut_ptr() as u64);
        attributes.call(15)?;
        let mut result = Self {
            links: Vec::new(),
            map,
            program: Some(program),
            program_id: information[1],
            admissions,
            _device: device,
            cpus: possible.len(),
            images: images.len(),
        };
        let mut attributes = Attributes([0; 144]);
        attributes.word(8, result.program.as_ref().unwrap().as_raw_fd() as u32);
        result.links.push(attributes.descriptor(17)?);
        Ok(result)
    }

    pub fn finish(mut self) -> io::Result<Vec<Vec<Sample>>> {
        self.links.clear();
        self.program.take();
        // Raw-tracepoint links retain the program through SRCU and RCU grace
        // periods. Its ID disappears after their final reference is released.
        // Reading the map then observes completed records on every CPU.
        let start = Instant::now();
        loop {
            let mut attributes = Attributes([0; 144]);
            attributes.word(0, self.program_id);
            match attributes.descriptor(13) {
                Err(error) if error.raw_os_error() == Some(libc::ENOENT) => {
                    break;
                }
                Err(error) => return Err(error),
                Ok(program) => drop(program),
            }
            if start.elapsed() >= Duration::from_secs(5) {
                return Err(io::ErrorKind::TimedOut.into());
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        let width = 6 + self.images;
        let key = 0u32;
        let mut values = vec![0u64; self.cpus * width];
        let mut attributes = Attributes([0; 144]);
        attributes.word(0, self.map.as_raw_fd() as u32);
        attributes.wide(8, &key as *const u32 as u64);
        attributes.wide(16, values.as_mut_ptr() as u64);
        attributes.call(1)?;
        Ok((0..self.images)
            .map(|image| {
                values
                    .chunks_exact(width)
                    .map(|words| Sample {
                        count: words[0],
                        arguments: words[1..6].try_into().unwrap(),
                        output: words[6 + image],
                    })
                    .collect()
            })
            .collect())
    }
}

impl Drop for Events {
    fn drop(&mut self) {
        self.links.clear();
        for admission in &self.admissions {
            let _ = attach::detach(admission.as_fd());
        }
    }
}
