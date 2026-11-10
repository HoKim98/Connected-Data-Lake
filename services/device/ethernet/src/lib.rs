use std::{io, os::fd::{AsFd, OwnedFd}, path::Path};

use wasm_direct_service_device_smartssd::kernel::attach;

const LIVE: u64 = 1 << 63;
const ADDRESS: u64 = (1 << 48) - 1;

pub trait Dma {
    fn image(kind: u32) -> io::Result<(Vec<u8>, Vec<u8>)>;
    fn open(channel: u32) -> io::Result<Self> where Self: Sized;
    fn execute(&mut self, rows: &mut [[u64; 6]]) -> io::Result<()>;
    fn calls(&self) -> u64;
}

pub struct Kernel {
    device: attach::Device,
    links: [OwnedFd; 3],
    channel: u32,
    calls: u64,
}

impl Dma for Kernel {
    fn image(kind: u32) -> io::Result<(Vec<u8>, Vec<u8>)> {
        if kind > 2 { return Err(io::ErrorKind::InvalidInput.into()); }
        Ok((program(kind), relations(kind)))
    }
    fn open(channel: u32) -> io::Result<Self> {
        let device = attach::Device::open(Path::new("/dev/sigbpf"))?;
        if channel > 65533 { return Err(io::ErrorKind::InvalidInput.into()); }
        let mut links = Vec::new();
        for kind in 0..3 {
            let mut log = vec![0; 1 << 20];
            links.push(attach::attach_rules(&program(kind), channel + kind, &relations(kind), &mut log)
                .map_err(|error| io::Error::other(format!("operation {kind}: {error}: {}", String::from_utf8_lossy(&log).trim_end_matches('\0'))))?);
        }
        Ok(Self { device, links: links.try_into().unwrap(), channel, calls: 0 })
    }

    fn execute(&mut self, rows: &mut [[u64; 6]]) -> io::Result<()> {
        let mut remaining = rows;
        while !remaining.is_empty() {
            let kind = remaining[0][4];
            if kind > 2 { return Err(io::ErrorKind::InvalidInput.into()); }
            let limit = remaining.len().min(4096);
            let count = remaining[..limit].iter().position(|row| row[4] != kind).unwrap_or(limit);
            let (chunk, tail) = remaining.split_at_mut(count);
            remaining = tail;
            let length = chunk.len() * 48;
            let count = chunk.len() as u32;
            // The initialized u64 rows retain exclusive ownership through the synchronous call.
            let bytes = unsafe { std::slice::from_raw_parts_mut(chunk.as_mut_ptr().cast::<u8>(), length) };
            attach::invoke_memory(&self.device, 2, self.channel + kind as u32, bytes, count, 48)?;
            self.calls += 1;
            if chunk.iter().any(|row| row[5] & LIVE == 0) {
                return Err(io::Error::other("DMA transition rejected"));
            }
        }
        Ok(())
    }

    fn calls(&self) -> u64 { self.calls }
}

impl Drop for Kernel {
    fn drop(&mut self) { for link in &self.links { let _ = attach::detach(link.as_fd()); } }
}

struct Code(Vec<[u8; 8]>);
impl Code {
    fn push(&mut self, code: u8, destination: u8, source: u8, offset: i16, immediate: i32) -> usize {
        let mut instruction = [code, destination | source << 4, 0, 0, 0, 0, 0, 0];
        instruction[2..4].copy_from_slice(&offset.to_le_bytes());
        instruction[4..8].copy_from_slice(&immediate.to_le_bytes());
        self.0.push(instruction);
        self.0.len() - 1
    }
    fn jump(&mut self, from: usize, to: usize) {
        self.0[from][2..4].copy_from_slice(&(i16::try_from(to - from - 1).unwrap()).to_le_bytes());
    }
}

fn program(kind: u32) -> Vec<u8> {
    let mut c = Code(Vec::new());
    let mut reject = Vec::new();
    c.push(0x79, 2, 1, 0, 0); // base or descriptor address
    c.push(0x79, 3, 1, 8, 0); // ring byte cursor or descriptor capacity
    c.push(0x79, 4, 1, 16, 0); // ring byte mask or actual transfer length
    c.push(0xb7, 5, 0, 0, kind as i32); // 0=descriptor, 1=completion, 2=payload
    c.push(0xbf, 0, 2, 0, 0);
    c.push(0x77, 0, 0, 0, 48);
    reject.push(c.push(0x55, 0, 0, 0, 0));
    let payload = c.push(0x15, 5, 0, 0, 2);
    reject.push(c.push(0x25, 5, 0, 0, 1));
    c.push(0xbf, 0, 2, 0, 0);
    c.push(0x57, 0, 0, 0, 31);
    reject.push(c.push(0x55, 0, 0, 0, 0));
    c.push(0x5f, 3, 4, 0, 0);
    c.push(0xb7, 4, 0, 0, 16);
    let completion = c.push(0x55, 5, 0, 0, 0);
    c.push(0x57, 3, 0, 0, 0xffff0);
    let address = c.push(0x05, 0, 0, 0, 0);
    c.jump(completion, c.0.len());
    c.push(0x57, 3, 0, 0, 0x1fffe0);
    c.push(0xb7, 4, 0, 0, 32);
    c.jump(address, c.0.len());
    c.push(0x0f, 2, 3, 0, 0);
    c.push(0xbf, 0, 2, 0, 0);
    c.push(0x77, 0, 0, 0, 48);
    reject.push(c.push(0x55, 0, 0, 0, 0));
    let emit_queue = c.push(0x05, 0, 0, 0, 0);
    c.jump(payload, c.0.len());
    reject.push(c.push(0x25, 3, 0, 0, 65535));
    c.push(0x57, 3, 0, 0, 65535);
    let requested = c.push(0x55, 4, 0, 0, 0);
    c.push(0xbf, 4, 3, 0, 0);
    c.jump(requested, c.0.len());
    reject.push(c.push(0x15, 4, 0, 0, 0));
    reject.push(c.push(0x25, 4, 0, 0, 2048));
    c.push(0x57, 4, 0, 0, 4095);
    reject.push(c.push(0x2d, 4, 3, 0, 0));
    c.jump(emit_queue, c.0.len());
    c.push(0xbf, 0, 4, 0, 0);
    c.push(0x67, 0, 0, 0, 48);
    c.push(0x4f, 0, 2, 0, 0);
    c.push(0xb7, 2, 0, 0, 1);
    c.push(0x67, 2, 0, 0, 63);
    c.push(0x4f, 0, 2, 0, 0);
    c.push(0x95, 0, 0, 0, 0);
    let end = c.0.len();
    for at in reject { c.jump(at, end); }
    c.push(0xb7, 0, 0, 0, 0);
    c.push(0x95, 0, 0, 0, 0);
    c.0.into_iter().flatten().collect()
}

fn relations(kind: u32) -> Vec<u8> {
    fn row(conditions: &[(u64, u64, u32)], projections: &[(u64, u32, u32)], expected: u64) -> [u8; 176] {
        let mut bytes = [0; 176];
        for (index, &(mask, value, argument)) in conditions.iter().enumerate() {
            let at = index * 24;
            bytes[at..at + 8].copy_from_slice(&mask.to_le_bytes());
            bytes[at + 8..at + 16].copy_from_slice(&value.to_le_bytes());
            bytes[at + 16..at + 20].copy_from_slice(&argument.to_le_bytes());
        }
        for (index, &(mask, value, shift)) in projections.iter().enumerate() {
            let at = 96 + index * 16;
            bytes[at..at + 8].copy_from_slice(&mask.to_le_bytes());
            bytes[at + 8..at + 12].copy_from_slice(&value.to_le_bytes());
            bytes[at + 12..at + 16].copy_from_slice(&shift.to_le_bytes());
        }
        bytes[160..168].copy_from_slice(&expected.to_le_bytes());
        bytes[168..172].copy_from_slice(&(conditions.len() as u32).to_le_bytes());
        bytes[172..176].copy_from_slice(&(projections.len() as u32).to_le_bytes());
        bytes
    }
    if kind == 2 {
        row(&[(LIVE, LIVE, 5)], &[(ADDRESS, 5, 0), (ADDRESS, 0, 0)], 0).to_vec()
    } else {
        let width = if kind == 0 { 16 } else { 32 };
        [row(&[(LIVE, LIVE, 5)], &[(width - 1, 5, 0)], 0),
            row(&[(LIVE, LIVE, 5)], &[(0x7fff, 5, 48)], width)]
            .into_iter().flatten().collect()
    }
}
