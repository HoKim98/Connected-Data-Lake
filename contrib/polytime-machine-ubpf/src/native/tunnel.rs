use std::{cell::Cell, vec::Vec};

#[derive(Clone)]
pub struct Tunnel {
    key: [u8; 44],
    ipv6: bool,
    flags: u16,
    options: Option<Vec<u8>>,
}

#[derive(Clone, Default)]
pub struct PacketEffects {
    pub tunnel: Option<Tunnel>,
    pub redirect: Option<(u32, u64)>,
    pub checksum: Cell<Option<u32>>,
    pub checksum_level: Option<u8>,
    pub flow_cached: bool,
}

fn dimensions(size: usize) -> bool {
    matches!(size, 8 | 22 | 24 | 28 | 44)
}

impl Tunnel {
    pub fn new(input: &[u8], flags: u64) -> Result<Self, i32> {
        if flags & !31 != 0 || !dimensions(input.len()) {
            return Err(libc::EINVAL);
        }
        let mut key = [0; 44];
        key[..input.len()].copy_from_slice(input);
        let ipv6 = flags & 1 != 0;
        let label = u32::from_ne_bytes(key[24..28].try_into().unwrap());
        if key[22..24] != [0, 0] || !ipv6 && label != 0 {
            return Err(libc::EINVAL);
        }
        key[24..28].copy_from_slice(&(label & 0x000f_ffff).to_ne_bytes());
        if !ipv6 {
            key[8..20].fill(0);
            key[32..44].fill(0);
        }
        let tunnel_flags = (1 << 13)
            | u16::from(flags & 2 == 0)
            | (u16::from(flags & 16 == 0) << 2)
            | (u16::from(flags & 8 != 0) << 3)
            | (u16::from(flags & 4 != 0) << 8);
        Ok(Self {
            key,
            ipv6,
            flags: tunnel_flags,
            options: None,
        })
    }

    pub fn key(&self, size: usize, flags: u64) -> Result<[u8; 44], i32> {
        if flags & !17 != 0 {
            return Err(libc::EINVAL);
        }
        if self.ipv6 != (flags & 1 != 0) {
            return Err(libc::EPROTO);
        }
        if !dimensions(size) || size == 8 && self.ipv6 {
            return Err(libc::EINVAL);
        }
        let mut output = self.key;
        output[4..20].copy_from_slice(&self.key[28..44]);
        output[28..44].copy_from_slice(&self.key[4..20]);
        let flags = if flags & 16 != 0 { self.flags } else { 0 };
        output[22..24].copy_from_slice(&flags.to_be_bytes());
        Ok(output)
    }

    pub fn set_options(&mut self, bytes: &[u8]) -> Result<(), i32> {
        if !bytes.len().is_multiple_of(4) {
            return Err(libc::EINVAL);
        }
        if bytes.len() > 255 {
            return Err(libc::ENOMEM);
        }
        self.options = Some(bytes.to_vec());
        self.flags |= (1 << 11) | (1 << 12) | (1 << 14) | (1 << 15);
        Ok(())
    }

    pub fn options(&self, size: usize) -> Result<&[u8], i32> {
        let bytes = self.options.as_deref().ok_or(libc::ENOENT)?;
        if size < bytes.len() {
            return Err(libc::ENOMEM);
        }
        Ok(bytes)
    }
}
