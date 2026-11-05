// SPDX-License-Identifier: MIT

use std::{string::String, vec};

#[derive(Clone)]
pub struct FlowLayout {
    size: usize,
    basic: usize,
    tags: usize,
    ports: usize,
    addresses: usize,
    address_size: usize,
}

impl FlowLayout {
    pub fn new(
        size: usize,
        basic: usize,
        tags: usize,
        ports: usize,
        addresses: usize,
        address_size: usize,
    ) -> Result<Self, String> {
        let fields =
            [(basic, 4), (tags, 4), (ports, 4), (addresses, address_size)];
        if size > 4096
            || address_size != 32
            || basic % 8 != 0
            || fields.iter().any(|&(at, width)| {
                at < basic || at > size || width > size - at
            })
            || fields.iter().enumerate().any(|(i, &(at, width))| {
                fields[..i].iter().any(|&(other, length)| {
                    at < other + length && other < at + width
                })
            })
            || addresses + address_size > size
            || addresses < ports + 4
        {
            return Err("flow key layout".into());
        }
        Ok(Self {
            size,
            basic,
            tags,
            ports,
            addresses,
            address_size,
        })
    }

    #[allow(deprecated)]
    pub(super) fn value(
        &self,
        packet: &[u8],
        protocol: u16,
        key: [u64; 2],
    ) -> Result<u32, ()> {
        use std::hash::{Hasher, SipHasher};
        let mut bytes = vec![0u8; self.size];
        let mut address_length = 0;
        let mut transport = 0;
        let mut offset = 0;
        let mut ports = false;
        match protocol {
            0x0800 => {
                if let Some(ip) = packet.get(..20).filter(|ip| ip[0] & 15 >= 5)
                {
                    offset = usize::from(ip[0] & 15) * 4;
                    transport = ip[9];
                    bytes[self.addresses..self.addresses + 8]
                        .copy_from_slice(&ip[12..20]);
                    address_length = 8;
                    ports = u16::from_be_bytes([ip[6], ip[7]]) & 0x3fff == 0;
                }
            }
            0x86dd => {
                if let Some(ip) = packet.get(..40) {
                    offset = 40;
                    transport = ip[6];
                    bytes[self.addresses..self.addresses + 32]
                        .copy_from_slice(&ip[8..40]);
                    address_length = 32;
                    let label = u32::from_be_bytes(ip[..4].try_into().unwrap())
                        & 0x000f_ffff;
                    bytes[self.tags..self.tags + 4]
                        .copy_from_slice(&label.to_ne_bytes());
                    ports = label == 0;
                    if ports && matches!(transport, 0 | 43 | 44 | 60) {
                        return Err(());
                    }
                }
            }
            0x8100 | 0x88a8 | 0x8864 | 0x88ca | 0x8847 | 0x8848 | 0x4305
            | 0x88f7 | 0x88fb | 0x892f | 0x8902 => return Err(()),
            _ => {}
        }
        if ports {
            if matches!(transport, 1 | 4 | 41 | 47 | 58 | 137) {
                return Err(());
            }
            let port_offset = match transport {
                6 | 17 | 33 | 50 | 132 | 136 => Some(0),
                51 => Some(4),
                _ => None,
            };
            if let Some(port_offset) = port_offset {
                let offset = offset + port_offset;
                if let Some(value) =
                    packet.get(offset..offset.saturating_add(4))
                {
                    bytes[self.ports..self.ports + 4].copy_from_slice(value);
                }
            }
        }
        bytes[self.basic..self.basic + 2]
            .copy_from_slice(&protocol.to_be_bytes());
        bytes[self.basic + 2] = transport;
        if address_length != 0 {
            let half = address_length / 2;
            let source = &bytes[self.addresses..self.addresses + half];
            let destination =
                &bytes[self.addresses + half..self.addresses + address_length];
            let swap = if half == 4 {
                u32::from_ne_bytes(destination.try_into().unwrap())
                    < u32::from_ne_bytes(source.try_into().unwrap())
            } else {
                destination < source
            };
            if swap {
                for i in 0..half {
                    bytes.swap(self.addresses + i, self.addresses + half + i);
                }
            }
            let source = u16::from_ne_bytes(
                bytes[self.ports..self.ports + 2].try_into().unwrap(),
            );
            let destination = u16::from_ne_bytes(
                bytes[self.ports + 2..self.ports + 4].try_into().unwrap(),
            );
            if destination < source {
                bytes[self.ports..self.ports + 2]
                    .copy_from_slice(&destination.to_ne_bytes());
                bytes[self.ports + 2..self.ports + 4]
                    .copy_from_slice(&source.to_ne_bytes());
            }
        }
        let length =
            self.size - self.basic - self.address_size + address_length;
        let mut state = SipHasher::new_with_keys(key[0], key[1]);
        state.write(&bytes[self.basic..self.basic + length]);
        Ok((state.finish() as u32).max(1))
    }
}
