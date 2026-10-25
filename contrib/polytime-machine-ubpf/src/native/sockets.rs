// SPDX-License-Identifier: GPL-2.0-or-later

use std::{collections::BTreeMap, string::String, vec::Vec};

#[derive(Clone, Debug)]
pub struct LookupSocket {
    pub address: u64,
    pub family: u16,
    pub protocol: u16,
    pub state: u8,
    pub device: u32,
    pub local_v4: [u8; 4],
    pub remote_v4: [u8; 4],
    pub local_v6: [u8; 16],
    pub remote_v6: [u8; 16],
    pub local_port: u16,
    pub remote_port: u16,
    pub ipv6_only: bool,
    pub reuseport: bool,
    pub incoming_cpu: i32,
}

pub(super) struct SocketTable {
    sockets: Vec<LookupSocket>,
    acquired: BTreeMap<u64, u32>,
}

impl SocketTable {
    pub fn new(sockets: Vec<LookupSocket>) -> Result<Self, String> {
        let mut addresses = std::collections::BTreeSet::new();
        if sockets.iter().any(|socket| {
            socket.address == 0
                || !addresses.insert(socket.address)
                || !matches!(socket.family, 2 | 10)
                || !matches!(socket.protocol, 6 | 17)
                || socket.state == 0
                || socket.state >= 32
        }) {
            return Err("socket lookup input domain".into());
        }
        Ok(Self {
            sockets,
            acquired: BTreeMap::new(),
        })
    }

    pub fn lookup(
        &mut self,
        tuple: &[u8],
        tcp: bool,
        common: bool,
        device: u32,
        cpu: u32,
    ) -> Result<u64, ()> {
        let width = match tuple.len() {
            12 => 4,
            36 => 16,
            _ => return Err(()),
        };
        let source = &tuple[..width];
        let destination = &tuple[width..width * 2];
        let source_port = u16::from_be_bytes(
            tuple[width * 2..width * 2 + 2].try_into().map_err(|_| ())?,
        );
        let destination_port = u16::from_be_bytes(
            tuple[width * 2 + 2..].try_into().map_err(|_| ())?,
        );
        let mut best: Option<((u8, u8, u8), usize)> = None;
        let mut ambiguous = false;
        for (index, socket) in self.sockets.iter().enumerate() {
            if socket.protocol != if tcp { 6 } else { 17 }
                || socket.local_port != destination_port
                || socket.device != 0 && socket.device != device
                || width == 16 && socket.family != 10
                || width == 4 && socket.family == 10 && socket.ipv6_only
            {
                continue;
            }
            let (local, remote): (&[u8], &[u8]) = if width == 4 {
                (&socket.local_v4, &socket.remote_v4)
            } else {
                (&socket.local_v6, &socket.remote_v6)
            };
            let local_any = local.iter().all(|&byte| byte == 0);
            let remote_any = remote.iter().all(|&byte| byte == 0);
            if local != destination && !local_any {
                continue;
            }
            if tcp && socket.state != 10 {
                if local != destination
                    || remote != source
                    || socket.remote_port != source_port
                {
                    continue;
                }
            } else if !remote_any && remote != source
                || socket.remote_port != 0 && socket.remote_port != source_port
            {
                continue;
            }
            let connected =
                tcp && socket.state != 10 || !tcp && socket.state == 1;
            let score = if tcp {
                1 + u8::from(socket.device != 0)
                    + u8::from(width == 4 && socket.family == 2)
                    + u8::from(socket.incoming_cpu == cpu as i32)
            } else {
                let unit = if width == 4 { 4 } else { 1 };
                (if width == 4 {
                    if socket.family == 2 { 2 } else { 1 }
                } else {
                    0
                }) + unit * u8::from(!remote_any)
                    + unit * u8::from(socket.remote_port != 0)
                    + unit * u8::from(socket.device != 0)
                    + u8::from(socket.incoming_cpu == cpu as i32)
            };
            let rank = (u8::from(connected), u8::from(!local_any), score);
            match best {
                None => {
                    best = Some((rank, index));
                    ambiguous = false;
                }
                Some((previous, _)) if rank > previous => {
                    best = Some((rank, index));
                    ambiguous = false;
                }
                Some((previous, _)) if rank == previous => ambiguous = true,
                _ => {}
            }
        }
        let Some((_, index)) = best else {
            return Ok(0);
        };
        let socket = &self.sockets[index];
        // Group selection and request-to-listener conversion need their
        // corresponding kernel inputs before this path admits execution.
        if ambiguous
            || socket.reuseport && socket.state != 1
            || socket.state == 12
        {
            return Err(());
        }
        if !common && socket.state == 6 {
            return Ok(0);
        }
        let count = self.acquired.entry(socket.address).or_default();
        *count = count.checked_add(1).ok_or(())?;
        Ok(socket.address)
    }

    pub fn release(&mut self, address: u64) -> Result<(), ()> {
        if address == 0 {
            return Ok(());
        }
        let count = self.acquired.get_mut(&address).ok_or(())?;
        *count = count.checked_sub(1).ok_or(())?;
        if *count == 0 {
            self.acquired.remove(&address);
        }
        Ok(())
    }

    pub fn finish(&self) -> Result<(), String> {
        if self.acquired.is_empty() {
            Ok(())
        } else {
            Err("socket references remain at invocation exit".into())
        }
    }
}
