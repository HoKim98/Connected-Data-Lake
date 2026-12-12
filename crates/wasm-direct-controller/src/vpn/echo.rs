use core::net::Ipv4Addr;

use serde::Serialize;

use super::{DESTINATION, PROTOCOL_AT, SOURCE};

const IPV4_HEADER: usize = 20;
const ICMP_HEADER: usize = 8;
const ICMP: u8 = 1;
const REQUEST: u8 = 8;
pub(super) const COUNT: u8 = 3;
pub(super) type Token = [u8; 8];

#[derive(Default)]
pub(super) struct Echo {
    pub(super) token: Token,
    pub(super) attempts: u8,
    sent: u8,
    received: u8,
}

#[derive(Serialize)]
pub(super) struct Counts {
    sent: u32,
    replies: u32,
}

impl Echo {
    pub(super) fn packet(
        &self,
        source: Ipv4Addr,
        destination: Ipv4Addr,
    ) -> [u8; IPV4_HEADER + ICMP_HEADER + size_of::<Token>()] {
        let mut packet = [0; IPV4_HEADER + ICMP_HEADER + size_of::<Token>()];
        let length = packet.len() as u16;
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&length.to_be_bytes());
        packet[8] = 64;
        packet[PROTOCOL_AT] = ICMP;
        packet[SOURCE].copy_from_slice(&source.octets());
        packet[DESTINATION].copy_from_slice(&destination.octets());
        let (header, echo) = packet.split_at_mut(IPV4_HEADER);
        let sum = checksum(header);
        header[10..12].copy_from_slice(&sum.to_be_bytes());
        echo[0] = REQUEST;
        echo[4..6].copy_from_slice(&self.token[..2]);
        echo[7] = self.attempts;
        echo[ICMP_HEADER..].copy_from_slice(&self.token);
        let sum = checksum(echo);
        echo[2..4].copy_from_slice(&sum.to_be_bytes());
        packet
    }

    pub(super) fn attempted(&mut self, sent: bool) {
        if sent {
            self.sent |= 1 << self.attempts;
        }
        self.attempts += 1;
    }

    pub(super) fn receive(&mut self, packet: &[u8]) -> bool {
        if packet.get(PROTOCOL_AT) != Some(&ICMP) {
            return false;
        }
        let header = usize::from(packet[0] & 0xf) * 4;
        if header < IPV4_HEADER {
            return false;
        }
        let Some(echo) = packet.get(header..) else {
            return false;
        };
        if let [0, 0, _, _, id_hi, id_lo, 0, sequence, token @ ..] = echo
            && *sequence < COUNT
            && [*id_hi, *id_lo] == self.token[..2]
            && token == self.token
            && checksum(echo) == 0
        {
            let bit = 1 << sequence;
            self.received |= self.sent & bit;
            return true;
        }
        false
    }

    pub(super) fn counts(&self) -> Counts {
        Counts {
            sent: self.sent.count_ones(),
            replies: self.received.count_ones(),
        }
    }
}

fn checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0_u32;
    for word in bytes.chunks(2) {
        let value = u16::from_be_bytes([word[0], *word.get(1).unwrap_or(&0)]);
        sum += u32::from(value);
    }
    while sum > u32::from(u16::MAX) {
        sum = (sum & u32::from(u16::MAX)) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::{Echo, IPV4_HEADER, checksum};
    use core::net::Ipv4Addr;

    #[test]
    fn counts_distinct_replies_to_sent_requests() {
        let mut echo = Echo {
            token: [7; 8],
            ..Echo::default()
        };
        let mut packet = echo.packet(Ipv4Addr::LOCALHOST, Ipv4Addr::BROADCAST);
        assert_eq!(checksum(&packet[..IPV4_HEADER]), 0);
        assert_eq!(checksum(&packet[IPV4_HEADER..]), 0);
        assert!(!echo.receive(&packet));

        let reply = &mut packet[IPV4_HEADER..];
        reply[0] = 0;
        reply[2..4].fill(0);
        let sum = checksum(reply);
        reply[2..4].copy_from_slice(&sum.to_be_bytes());
        assert!(echo.receive(&packet));
        assert_eq!(echo.counts().replies, 0);

        echo.attempted(true);
        assert!(echo.receive(&packet));
        assert!(echo.receive(&packet));
        packet[IPV4_HEADER + 2] ^= 1;
        assert!(!echo.receive(&packet));
        echo.attempted(false);
        assert_eq!(echo.counts().sent, 1);
        assert_eq!(echo.counts().replies, 1);
    }
}
