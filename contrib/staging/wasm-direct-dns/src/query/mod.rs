//! One question of the domain name system for the IPv4 addresses of a name.

mod consts;

use alloc::vec::Vec;
use core::net::Ipv4Addr;

use wasm_direct_core::{
    error::{bail, error},
    result::Result,
};

use self::consts::{
    ADDRESS, ANSWERS, CODE, COUNTS, DOT, FIXED, FLAGS, HEADER, IDENTIFIER,
    LABEL, LENGTH, NAME, NAME_ERROR, NO_ERROR, ONE, POINTER, QR, QUESTIONS,
    REPLY, RESPONSE_CODE, ROOT, TAIL, TYPE_CLASS,
};

// 교시: "Ops 는 등록한 계정 관리 시스템의 공유하기 버튼을 눌러서 익명링크를
// 얻는다." and "릴레이 서버는 https://relay.mobilex.kr/local/<key> WS endpoint
// 를 가진다." and "버전은 get.mobilex.kr 에서 공표하며"
/// One question of the domain name system (RFC 1035, 4.1): the message that
/// asks a recursive name server for the IPv4 addresses, type `A` and class
/// `IN`, of one name, and the reading of the reply to it.
pub struct Query {
    message: Vec<u8>,
}

impl Query {
    /// Writes the question for the IPv4 addresses of `name` under the
    /// identifier `id` with recursion desired; a trailing dot names the same
    /// name, and an empty label, a label beyond 63 bytes or a name beyond 255
    /// bytes on the wire answers `InvalidInput`.
    pub fn new(id: u16, name: &str) -> Result<Self> {
        let name = name.strip_suffix(DOT).unwrap_or(name);
        let mut message = Vec::with_capacity(HEADER + name.len() + TAIL);
        message.extend_from_slice(&id.to_be_bytes());
        message.extend_from_slice(&FLAGS);
        message.extend_from_slice(&COUNTS);
        for label in name.split(DOT) {
            match u8::try_from(label.len()) {
                Ok(len) if LABEL.contains(&len) => message.push(len),
                _ => bail!(InvalidInput, "domain name {name:?}"),
            }
            message.extend_from_slice(label.as_bytes());
        }
        message.push(ROOT);
        if message.len() - HEADER > NAME {
            bail!(InvalidInput, "domain name {name:?}");
        }
        message.extend_from_slice(&TYPE_CLASS);
        Ok(Self { message })
    }

    /// The message of the question, one UDP datagram.
    pub fn message(&self) -> &[u8] {
        &self.message
    }

    /// Reads the IPv4 addresses that `reply` answers for the question, in
    /// the order of its records, past the canonical names it names on the
    /// way. A reply that names the name absent, or that holds no address of
    /// it, answers `NotFound`; a reply of another identifier or question, a
    /// response code of a failure or a record past the end of the reply
    /// answers `InvalidData`.
    pub fn answers(&self, reply: &[u8]) -> Result<Vec<Ipv4Addr>> {
        let invalid = || error!(InvalidData, "reply of {} bytes", reply.len());
        let question = &self.message[HEADER..];
        let end = HEADER + question.len();
        let (Some(header), Some(echo)) =
            (reply.get(..HEADER), reply.get(HEADER..end))
        else {
            return Err(invalid());
        };
        if header[..IDENTIFIER] != self.message[..IDENTIFIER]
            || header[QR] & REPLY != REPLY
            || header[QUESTIONS..ANSWERS] != COUNTS[..ANSWERS - QUESTIONS]
            || !echo.eq_ignore_ascii_case(question)
        {
            return Err(invalid());
        }
        match header[CODE] & RESPONSE_CODE {
            NO_ERROR => {}
            NAME_ERROR => bail!(NotFound, "domain name absent"),
            _ => return Err(invalid()),
        }
        let count = [header[ANSWERS], header[ANSWERS + ONE]];
        let mut at = end;
        let mut addresses = Vec::new();
        for _ in u16::MIN..u16::from_be_bytes(count) {
            loop {
                let len = *reply.get(at).ok_or_else(invalid)?;
                at += ONE;
                match len {
                    ROOT => break,
                    len if len & POINTER == POINTER => {
                        at += ONE;
                        break;
                    }
                    len => at += usize::from(len),
                }
            }
            let fixed = reply.get(at..at + FIXED).ok_or_else(invalid)?;
            let size = [fixed[LENGTH], fixed[LENGTH + ONE]];
            let size = usize::from(u16::from_be_bytes(size));
            let start = at + FIXED;
            let data = reply.get(start..start + size).ok_or_else(invalid)?;
            if fixed[..TYPE_CLASS.len()] == TYPE_CLASS
                && let Ok(octets) = <[u8; ADDRESS]>::try_from(data)
            {
                addresses.push(Ipv4Addr::from(octets));
            }
            at = start + size;
        }
        if addresses.is_empty() {
            bail!(NotFound, "zero addresses in the reply");
        }
        Ok(addresses)
    }
}

#[cfg(test)]
mod cases {
    use alloc::vec::Vec;
    use core::net::Ipv4Addr;

    use wasm_direct_core::error::ErrorKind;

    use super::Query;

    /// A reply to the question of `query` with the flags `flags` and the
    /// records `records` of the count `count`, its question echoed in upper
    /// case.
    fn reply(
        query: &Query,
        flags: [u8; 2],
        count: u8,
        records: &[u8],
    ) -> Vec<u8> {
        let mut reply = query.message().to_vec();
        reply[2..4].copy_from_slice(&flags);
        reply[7] = count;
        reply[12..].make_ascii_uppercase();
        reply.extend_from_slice(records);
        reply
    }

    /// The message of a question takes the wire form of RFC 1035 with or
    /// without the trailing dot, and every name out of form answers
    /// `InvalidInput`.
    #[test]
    fn messages_of_names() {
        let query = Query::new(0x1234, "go.mobilex.kr").unwrap();
        let mut message = Vec::from([0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        message
            .extend_from_slice(b"\x02go\x07mobilex\x02kr\x00\x00\x01\x00\x01");
        assert_eq!(query.message(), message);
        let dotted = Query::new(0x1234, "go.mobilex.kr.").unwrap();
        assert_eq!(dotted.message(), message);
        let long = "a".repeat(64);
        let label = "a".repeat(63);
        let wide = [label.as_str(); 4].join(".");
        assert!(Query::new(0, &wide[..253]).is_ok());
        for name in ["", ".", "a..b", ".a", long.as_str(), wide.as_str()] {
            let fault = Query::new(0, name).err().unwrap();
            assert_eq!(*fault.kind(), ErrorKind::InvalidInput, "{name:?}");
        }
    }

    /// A reply answers its addresses past a canonical name and a record of
    /// another type, and every reply out of form, of another question or of
    /// a failure answers its kind.
    #[test]
    fn answers_of_replies() {
        let query = Query::new(0xbeef, "go.mobilex.kr").unwrap();
        let mut records = Vec::new();
        // The canonical name of the name, through a pointer to the question.
        records.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 7]);
        records.extend_from_slice(b"\x04edge\xc0\x0f");
        // An address of the canonical name, its owner a pointer to it.
        records.extend_from_slice(&[0xc0, 43, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        records.extend_from_slice(&[203, 0, 113, 7]);
        // A record of type AAAA beside it.
        records.extend_from_slice(&[0xc0, 43, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
        records.extend_from_slice(&[0; 16]);
        // A second address, its owner written out in labels.
        records.extend_from_slice(b"\x04edge\x07mobilex\x02kr\x00");
        records.extend_from_slice(&[
            0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 51, 100, 9,
        ]);
        let answered = reply(&query, [0x81, 0x80], 4, &records);
        let addresses = [
            Ipv4Addr::new(203, 0, 113, 7),
            Ipv4Addr::new(198, 51, 100, 9),
        ];
        assert_eq!(query.answers(&answered).unwrap(), addresses);

        let mut other = answered.clone();
        other[1] = 0xee;
        let mut asked = answered.clone();
        asked[2] = 0x01;
        let mut renamed = answered.clone();
        renamed[14] = b'X';
        let failed = reply(&query, [0x81, 0x82], 0, &[]);
        let cut = &answered[..answered.len() - 1];
        let past = reply(&query, [0x81, 0x80], 5, &records);
        let absent = reply(&query, [0x81, 0x83], 0, &[]);
        let empty = reply(&query, [0x81, 0x80], 0, &[]);
        let short = &answered[..11];
        let invalid = [
            &other[..],
            &asked[..],
            &renamed[..],
            &failed[..],
            cut,
            &past[..],
            short,
        ];
        for fault in invalid.map(|reply| query.answers(reply).err().unwrap()) {
            assert_eq!(*fault.kind(), ErrorKind::InvalidData);
        }
        for fault in
            [absent, empty].map(|reply| query.answers(&reply).err().unwrap())
        {
            assert_eq!(*fault.kind(), ErrorKind::NotFound);
        }
    }
}
