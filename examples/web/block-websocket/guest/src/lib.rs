//! Guest application protocol. Storage is supplied by the Rust runner.
use std::io::{self, Read, Seek, SeekFrom, Write};
pub const BLOCK: usize = 4096;
pub const HEADER: usize = 24;
pub const MAX_MESSAGE: usize = HEADER + 16 * BLOCK;
pub trait Storage: Read + Write + Seek {
    fn flush_blocks(&mut self) -> io::Result<()>;
}
impl Storage for std::fs::File {
    fn flush_blocks(&mut self) -> io::Result<()> {
        self.sync_all()
    }
}
pub fn execute(
    bytes: &[u8],
    capacity: u64,
    disk: &mut impl Storage,
) -> io::Result<Vec<u8>> {
    if bytes.len() < HEADER || &bytes[..5] != b"CDLB\x01" {
        return Err(io::Error::other("bad magic/version or short header"));
    }
    let op = bytes[5];
    let count = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
    let lba = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
    let mut reply = bytes[..HEADER].to_vec();
    let valid = bytes[6..8] == [0, 0]
        && match op {
            0 | 3 => count == 0 && lba == 0 && bytes.len() == HEADER,
            1 | 2 => {
                count > 0
                    && count <= 16
                    && lba
                        .checked_add(u64::from(count))
                        .is_some_and(|end| end <= capacity)
                    && bytes.len()
                        == HEADER
                            + if op == 2 { count as usize * BLOCK } else { 0 }
            }
            _ => false,
        };
    if !valid {
        reply[6..8].copy_from_slice(&1u16.to_le_bytes());
        return Ok(reply);
    }
    let action = (|| -> io::Result<()> {
        match op {
            0 => reply.extend_from_slice(&capacity.to_le_bytes()),
            3 => disk.flush_blocks()?,
            1 => {
                disk.seek(SeekFrom::Start(lba * BLOCK as u64))?;
                reply.resize(HEADER + count as usize * BLOCK, 0);
                disk.read_exact(&mut reply[HEADER..])?;
            }
            2 => {
                disk.seek(SeekFrom::Start(lba * BLOCK as u64))?;
                disk.write_all(&bytes[HEADER..])?;
            }
            _ => unreachable!(),
        }
        Ok(())
    })();
    if action.is_err() {
        reply.truncate(HEADER);
        reply[6..8].copy_from_slice(&1u16.to_le_bytes());
    }
    Ok(reply)
}
#[cfg(test)]
mod tests {
    use super::*;
    struct Memory(io::Cursor<Vec<u8>>);
    impl Read for Memory {
        fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
            self.0.read(b)
        }
    }
    impl Write for Memory {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            self.0.write(b)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl Seek for Memory {
        fn seek(&mut self, p: SeekFrom) -> io::Result<u64> {
            self.0.seek(p)
        }
    }
    impl Storage for Memory {
        fn flush_blocks(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    fn packet(op: u8, lba: u64, count: u32, data: &[u8]) -> Vec<u8> {
        let mut b = vec![0; HEADER];
        b[..5].copy_from_slice(b"CDLB\x01");
        b[5] = op;
        b[12..16].copy_from_slice(&count.to_le_bytes());
        b[16..24].copy_from_slice(&lba.to_le_bytes());
        b.extend(data);
        b
    }
    #[test]
    fn roundtrip_and_rejected_writes_preserve_data() {
        let mut disk = Memory(io::Cursor::new(vec![0; 32 * BLOCK]));
        let data = vec![211; 16 * BLOCK];
        assert_eq!(
            execute(&packet(2, 16, 16, &data), 32, &mut disk).unwrap()[6],
            0
        );
        assert_eq!(
            execute(&packet(3, 0, 0, &[]), 32, &mut disk).unwrap()[6],
            0
        );
        assert_eq!(
            &execute(&packet(1, 16, 16, &[]), 32, &mut disk).unwrap()[HEADER..],
            &data
        );
        let before = disk.0.get_ref().clone();
        for b in [
            packet(2, u64::MAX, 1, &vec![0; BLOCK]),
            packet(2, 31, 2, &vec![0; BLOCK * 2]),
            packet(2, 0, 1, &[1]),
            packet(99, 0, 0, &[]),
        ] {
            assert_eq!(execute(&b, 32, &mut disk).unwrap()[6], 1);
            assert_eq!(disk.0.get_ref(), &before);
        }
    }
}
