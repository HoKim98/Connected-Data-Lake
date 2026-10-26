//! A gzip stream owned by one file worker, including concatenated members.
use crate::{consts::*, inflate::Inflater};

// 교시: "파일시스템의 경우 파일 관리, 디렉토리 업로드, 압축 등이
// 가능해야 하며" "동일한 바이트코드가 wasm32/64 으로 변환해 실행해야 한다."
#[derive(PartialEq)]
enum Phase {
    Header,
    ExtraLength,
    Extra,
    Name,
    Comment,
    HeaderCrc,
    Data,
    Trailer,
}

struct Decoder {
    inflate: Inflater,
    phase: Phase,
    header: [u8; GZIP_HEADER.len()],
    count: usize,
    remaining: usize,
    flags: u8,
    header_crc: u32,
    crc: u32,
    size: u32,
    members: usize,
}

// 교시: "해당 작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기"
pub(super) unsafe fn run(
    operation: usize,
    context: usize,
    input: &[u8],
    output: &mut [u8],
) -> usize {
    // SAFETY: the caller owns CONTEXT_BYTES at this aligned linear address.
    let pointer = context as *mut Decoder;
    if operation == DECODE_START {
        assert!(size_of::<Decoder>() <= CONTEXT_BYTES);
        unsafe { pointer.write(Decoder::new()) };
        output[0] = 1;
        return 1;
    }
    let state = unsafe { &mut *pointer };
    if operation == DECODE_END {
        return usize::from(
            state.phase == Phase::Header
                && state.count == 0
                && state.members != 0,
        );
    }
    if operation != DECODE {
        return 0;
    }
    match state.step(input, &mut output[DECODE_HEADER..]) {
        Some((consumed, written)) => {
            output[..DECODE_HEADER]
                .copy_from_slice(&(consumed as u32).to_le_bytes());
            DECODE_HEADER + written
        }
        None => 0,
    }
}

impl Decoder {
    fn new() -> Self {
        Self {
            inflate: Inflater::new(),
            phase: Phase::Header,
            header: [0; GZIP_HEADER.len()],
            count: 0,
            remaining: 0,
            flags: 0,
            header_crc: u32::MAX,
            crc: u32::MAX,
            size: 0,
            members: 0,
        }
    }

    fn next(&mut self) {
        self.count = 0;
        self.phase = if self.flags & FLAG_EXTRA != 0 {
            self.flags &= !FLAG_EXTRA;
            Phase::ExtraLength
        } else if self.flags & FLAG_NAME != 0 {
            self.flags &= !FLAG_NAME;
            Phase::Name
        } else if self.flags & FLAG_COMMENT != 0 {
            self.flags &= !FLAG_COMMENT;
            Phase::Comment
        } else if self.flags & FLAG_HEADER_CRC != 0 {
            self.flags &= !FLAG_HEADER_CRC;
            Phase::HeaderCrc
        } else {
            Phase::Data
        };
    }

    fn step(
        &mut self,
        input: &[u8],
        output: &mut [u8],
    ) -> Option<(usize, usize)> {
        let mut consumed = 0;
        let mut written = 0;
        while written < output.len() {
            if self.phase == Phase::Data {
                let result = self
                    .inflate
                    .run(&input[consumed..], &mut output[written..])?;
                for byte in &output[written..written + result.bytes_written] {
                    self.crc = crc(self.crc, *byte);
                }
                self.size = self.size.wrapping_add(result.bytes_written as u32);
                consumed += result.bytes_consumed;
                written += result.bytes_written;
                if result.end {
                    self.phase = Phase::Trailer;
                    self.count = 0;
                } else if result.bytes_consumed == 0
                    && result.bytes_written == 0
                {
                    break;
                }
                continue;
            }
            if consumed == input.len() {
                break;
            }
            let byte = input[consumed];
            consumed += 1;
            if !matches!(self.phase, Phase::HeaderCrc | Phase::Trailer) {
                self.header_crc = crc(self.header_crc, byte);
            }
            match self.phase {
                Phase::Header => {
                    self.header[self.count] = byte;
                    self.count += 1;
                    if self.count == GZIP_HEADER.len() {
                        if self.header[..3] != GZIP_HEADER[..3]
                            || self.header[3] & FLAG_RESERVED != 0
                        {
                            return None;
                        }
                        self.flags = self.header[3];
                        self.next();
                    }
                }
                Phase::ExtraLength => {
                    self.header[self.count] = byte;
                    self.count += 1;
                    if self.count == size_of::<u16>() {
                        self.remaining = usize::from(u16::from_le_bytes([
                            self.header[0],
                            self.header[1],
                        ]));
                        self.phase = Phase::Extra;
                        if self.remaining == 0 {
                            self.next();
                        }
                    }
                }
                Phase::Extra => {
                    self.remaining -= 1;
                    if self.remaining == 0 {
                        self.next();
                    }
                }
                Phase::Name | Phase::Comment => {
                    if byte == 0 {
                        self.next();
                    }
                }
                Phase::HeaderCrc => {
                    self.header[self.count] = byte;
                    self.count += 1;
                    if self.count == size_of::<u16>() {
                        if u16::from_le_bytes([self.header[0], self.header[1]])
                            != (!self.header_crc) as u16
                        {
                            return None;
                        }
                        self.next();
                    }
                }
                Phase::Trailer => {
                    self.header[self.count] = byte;
                    self.count += 1;
                    if self.count == GZIP_TRAILER {
                        let checksum = u32::from_le_bytes(
                            self.header[..size_of::<u32>()].try_into().ok()?,
                        );
                        let size = u32::from_le_bytes(
                            self.header[size_of::<u32>()..GZIP_TRAILER]
                                .try_into()
                                .ok()?,
                        );
                        if checksum != !self.crc || size != self.size {
                            return None;
                        }
                        self.members += 1;
                        self.inflate.reset(false);
                        self.phase = Phase::Header;
                        self.count = 0;
                        self.header_crc = u32::MAX;
                        self.crc = u32::MAX;
                        self.size = 0;
                    }
                }
                Phase::Data => unreachable!(),
            }
        }
        Some((consumed, written))
    }
}

pub(super) fn crc(mut value: u32, byte: u8) -> u32 {
    value ^= u32::from(byte);
    for _ in 0..BYTE_BITS {
        value = (value >> 1) ^ (CRC_POLYNOMIAL & 0_u32.wrapping_sub(value & 1));
    }
    value
}
