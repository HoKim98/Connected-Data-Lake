//! Bounded DEFLATE state, independent of the controller or browser host.
use crate::consts::*;

// 교시: "동일한 바이트코드가 wasm32/64 으로 변환해 실행해야 한다."
#[derive(PartialEq)]
enum Phase {
    Block,
    StoredLength,
    StoredInverse,
    Stored,
    Counts,
    CodeLengths,
    Lengths,
    Repeat,
    Codes,
    LengthExtra,
    Distance,
    DistanceExtra,
    Copy,
    End,
}

pub(super) struct Progress {
    pub(super) bytes_consumed: usize,
    pub(super) bytes_written: usize,
    pub(super) end: bool,
}

struct Bits {
    value: usize,
    count: usize,
}

impl Bits {
    fn read(
        &mut self,
        count: usize,
        input: &[u8],
        offset: &mut usize,
    ) -> Option<usize> {
        while self.count < count {
            let byte = *input.get(*offset)?;
            *offset += 1;
            self.value |= usize::from(byte) << self.count;
            self.count += BYTE_BITS;
        }
        let value = self.value & ((1 << count) - 1);
        self.value >>= count;
        self.count -= count;
        Some(value)
    }
}

struct Tree {
    counts: [usize; CODE_BITS + 1],
    symbols: [usize; LITERAL_SYMBOLS],
}

impl Tree {
    fn new() -> Self {
        Self {
            counts: [0; CODE_BITS + 1],
            symbols: [0; LITERAL_SYMBOLS],
        }
    }

    fn build(&mut self, lengths: &[u8]) -> Option<()> {
        self.counts = [0; CODE_BITS + 1];
        for &length in lengths {
            *self.counts.get_mut(usize::from(length))? += 1;
        }
        let mut available = 1;
        let mut offsets = [0; CODE_BITS + 1];
        for length in 1..=CODE_BITS {
            available *= 2;
            if self.counts[length] > available {
                return None;
            }
            available -= self.counts[length];
            if length < CODE_BITS {
                offsets[length + 1] = offsets[length] + self.counts[length];
            }
        }
        for (symbol, &length) in lengths.iter().enumerate() {
            if length != 0 {
                let length = usize::from(length);
                self.symbols[offsets[length]] = symbol;
                offsets[length] += 1;
            }
        }
        Some(())
    }
}

struct Symbol {
    length: usize,
    code: usize,
    first: usize,
    index: usize,
}

impl Symbol {
    fn new() -> Self {
        Self {
            length: 1,
            code: 0,
            first: 0,
            index: 0,
        }
    }

    fn read(
        &mut self,
        tree: &Tree,
        bits: &mut Bits,
        input: &[u8],
        offset: &mut usize,
    ) -> Option<Option<usize>> {
        while self.length <= CODE_BITS {
            let Some(bit) = bits.read(1, input, offset) else {
                return Some(None);
            };
            self.code |= bit;
            let count = tree.counts[self.length];
            if self.code >= self.first && self.code - self.first < count {
                let symbol = tree.symbols[self.index + self.code - self.first];
                *self = Self::new();
                return Some(Some(symbol));
            }
            self.index += count;
            self.first = (self.first + count) << 1;
            self.code <<= 1;
            self.length += 1;
        }
        None
    }
}

// 교시: "각 task 는 VPN, 파일시스템 등 각각의 전문분야를 가지는 서브시스템"
pub(super) struct Inflater {
    phase: Phase,
    bits: Bits,
    symbol: Symbol,
    literal: Tree,
    distance: Tree,
    codes: Tree,
    lengths: [u8; LITERAL_SYMBOLS + DISTANCE_SYMBOLS],
    code_lengths: [u8; CODE_ORDER.len()],
    window: [u8; WINDOW64],
    enhanced: bool,
    position: usize,
    history: usize,
    final_block: bool,
    literals: usize,
    distances: usize,
    code_count: usize,
    index: usize,
    repeat: usize,
    value: u8,
    remaining: usize,
    extra: usize,
    back: usize,
}

impl Inflater {
    pub(super) fn new() -> Self {
        Self {
            phase: Phase::Block,
            bits: Bits { value: 0, count: 0 },
            symbol: Symbol::new(),
            literal: Tree::new(),
            distance: Tree::new(),
            codes: Tree::new(),
            lengths: [0; LITERAL_SYMBOLS + DISTANCE_SYMBOLS],
            code_lengths: [0; CODE_ORDER.len()],
            window: [0; WINDOW64],
            enhanced: false,
            position: 0,
            history: 0,
            final_block: false,
            literals: 0,
            distances: 0,
            code_count: 0,
            index: 0,
            repeat: 0,
            value: 0,
            remaining: 0,
            extra: 0,
            back: 0,
        }
    }

    // 교시: "동일한 바이트코드가 wasm32/64 으로 변환해 실행해야 한다."
    // Each ZIP entry selects its own DEFLATE dictionary and length coding.
    pub(super) fn reset(&mut self, enhanced: bool) {
        self.enhanced = enhanced;
        self.phase = Phase::Block;
        self.bits = Bits { value: 0, count: 0 };
        self.symbol = Symbol::new();
        self.position = 0;
        self.history = 0;
    }

    fn push(&mut self, byte: u8, output: &mut [u8], offset: &mut usize) {
        output[*offset] = byte;
        *offset += 1;
        self.window[self.position] = byte;
        self.position = (self.position + 1) & (WINDOW64 - 1);
        self.history = (self.history + 1).min(if self.enhanced {
            WINDOW64
        } else {
            WINDOW
        });
    }

    fn end_block(&mut self) {
        self.phase = if self.final_block {
            Phase::End
        } else {
            Phase::Block
        };
    }

    pub(super) fn run(
        &mut self,
        input: &[u8],
        output: &mut [u8],
    ) -> Option<Progress> {
        let mut read = 0;
        let mut written = 0;
        while written < output.len() {
            match self.phase {
                Phase::Block => {
                    let Some(value) =
                        self.bits.read(BLOCK_BITS, input, &mut read)
                    else {
                        break;
                    };
                    self.final_block = value & 1 != 0;
                    match value >> 1 {
                        0 => {
                            self.bits = Bits { value: 0, count: 0 };
                            self.phase = Phase::StoredLength;
                        }
                        1 => {
                            for symbol in 0..LITERAL_SYMBOLS {
                                self.lengths[symbol] =
                                    if symbol < FIXED_SHORT_END {
                                        BYTE_BITS as u8
                                    } else if symbol < FIXED_LITERAL_END {
                                        (BYTE_BITS + 1) as u8
                                    } else if symbol < FIXED_LENGTH_END {
                                        (BYTE_BITS - 1) as u8
                                    } else {
                                        BYTE_BITS as u8
                                    };
                            }
                            self.literal
                                .build(&self.lengths[..LITERAL_SYMBOLS])?;
                            self.distance.build(
                                &[FIXED_DISTANCE_BITS as u8; DISTANCE_SYMBOLS],
                            )?;
                            self.phase = Phase::Codes;
                        }
                        2 => self.phase = Phase::Counts,
                        _ => return None,
                    }
                }
                Phase::StoredLength => {
                    let Some(value) =
                        self.bits.read(STORED_BITS, input, &mut read)
                    else {
                        break;
                    };
                    self.remaining = value;
                    self.phase = Phase::StoredInverse;
                }
                Phase::StoredInverse => {
                    let Some(value) =
                        self.bits.read(STORED_BITS, input, &mut read)
                    else {
                        break;
                    };
                    if value ^ self.remaining != usize::from(u16::MAX) {
                        return None;
                    }
                    self.phase = Phase::Stored;
                }
                Phase::Stored => {
                    if self.remaining == 0 {
                        self.end_block();
                        continue;
                    }
                    let Some(value) =
                        self.bits.read(BYTE_BITS, input, &mut read)
                    else {
                        break;
                    };
                    self.push(value as u8, output, &mut written);
                    self.remaining -= 1;
                }
                Phase::Counts => {
                    let Some(value) =
                        self.bits.read(DYNAMIC_HEADER_BITS, input, &mut read)
                    else {
                        break;
                    };
                    self.literals =
                        DYNAMIC_LITERAL_BASE + (value & (DISTANCE_SYMBOLS - 1));
                    self.distances = DYNAMIC_DISTANCE_BASE
                        + ((value >> FIXED_DISTANCE_BITS)
                            & (DISTANCE_SYMBOLS - 1));
                    self.code_count = DYNAMIC_CODE_BASE
                        + (value >> (2 * FIXED_DISTANCE_BITS));
                    if self.literals > DYNAMIC_LITERAL_BASE + LENGTH_BASE.len()
                    {
                        return None;
                    }
                    self.code_lengths = [0; CODE_ORDER.len()];
                    self.index = 0;
                    self.phase = Phase::CodeLengths;
                }
                Phase::CodeLengths => {
                    if self.index == self.code_count {
                        self.codes.build(&self.code_lengths)?;
                        self.index = 0;
                        self.phase = Phase::Lengths;
                        continue;
                    }
                    let Some(value) =
                        self.bits.read(CODE_LENGTH_BITS, input, &mut read)
                    else {
                        break;
                    };
                    self.code_lengths[CODE_ORDER[self.index]] = value as u8;
                    self.index += 1;
                }
                Phase::Lengths => {
                    if self.index == self.literals + self.distances {
                        if self.lengths[END_SYMBOL] == 0 {
                            return None;
                        }
                        self.literal.build(&self.lengths[..self.literals])?;
                        self.distance
                            .build(&self.lengths[self.literals..self.index])?;
                        self.phase = Phase::Codes;
                        continue;
                    }
                    let Some(value) = self.symbol.read(
                        &self.codes,
                        &mut self.bits,
                        input,
                        &mut read,
                    )?
                    else {
                        break;
                    };
                    if value <= CODE_BITS {
                        self.lengths[self.index] = value as u8;
                        self.index += 1;
                    } else {
                        self.repeat = value - CODE_BITS - 1;
                        self.value = if self.repeat == 0 {
                            *self.lengths.get(self.index.checked_sub(1)?)?
                        } else {
                            0
                        };
                        self.phase = Phase::Repeat;
                    }
                }
                Phase::Repeat => {
                    let Some(value) = self.bits.read(
                        REPEAT_BITS[self.repeat],
                        input,
                        &mut read,
                    ) else {
                        break;
                    };
                    let count = REPEAT_BASE[self.repeat] + value;
                    if count > self.literals + self.distances - self.index {
                        return None;
                    }
                    for _ in 0..count {
                        self.lengths[self.index] = self.value;
                        self.index += 1;
                    }
                    self.phase = Phase::Lengths;
                }
                Phase::Codes => {
                    let Some(value) = self.symbol.read(
                        &self.literal,
                        &mut self.bits,
                        input,
                        &mut read,
                    )?
                    else {
                        break;
                    };
                    if value < END_SYMBOL {
                        self.push(value as u8, output, &mut written);
                    } else if value == END_SYMBOL {
                        self.end_block();
                    } else {
                        let code = value - DYNAMIC_LITERAL_BASE;
                        self.remaining = *LENGTH_BASE.get(code)?;
                        self.extra = LENGTH_BITS[code];
                        if self.enhanced && code == LENGTH_BASE.len() - 1 {
                            self.remaining = MATCH_MIN;
                            self.extra = LENGTH64_BITS;
                        }
                        self.phase = Phase::LengthExtra;
                    }
                }
                Phase::LengthExtra => {
                    let Some(value) =
                        self.bits.read(self.extra, input, &mut read)
                    else {
                        break;
                    };
                    self.remaining += value;
                    self.phase = Phase::Distance;
                }
                Phase::Distance => {
                    let Some(code) = self.symbol.read(
                        &self.distance,
                        &mut self.bits,
                        input,
                        &mut read,
                    )?
                    else {
                        break;
                    };
                    if self.enhanced && code >= DISTANCE_BASE.len() {
                        self.back =
                            *DISTANCE64_BASE.get(code - DISTANCE_BASE.len())?;
                        self.extra = DISTANCE64_BITS;
                    } else {
                        self.back = *DISTANCE_BASE.get(code)?;
                        self.extra = DISTANCE_BITS[code];
                    }
                    self.phase = Phase::DistanceExtra;
                }
                Phase::DistanceExtra => {
                    let Some(value) =
                        self.bits.read(self.extra, input, &mut read)
                    else {
                        break;
                    };
                    self.back += value;
                    if self.back > self.history {
                        return None;
                    }
                    self.phase = Phase::Copy;
                }
                Phase::Copy => {
                    if self.remaining == 0 {
                        self.phase = Phase::Codes;
                        continue;
                    }
                    let byte = self.window[(self.position + WINDOW64
                        - self.back)
                        & (WINDOW64 - 1)];
                    self.push(byte, output, &mut written);
                    self.remaining -= 1;
                }
                Phase::End => break,
            }
        }
        Some(Progress {
            bytes_consumed: read,
            bytes_written: written,
            end: self.phase == Phase::End,
        })
    }
}
