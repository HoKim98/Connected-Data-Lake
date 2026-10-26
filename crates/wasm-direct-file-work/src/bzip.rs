//! Bounded bzip2 decoding in the shared file-work bytecode.
use crate::consts::*;

// 교시: "동일한 바이트코드가 wasm32/64 으로 변환해 실행해야 한다."
#[repr(u8)]
#[derive(PartialEq)]
enum Phase {
    Header,
    Marker,
    BlockChecksum,
    Randomized,
    Origin,
    Map,
    MapBytes,
    Groups,
    SelectorCount,
    Selectors,
    LengthStart,
    Length,
    LengthChange,
    Symbols,
    Output,
    StreamChecksum,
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
            self.value = (self.value << BYTE_BITS) | usize::from(byte);
            self.count += BYTE_BITS;
        }
        self.count -= count;
        Some((self.value >> self.count) & ((1 << count) - 1))
    }
}

struct Tree {
    counts: [usize; BZIP_CODE_BITS + 1],
    symbols: [usize; BZIP_SYMBOLS],
}

impl Tree {
    fn build(&mut self, lengths: &[u8]) -> Option<()> {
        self.counts.fill(0);
        for &length in lengths {
            *self.counts.get_mut(usize::from(length))? += 1;
        }
        let mut available = 1;
        let mut offsets = [0; BZIP_CODE_BITS + 1];
        for length in 1..=BZIP_CODE_BITS {
            available *= 2;
            if self.counts[length] > available {
                return None;
            }
            available -= self.counts[length];
            if length < BZIP_CODE_BITS {
                offsets[length + 1] = offsets[length] + self.counts[length];
            }
        }
        for (symbol, &length) in lengths.iter().enumerate() {
            let length = usize::from(length);
            if length == 0 {
                return None;
            }
            self.symbols[offsets[length]] = symbol;
            offsets[length] += 1;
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
        while self.length <= BZIP_CODE_BITS {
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

// 교시: "해당 작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기"
// All block, selector and entropy state belongs to this one worker extent.
#[repr(C)]
struct State {
    phase: Phase,
    bits: Bits,
    index: usize,
    members: usize,
    marker: u64,
    expected: u32,
    combined: u32,
    crc: u32,
    limit: usize,
    origin: usize,
    randomized: bool,
    random_index: usize,
    random_left: usize,
    map: usize,
    used: usize,
    mtf: [u8; BZIP_BYTES],
    groups: usize,
    selector_count: usize,
    selector_mtf: [u8; BZIP_GROUPS],
    selectors: [u8; BZIP_SELECTORS],
    value: usize,
    group: usize,
    lengths: [u8; BZIP_SYMBOLS],
    trees: [Tree; BZIP_GROUPS],
    symbol: Symbol,
    selector: usize,
    remaining: usize,
    run: usize,
    weight: usize,
    size: usize,
    counts: [usize; BZIP_BYTES],
    block: [u32; BZIP_BLOCK],
    position: usize,
    emitted: usize,
    last: u8,
    repeated: usize,
    pending: usize,
}

pub(super) unsafe fn run(
    operation: usize,
    context: usize,
    input: &[u8],
    output: &mut [u8],
) -> usize {
    let pointer = context as *mut State;
    if operation == BZIP_START {
        assert!(size_of::<State>() <= CONTEXT_PART_BYTES);
        // SAFETY: the host supplies initialized memory. Reset metadata in
        // place; append writes every block entry before inverse reads it.
        // Inverse initializes the output cursor before entering Output.
        unsafe {
            pointer
                .cast::<u8>()
                .write_bytes(0, core::mem::offset_of!(State, block));
        }
        output[0] = 1;
        return 1;
    }
    let state = unsafe { &mut *pointer };
    if operation == BZIP_END {
        return usize::from(
            state.phase == Phase::Header
                && state.index == 0
                && state.members != 0,
        );
    }
    state.step(input, output).unwrap_or(0)
}

impl State {
    fn append(&mut self, byte: u8, count: usize) -> Option<()> {
        let end = self.size.checked_add(count)?;
        if end > self.limit {
            return None;
        }
        self.block[self.size..end].fill(u32::from(byte));
        self.counts[usize::from(byte)] += count;
        self.size = end;
        Some(())
    }

    fn inverse(&mut self) -> Option<()> {
        if self.origin >= self.size {
            return None;
        }
        let mut total = 0;
        for count in &mut self.counts {
            let size = *count;
            *count = total;
            total += size;
        }
        for index in 0..self.size {
            let byte = usize::from(self.block[index] as u8);
            self.block[self.counts[byte]] |= (index as u32) << BYTE_BITS;
            self.counts[byte] += 1;
        }
        self.position = (self.block[self.origin] >> BYTE_BITS) as usize;
        self.emitted = 0;
        self.repeated = 0;
        self.pending = 0;
        self.random_index = 0;
        self.random_left = 0;
        self.crc = u32::MAX;
        self.phase = Phase::Output;
        Some(())
    }

    fn emit(&mut self, byte: u8, output: &mut [u8], written: &mut usize) {
        output[*written] = byte;
        *written += 1;
        let index = ((self.crc >> BZIP_CRC_SHIFT) as u8) ^ byte;
        self.crc = (self.crc << BYTE_BITS) ^ BZIP_CRC[usize::from(index)];
    }

    fn step(&mut self, input: &[u8], output: &mut [u8]) -> Option<usize> {
        let mut read = 0;
        let mut written = DECODE_HEADER;
        while written < output.len() {
            match self.phase {
                Phase::Header => {
                    let Some(byte) =
                        self.bits.read(BYTE_BITS, input, &mut read)
                    else {
                        break;
                    };
                    if self.index < BZIP_HEADER.len() {
                        if byte != usize::from(BZIP_HEADER[self.index]) {
                            return None;
                        }
                        self.index += 1;
                    } else {
                        if !(BZIP_LEVEL_FIRST..=BZIP_LEVEL_LAST).contains(&byte)
                        {
                            return None;
                        }
                        self.limit =
                            (byte - usize::from(b'0')) * BZIP_BLOCK_UNIT;
                        self.index = 0;
                        self.combined = 0;
                        self.marker = 0;
                        self.phase = Phase::Marker;
                    }
                }
                Phase::Marker => {
                    let Some(byte) =
                        self.bits.read(BYTE_BITS, input, &mut read)
                    else {
                        break;
                    };
                    self.marker = (self.marker << BYTE_BITS) | byte as u64;
                    self.index += 1;
                    if self.index == BZIP_MARKER_BYTES {
                        self.index = 0;
                        self.expected = 0;
                        self.phase = if self.marker == BZIP_MARKER {
                            Phase::BlockChecksum
                        } else if self.marker == BZIP_END_MARKER {
                            Phase::StreamChecksum
                        } else {
                            return None;
                        };
                    }
                }
                Phase::BlockChecksum | Phase::StreamChecksum => {
                    let Some(byte) =
                        self.bits.read(BYTE_BITS, input, &mut read)
                    else {
                        break;
                    };
                    self.expected = (self.expected << BYTE_BITS) | byte as u32;
                    self.index += 1;
                    if self.index == size_of::<u32>() {
                        self.index = 0;
                        if self.phase == Phase::StreamChecksum {
                            if self.expected != self.combined {
                                return None;
                            }
                            self.members += 1;
                            self.bits = Bits { value: 0, count: 0 };
                            self.phase = Phase::Header;
                        } else {
                            self.phase = Phase::Randomized;
                        }
                    }
                }
                Phase::Randomized => {
                    let Some(bit) = self.bits.read(1, input, &mut read) else {
                        break;
                    };
                    self.randomized = bit != 0;
                    self.phase = Phase::Origin;
                }
                Phase::Origin => {
                    let Some(origin) =
                        self.bits.read(BZIP_ORIGIN_BITS, input, &mut read)
                    else {
                        break;
                    };
                    self.origin = origin;
                    self.phase = Phase::Map;
                }
                Phase::Map => {
                    let Some(map) =
                        self.bits.read(BZIP_MAP_BITS, input, &mut read)
                    else {
                        break;
                    };
                    self.map = map;
                    self.index = 0;
                    self.used = 0;
                    self.phase = Phase::MapBytes;
                }
                Phase::MapBytes => {
                    if self.index == BZIP_MAP_BITS {
                        if self.used == 0 {
                            return None;
                        }
                        self.phase = Phase::Groups;
                        continue;
                    }
                    if self.map & (1 << (BZIP_MAP_BITS - 1 - self.index)) != 0 {
                        let Some(map) =
                            self.bits.read(BZIP_MAP_BITS, input, &mut read)
                        else {
                            break;
                        };
                        for index in 0..BZIP_MAP_BITS {
                            if map & (1 << (BZIP_MAP_BITS - 1 - index)) != 0 {
                                self.mtf[self.used] =
                                    (self.index * BZIP_MAP_BITS + index) as u8;
                                self.used += 1;
                            }
                        }
                    }
                    self.index += 1;
                }
                Phase::Groups => {
                    let Some(groups) =
                        self.bits.read(BZIP_GROUP_BITS, input, &mut read)
                    else {
                        break;
                    };
                    if !(BZIP_GROUPS_MIN..=BZIP_GROUPS).contains(&groups) {
                        return None;
                    }
                    self.groups = groups;
                    self.phase = Phase::SelectorCount;
                }
                Phase::SelectorCount => {
                    let Some(count) =
                        self.bits.read(BZIP_SELECTOR_BITS, input, &mut read)
                    else {
                        break;
                    };
                    if count == 0 {
                        return None;
                    }
                    self.selector_count = count;
                    for index in 0..BZIP_GROUPS {
                        self.selector_mtf[index] = index as u8;
                    }
                    self.index = 0;
                    self.value = 0;
                    self.phase = Phase::Selectors;
                }
                Phase::Selectors => {
                    let Some(bit) = self.bits.read(1, input, &mut read) else {
                        break;
                    };
                    if bit != 0 {
                        self.value += 1;
                        if self.value >= self.groups {
                            return None;
                        }
                    } else {
                        let selected = self.selector_mtf[self.value];
                        for index in (1..=self.value).rev() {
                            self.selector_mtf[index] =
                                self.selector_mtf[index - 1];
                        }
                        self.selector_mtf[0] = selected;
                        if self.index < BZIP_SELECTORS {
                            self.selectors[self.index] = selected;
                        }
                        self.value = 0;
                        self.index += 1;
                        if self.index == self.selector_count {
                            self.selector_count =
                                self.selector_count.min(BZIP_SELECTORS);
                            self.group = 0;
                            self.phase = Phase::LengthStart;
                        }
                    }
                }
                Phase::LengthStart => {
                    let Some(length) =
                        self.bits.read(BZIP_LENGTH_BITS, input, &mut read)
                    else {
                        break;
                    };
                    self.value = length;
                    self.index = 0;
                    self.phase = Phase::Length;
                }
                Phase::Length => {
                    if !(1..=BZIP_CODE_BITS).contains(&self.value) {
                        return None;
                    }
                    let Some(bit) = self.bits.read(1, input, &mut read) else {
                        break;
                    };
                    if bit != 0 {
                        self.phase = Phase::LengthChange;
                    } else {
                        self.lengths[self.index] = self.value as u8;
                        self.index += 1;
                        if self.index == self.used + BZIP_EXTRA_SYMBOLS {
                            self.trees[self.group]
                                .build(&self.lengths[..self.index])?;
                            self.group += 1;
                            if self.group < self.groups {
                                self.phase = Phase::LengthStart;
                            } else {
                                self.symbol = Symbol::new();
                                self.selector = 0;
                                self.remaining = 0;
                                self.run = 0;
                                self.weight = 1;
                                self.size = 0;
                                self.counts.fill(0);
                                self.phase = Phase::Symbols;
                            }
                        }
                    }
                }
                Phase::LengthChange => {
                    let Some(bit) = self.bits.read(1, input, &mut read) else {
                        break;
                    };
                    self.value = if bit == 0 {
                        self.value + 1
                    } else {
                        self.value.checked_sub(1)?
                    };
                    self.phase = Phase::Length;
                }
                Phase::Symbols => {
                    if self.remaining == 0 {
                        if self.selector >= self.selector_count {
                            return None;
                        }
                        self.group = usize::from(self.selectors[self.selector]);
                        self.selector += 1;
                        self.remaining = BZIP_GROUP_SIZE;
                    }
                    let Some(symbol) = self.symbol.read(
                        &self.trees[self.group],
                        &mut self.bits,
                        input,
                        &mut read,
                    )?
                    else {
                        break;
                    };
                    self.remaining -= 1;
                    if symbol < BZIP_EXTRA_SYMBOLS {
                        self.run =
                            self.run.checked_add(self.weight << symbol)?;
                        self.weight =
                            self.weight.checked_mul(BZIP_EXTRA_SYMBOLS)?;
                        if self.run > self.limit - self.size {
                            return None;
                        }
                    } else {
                        if self.run != 0 {
                            self.append(self.mtf[0], self.run)?;
                            self.run = 0;
                            self.weight = 1;
                        }
                        if symbol == self.used + 1 {
                            self.inverse()?;
                        } else {
                            let index = symbol.checked_sub(1)?;
                            if index >= self.used {
                                return None;
                            }
                            let byte = self.mtf[index];
                            for index in (1..=index).rev() {
                                self.mtf[index] = self.mtf[index - 1];
                            }
                            self.mtf[0] = byte;
                            self.append(byte, 1)?;
                        }
                    }
                }
                Phase::Output => {
                    if self.pending != 0 {
                        self.emit(self.last, output, &mut written);
                        self.pending -= 1;
                        continue;
                    }
                    if self.emitted == self.size {
                        if self.repeated == BZIP_RUN {
                            return None;
                        }
                        // 교시: "동일한 바이트코드가 wasm32/64 으로 변환해
                        // 실행해야 한다." The two CRC words are complements.
                        if u64::from(self.crc) + u64::from(self.expected)
                            != u64::from(u32::MAX)
                        {
                            return None;
                        }
                        self.combined =
                            self.combined.rotate_left(1) ^ self.expected;
                        self.index = 0;
                        self.marker = 0;
                        self.phase = Phase::Marker;
                        continue;
                    }
                    if self.position >= self.size {
                        return None;
                    }
                    let value = self.block[self.position];
                    self.position = (value >> BYTE_BITS) as usize;
                    self.emitted += 1;
                    let mut byte = value as u8;
                    if self.randomized {
                        if self.random_left == 0 {
                            self.random_left =
                                usize::from(BZIP_RANDOM[self.random_index]);
                            self.random_index =
                                (self.random_index + 1) % BZIP_RANDOM.len();
                        }
                        self.random_left -= 1;
                        byte ^= u8::from(self.random_left == 1);
                    }
                    if self.repeated == BZIP_RUN {
                        self.pending = usize::from(byte);
                        self.repeated = 0;
                    } else {
                        self.repeated = if self.last == byte {
                            self.repeated + 1
                        } else {
                            1
                        };
                        self.last = byte;
                        self.emit(byte, output, &mut written);
                    }
                }
            }
        }
        output[..DECODE_HEADER].copy_from_slice(&(read as u32).to_le_bytes());
        Some(written)
    }
}
