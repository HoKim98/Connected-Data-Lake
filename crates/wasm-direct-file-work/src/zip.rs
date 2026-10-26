//! ZIP directory, compressed entries and PAX output in shared bytecode.
use lzma_rust2::{Action, LzmaStream, Status};

use crate::{bzip, consts::*, decode::crc, inflate::Inflater, xz, zstd};

// 교시: "동일한 바이트코드가 wasm32/64 으로 변환해 실행해야 한다."
// Directory records supply sizes even when local headers use descriptors.
enum Phase {
    Tail,
    Locator,
    LargeEnd,
    Next,
    Central,
    Name,
    Extra,
    Local,
    LzmaProperties,
    Pax,
    PaxBody,
    Header,
    DataNext,
    Data,
    FileEnd,
    End,
    Done,
}

struct Zip {
    phase: Phase,
    file_size: u64,
    read_offset: u64,
    target: usize,
    filled: usize,
    pending: usize,
    buffer: [u8; ZIP_TAIL],
    name: [u8; ZIP_NAME],
    name_size: usize,
    name_crc: u32,
    name_bytes: usize,
    extra_bytes: usize,
    central: u64,
    central_end: u64,
    entries: u64,
    local: u64,
    flags: u16,
    method: u16,
    checksum: u32,
    compressed: u64,
    size: u64,
    modified: u64,
    directory: bool,
    data_offset: u64,
    remaining: u64,
    consumed: usize,
    written: u64,
    crc: u32,
    inflate: Inflater,
    decode_context: usize,
    emitted: usize,
}

pub(super) unsafe fn run(
    operation: usize,
    context: usize,
    input: &[u8],
    output: &mut [u8],
) -> usize {
    let pointer = context as *mut Zip;
    if operation == ZIP_START {
        let Some(size) = number64(input, 0) else {
            return 0;
        };
        if size < ZIP_END_BYTES as u64 {
            return 0;
        }
        assert!(size_of::<Zip>() <= CONTEXT_PART_BYTES);
        // SAFETY: one worker owns the aligned context until this archive ends.
        unsafe { pointer.write(Zip::new(size, context + CONTEXT_PART_BYTES)) };
        unsafe { &mut *pointer }.step(&[], output).unwrap_or(0)
    } else {
        unsafe { &mut *pointer }.step(input, output).unwrap_or(0)
    }
}

impl Zip {
    fn new(size: u64, decode_context: usize) -> Self {
        let tail = size.min(ZIP_TAIL as u64) as usize;
        Self {
            phase: Phase::Tail,
            file_size: size,
            read_offset: size - tail as u64,
            target: tail,
            filled: 0,
            pending: 0,
            buffer: [0; ZIP_TAIL],
            name: [0; ZIP_NAME],
            name_size: 0,
            name_crc: 0,
            name_bytes: 0,
            extra_bytes: 0,
            central: 0,
            central_end: 0,
            entries: 0,
            local: 0,
            flags: 0,
            method: 0,
            checksum: 0,
            compressed: 0,
            size: 0,
            modified: 0,
            directory: false,
            data_offset: 0,
            remaining: 0,
            consumed: 0,
            written: 0,
            crc: u32::MAX,
            inflate: Inflater::new(),
            decode_context,
            emitted: 0,
        }
    }

    fn read(&mut self, phase: Phase, offset: u64, length: usize) -> Option<()> {
        if offset.checked_add(length as u64)? > self.file_size
            || length > self.buffer.len()
        {
            return None;
        }
        self.phase = phase;
        self.read_offset = offset;
        self.target = length;
        self.filled = 0;
        self.pending = 0;
        Some(())
    }

    fn filename(&mut self, bytes: &[u8], utf8: bool) -> Option<()> {
        self.name_size = 0;
        if utf8 {
            core::str::from_utf8(bytes).ok()?;
        }
        for &byte in bytes {
            if byte == 0 {
                return None;
            }
            if utf8 || byte < ASCII_LIMIT {
                self.name[self.name_size] =
                    if byte == b'\\' { b'/' } else { byte };
                self.name_size += 1;
            } else {
                let mut encoded = [0; UTF8_BYTES];
                let character = char::from_u32(
                    ZIP_CP437[usize::from(byte) - usize::from(ASCII_LIMIT)],
                )?;
                let encoded = character.encode_utf8(&mut encoded).as_bytes();
                self.name[self.name_size..self.name_size + encoded.len()]
                    .copy_from_slice(encoded);
                self.name_size += encoded.len();
            }
        }
        if self.name_size == 0 {
            return None;
        }
        self.directory |= self.name[self.name_size - 1] == b'/';
        Some(())
    }

    fn pax(&mut self) -> Option<()> {
        let digits = record_digits(self.name_size + b" path=\n".len());
        let prefix = digits + b" path=".len();
        for index in (0..self.name_size).rev() {
            self.name[prefix + index] = self.name[index];
        }
        let length = prefix + self.name_size + 1;
        decimal(length as u64, &mut self.name[..digits]);
        self.name[digits..prefix].copy_from_slice(b" path=");
        self.name[length - 1] = b'\n';
        self.name_size = length;
        self.pax_number(b"size", self.size)?;
        self.pax_number(b"mtime", self.modified)?;
        self.emitted = 0;
        Some(())
    }

    fn pax_number(&mut self, key: &[u8], value: u64) -> Option<()> {
        let mut number = [0; DECIMAL_BYTES];
        let count = decimal(value, &mut number);
        let digits = record_digits(key.len() + count + b" =\n".len());
        let length = digits + key.len() + count + b" =\n".len();
        let record =
            self.name.get_mut(self.name_size..self.name_size + length)?;
        decimal(length as u64, &mut record[..digits]);
        record[digits] = b' ';
        let next = digits + 1 + key.len();
        record[digits + 1..next].copy_from_slice(key);
        record[next] = b'=';
        record[next + 1..next + 1 + count].copy_from_slice(&number[..count]);
        record[length - 1] = b'\n';
        self.name_size += length;
        Some(())
    }

    fn step(&mut self, input: &[u8], output: &mut [u8]) -> Option<usize> {
        if self.pending != 0 {
            if input.len() != self.pending {
                return None;
            }
            self.buffer[self.filled..self.filled + input.len()]
                .copy_from_slice(input);
            self.filled += input.len();
            self.pending = 0;
        } else if !input.is_empty() {
            return None;
        }
        loop {
            if self.filled < self.target {
                self.pending = (self.target - self.filled).min(ZIP_CHUNK);
                return Some(response(
                    output,
                    ZIP_READ,
                    self.read_offset + self.filled as u64,
                    self.pending,
                ));
            }
            match self.phase {
                Phase::Tail => {
                    let mut end = None;
                    for index in (0..=self.filled - ZIP_END_BYTES).rev() {
                        if number32(&self.buffer, index)? == ZIP_END_SIGNATURE
                            && index
                                + ZIP_END_BYTES
                                + usize::from(number16(
                                    &self.buffer,
                                    index + ZIP_END_COMMENT,
                                )?)
                                == self.filled
                        {
                            end = Some(index);
                            break;
                        }
                    }
                    let index = end?;
                    let header = &self.buffer[index..index + ZIP_END_BYTES];
                    if number16(header, ZIP_END_DISK)? != 0
                        || number16(header, ZIP_END_CENTRAL_DISK)? != 0
                    {
                        return None;
                    }
                    self.entries =
                        u64::from(number16(header, ZIP_END_ENTRIES)?);
                    self.central =
                        u64::from(number32(header, ZIP_END_CENTRAL_OFFSET)?);
                    let size =
                        u64::from(number32(header, ZIP_END_CENTRAL_SIZE)?);
                    if self.entries == u64::from(u16::MAX)
                        || self.central == ZIP_SENTINEL
                        || size == ZIP_SENTINEL
                    {
                        let offset = self
                            .read_offset
                            .checked_add(index as u64)?
                            .checked_sub(ZIP_LOCATOR_BYTES as u64)?;
                        self.read(Phase::Locator, offset, ZIP_LOCATOR_BYTES)?;
                    } else {
                        if u64::from(number16(header, ZIP_END_DISK_ENTRIES)?)
                            != self.entries
                        {
                            return None;
                        }
                        self.central_end = self.central.checked_add(size)?;
                        if self.central_end > self.read_offset + index as u64 {
                            return None;
                        }
                        self.phase = Phase::Next;
                    }
                }
                Phase::Locator => {
                    if number32(&self.buffer, 0)? != ZIP_LOCATOR_SIGNATURE
                        || number32(&self.buffer, ZIP_LOCATOR_DISK)? != 0
                        || number32(&self.buffer, ZIP_LOCATOR_DISKS)? != 1
                    {
                        return None;
                    }
                    let offset = number64(&self.buffer, ZIP_LOCATOR_OFFSET)?;
                    self.read(Phase::LargeEnd, offset, ZIP_LARGE_END_BYTES)?;
                }
                Phase::LargeEnd => {
                    if number32(&self.buffer, 0)? != ZIP_LARGE_END_SIGNATURE
                        || number32(&self.buffer, ZIP_LARGE_END_DISK)? != 0
                        || number32(&self.buffer, ZIP_LARGE_END_CENTRAL_DISK)?
                            != 0
                    {
                        return None;
                    }
                    self.entries =
                        number64(&self.buffer, ZIP_LARGE_END_ENTRIES)?;
                    if number64(&self.buffer, ZIP_LARGE_END_DISK_ENTRIES)?
                        != self.entries
                    {
                        return None;
                    }
                    self.central =
                        number64(&self.buffer, ZIP_LARGE_END_CENTRAL_OFFSET)?;
                    self.central_end = self.central.checked_add(number64(
                        &self.buffer,
                        ZIP_LARGE_END_CENTRAL_SIZE,
                    )?)?;
                    if self.central_end > self.read_offset {
                        return None;
                    }
                    self.phase = Phase::Next;
                }
                Phase::Next => {
                    if self.entries == 0 {
                        self.phase = Phase::End;
                        continue;
                    }
                    if self.central.checked_add(ZIP_CENTRAL_BYTES as u64)?
                        > self.central_end
                    {
                        return None;
                    }
                    self.read(Phase::Central, self.central, ZIP_CENTRAL_BYTES)?;
                }
                Phase::Central => {
                    if number32(&self.buffer, 0)? != ZIP_CENTRAL_SIGNATURE
                        || number16(&self.buffer, ZIP_CENTRAL_DISK)? != 0
                    {
                        return None;
                    }
                    self.flags = number16(&self.buffer, ZIP_CENTRAL_FLAGS)?;
                    self.method = number16(&self.buffer, ZIP_CENTRAL_METHOD)?;
                    if self.flags & ZIP_ENCRYPTED != 0
                        || !matches!(
                            self.method,
                            0 | ZIP_DEFLATE
                                | ZIP_DEFLATE64
                                | ZIP_BZIP
                                | ZIP_LZMA
                                | ZIP_ZSTD_LEGACY
                                | ZIP_ZSTD
                                | ZIP_XZ
                        )
                    {
                        return None;
                    }
                    self.modified = timestamp(
                        number16(&self.buffer, ZIP_CENTRAL_DATE)?,
                        number16(&self.buffer, ZIP_CENTRAL_TIME)?,
                    )?;
                    self.checksum = number32(&self.buffer, ZIP_CENTRAL_CRC)?;
                    self.compressed = u64::from(number32(
                        &self.buffer,
                        ZIP_CENTRAL_COMPRESSED,
                    )?);
                    self.size =
                        u64::from(number32(&self.buffer, ZIP_CENTRAL_SIZE)?);
                    self.name_bytes =
                        usize::from(number16(&self.buffer, ZIP_CENTRAL_NAME)?);
                    self.extra_bytes =
                        usize::from(number16(&self.buffer, ZIP_CENTRAL_EXTRA)?);
                    let comment = usize::from(number16(
                        &self.buffer,
                        ZIP_CENTRAL_COMMENT,
                    )?);
                    self.directory =
                        number32(&self.buffer, ZIP_CENTRAL_ATTRIBUTES)?
                            & ZIP_DIRECTORY
                            != 0;
                    self.local =
                        u64::from(number32(&self.buffer, ZIP_CENTRAL_LOCAL)?);
                    let name_offset =
                        self.central.checked_add(ZIP_CENTRAL_BYTES as u64)?;
                    self.central = name_offset.checked_add(
                        (self.name_bytes + self.extra_bytes + comment) as u64,
                    )?;
                    if self.central > self.central_end {
                        return None;
                    }
                    self.entries -= 1;
                    self.read(Phase::Name, name_offset, self.name_bytes)?;
                }
                Phase::Name => {
                    let mut name = [0; ZIP_NAME_BYTES];
                    name[..self.filled]
                        .copy_from_slice(&self.buffer[..self.filled]);
                    self.name_crc = !name[..self.filled]
                        .iter()
                        .fold(u32::MAX, |value, byte| crc(value, *byte));
                    self.filename(
                        &name[..self.filled],
                        self.flags & ZIP_UTF8 != 0,
                    )?;
                    self.read(
                        Phase::Extra,
                        self.read_offset + self.filled as u64,
                        self.extra_bytes,
                    )?;
                }
                Phase::Extra => {
                    let mut index = 0;
                    while index + ZIP_EXTRA_HEADER <= self.filled {
                        let kind = number16(&self.buffer, index)?;
                        let size = usize::from(number16(
                            &self.buffer,
                            index + size_of::<u16>(),
                        )?);
                        index += ZIP_EXTRA_HEADER;
                        let extra =
                            self.buffer.get(index..index.checked_add(size)?)?;
                        if index + size > self.filled {
                            return None;
                        }
                        if kind == ZIP_LARGE_EXTRA {
                            let mut offset = 0;
                            for value in [
                                &mut self.size,
                                &mut self.compressed,
                                &mut self.local,
                            ] {
                                if *value == ZIP_SENTINEL {
                                    *value = number64(extra, offset)?;
                                    offset += size_of::<u64>();
                                }
                            }
                        } else if kind == ZIP_UNICODE_EXTRA
                            && extra.len() >= ZIP_EXTRA_PREFIX
                            && extra[0] == 1
                            && number32(extra, 1)? == self.name_crc
                        {
                            let mut name = [0; ZIP_NAME_BYTES];
                            name[..size - ZIP_EXTRA_PREFIX]
                                .copy_from_slice(&extra[ZIP_EXTRA_PREFIX..]);
                            self.filename(
                                &name[..size - ZIP_EXTRA_PREFIX],
                                true,
                            )?;
                        } else if kind == ZIP_TIME_EXTRA
                            && extra.len() >= ZIP_EXTRA_PREFIX
                            && extra[0] & 1 != 0
                        {
                            self.modified = u64::from(number32(extra, 1)?);
                        }
                        index += size;
                    }
                    if index != self.filled || self.directory && self.size != 0
                    {
                        return None;
                    }
                    self.pax()?;
                    self.read(Phase::Local, self.local, ZIP_LOCAL_BYTES)?;
                }
                Phase::Local => {
                    if number32(&self.buffer, 0)? != ZIP_LOCAL_SIGNATURE
                        || number16(&self.buffer, ZIP_LOCAL_METHOD)?
                            != self.method
                        || number16(&self.buffer, ZIP_LOCAL_FLAGS)?
                            & ZIP_ENCRYPTED
                            != 0
                    {
                        return None;
                    }
                    self.data_offset = self.local.checked_add(
                        (ZIP_LOCAL_BYTES
                            + usize::from(number16(
                                &self.buffer,
                                ZIP_LOCAL_NAME,
                            )?)
                            + usize::from(number16(
                                &self.buffer,
                                ZIP_LOCAL_EXTRA,
                            )?)) as u64,
                    )?;
                    if self.data_offset.checked_add(self.compressed)?
                        > self.file_size
                    {
                        return None;
                    }
                    self.remaining = self.compressed;
                    self.written = 0;
                    self.crc = u32::MAX;
                    self.inflate.reset(self.method == ZIP_DEFLATE64);
                    // 교시: "동일한 바이트코드가 wasm32/64 으로 변환해
                    // 실행해야 한다." Zstandard retains one block and its
                    // history in the entry-owned decoder context.
                    if matches!(self.method, ZIP_ZSTD_LEGACY | ZIP_ZSTD) {
                        const {
                            assert!(
                                size_of::<zstd::Decoder>()
                                    <= CONTEXT_PART_BYTES
                            )
                        };
                        // SAFETY: this entry owns the aligned context until
                        // its last frame and output bytes are consumed.
                        unsafe {
                            (self.decode_context as *mut zstd::Decoder)
                                .write(zstd::Decoder::new());
                        }
                    }
                    // 교시: "동일한 바이트코드가 wasm32/64 으로 변환해
                    // 실행해야 한다." ZIP carries LZMA properties before
                    // the range-coded entry and sizes in its directory.
                    if self.method == ZIP_LZMA {
                        self.read(
                            Phase::LzmaProperties,
                            self.data_offset,
                            ZIP_LZMA_HEADER_BYTES,
                        )?;
                        continue;
                    }
                    // 교시: "동일한 바이트코드가 wasm32/64 으로 변환해
                    // 실행해야 한다."
                    if self.method == ZIP_BZIP {
                        // SAFETY: the second context half belongs to this
                        // archive and never overlaps its directory state.
                        unsafe {
                            bzip::run(
                                BZIP_START,
                                self.decode_context,
                                &[],
                                output,
                            );
                        }
                    } else if self.method == ZIP_XZ {
                        // 교시: "동일한 바이트코드가 wasm32/64 으로 변환해
                        // 실행해야 한다." SAFETY: this
                        // entry owns the second context half.
                        unsafe {
                            xz::run(XZ_START, self.decode_context, &[], output);
                        }
                    }
                    self.phase = Phase::Pax;
                }
                Phase::LzmaProperties => {
                    if number16(&self.buffer, ZIP_LZMA_PROPERTY_SIZE)?
                        != ZIP_LZMA_PROPERTY_BYTES
                    {
                        return None;
                    }
                    let size = if self.flags & ZIP_LZMA_EOS != 0 {
                        u64::MAX
                    } else {
                        self.size
                    };
                    let stream = LzmaStream::new_with_props(
                        size,
                        self.buffer[ZIP_LZMA_PROPERTIES],
                        number32(&self.buffer, ZIP_LZMA_DICTIONARY)?,
                        None,
                    )
                    .ok()?;
                    const { assert!(size_of::<LzmaStream>() <= CONTEXT_PART_BYTES) };
                    // SAFETY: one entry owns the aligned decoder context
                    // from its properties through its final output bytes.
                    unsafe {
                        (self.decode_context as *mut LzmaStream).write(stream);
                    }
                    self.remaining = self
                        .remaining
                        .checked_sub(ZIP_LZMA_HEADER_BYTES as u64)?;
                    self.data_offset += ZIP_LZMA_HEADER_BYTES as u64;
                    self.phase = Phase::Pax;
                }
                Phase::Pax => {
                    header(
                        &mut output[ZIP_RESPONSE..ZIP_RESPONSE + TAR_BLOCK],
                        TAR_PAX_NAME,
                        b'x',
                        self.name_size as u64,
                        self.modified,
                        TAR_FILE_MODE,
                    );
                    self.phase = Phase::PaxBody;
                    response(output, ZIP_WRITE, 0, TAR_BLOCK);
                    return Some(ZIP_RESPONSE + TAR_BLOCK);
                }
                Phase::PaxBody => {
                    let total = self.name_size.div_ceil(TAR_BLOCK) * TAR_BLOCK;
                    let count =
                        (total - self.emitted).min(output.len() - ZIP_RESPONSE);
                    for index in 0..count {
                        output[ZIP_RESPONSE + index] =
                            if self.emitted + index < self.name_size {
                                self.name[self.emitted + index]
                            } else {
                                0
                            };
                    }
                    self.emitted += count;
                    if self.emitted == total {
                        self.phase = Phase::Header;
                    }
                    response(output, ZIP_WRITE, 0, count);
                    return Some(ZIP_RESPONSE + count);
                }
                Phase::Header => {
                    header(
                        &mut output[ZIP_RESPONSE..ZIP_RESPONSE + TAR_BLOCK],
                        TAR_HEADER_NAME,
                        if self.directory { b'5' } else { b'0' },
                        0,
                        self.modified,
                        if self.directory {
                            TAR_DIRECTORY_MODE
                        } else {
                            TAR_FILE_MODE
                        },
                    );
                    self.phase = Phase::DataNext;
                    response(output, ZIP_WRITE, 0, TAR_BLOCK);
                    return Some(ZIP_RESPONSE + TAR_BLOCK);
                }
                Phase::DataNext => {
                    if self.remaining == 0 {
                        self.phase = Phase::FileEnd;
                        continue;
                    }
                    let count = self.remaining.min(ZIP_CHUNK as u64) as usize;
                    self.read(Phase::Data, self.data_offset, count)?;
                    self.remaining -= count as u64;
                    self.data_offset += count as u64;
                    self.consumed = 0;
                }
                Phase::Data => {
                    let (read, written, end) =
                        if matches!(self.method, ZIP_DEFLATE | ZIP_DEFLATE64) {
                            let result = self.inflate.run(
                                &self.buffer[self.consumed..self.filled],
                                &mut output[ZIP_RESPONSE..],
                            )?;
                            (
                                result.bytes_consumed,
                                result.bytes_written,
                                result.end,
                            )
                        } else if self.method == ZIP_BZIP {
                            let start = ZIP_RESPONSE - DECODE_HEADER;
                            // SAFETY: this archive owns both context halves and
                            // lends disjoint compressed input and decoded
                            // output.
                            let length = unsafe {
                                bzip::run(
                                    BZIP,
                                    self.decode_context,
                                    &self.buffer[self.consumed..self.filled],
                                    &mut output[start..],
                                )
                            };
                            let written = length.checked_sub(DECODE_HEADER)?;
                            let read = number32(output, start)? as usize;
                            // SAFETY: END only reads this owned stream's state.
                            let finished = unsafe {
                                bzip::run(
                                    BZIP_END,
                                    self.decode_context,
                                    &[],
                                    &mut [],
                                )
                            } != 0;
                            (
                                read,
                                written,
                                finished
                                    && self.remaining == 0
                                    && self.consumed + read == self.filled,
                            )
                        } else if matches!(
                            self.method,
                            ZIP_ZSTD_LEGACY | ZIP_ZSTD
                        ) {
                            let pointer =
                                self.decode_context as *mut zstd::Decoder;
                            // SAFETY: the current entry initialized this
                            // decoder and owns its
                            // input and output for this call.
                            let (read, written, finished) =
                                unsafe { &mut *pointer }.run(
                                    &self.buffer[self.consumed..self.filled],
                                    &mut output[ZIP_RESPONSE..],
                                )?;
                            let end = finished
                                && self.remaining == 0
                                && self.consumed + read == self.filled;
                            if end {
                                // SAFETY: all frames and decoded bytes have
                                // completed before the context is reused.
                                unsafe { pointer.drop_in_place() };
                            }
                            (read, written, end)
                        } else if self.method == ZIP_LZMA {
                            // 교시: "동일한 바이트코드가 wasm32/64 으로 변환해
                            // 실행해야 한다."
                            let pointer =
                                self.decode_context as *mut LzmaStream;
                            // SAFETY: the current entry initialized this
                            // decoder
                            // and lends disjoint input and output for this
                            // step.
                            let result = unsafe { &mut *pointer }
                                .process(
                                    &self.buffer[self.consumed..self.filled],
                                    &mut output[ZIP_RESPONSE..],
                                    if self.remaining == 0 {
                                        Action::Finish
                                    } else {
                                        Action::Run
                                    },
                                )
                                .ok()?;
                            let end = result.status == Status::StreamEnd;
                            if end {
                                // SAFETY: StreamEnd drained the final output;
                                // the next entry initializes its own decoder.
                                unsafe { pointer.drop_in_place() };
                            }
                            (result.bytes_consumed, result.bytes_produced, end)
                        } else if self.method == ZIP_XZ {
                            let start = ZIP_RESPONSE - DECODE_HEADER;
                            // SAFETY: the entry decoder owns its context and
                            // the compressed extent
                            // is disjoint from decoded output.
                            let length = unsafe {
                                xz::run(
                                    XZ,
                                    self.decode_context,
                                    &self.buffer[self.consumed..self.filled],
                                    &mut output[start..],
                                )
                            };
                            let written = length.checked_sub(DECODE_HEADER)?;
                            let read = number32(output, start)? as usize;
                            let exhausted = self.remaining == 0
                                && self.consumed + read == self.filled
                                && read == 0
                                && written == 0;
                            // SAFETY: finishing consumes the entry only after
                            // all compressed bytes
                            // and pending output were drained.
                            let end = exhausted
                                && unsafe {
                                    xz::run(
                                        XZ_END,
                                        self.decode_context,
                                        &[],
                                        &mut [],
                                    )
                                } != 0;
                            (read, written, end)
                        } else {
                            let count = (self.filled - self.consumed)
                                .min(output.len() - ZIP_RESPONSE);
                            output[ZIP_RESPONSE..ZIP_RESPONSE + count]
                                .copy_from_slice(
                                    &self.buffer
                                        [self.consumed..self.consumed + count],
                                );
                            (count, count, self.remaining == 0)
                        };
                    self.consumed += read;
                    self.written = self.written.checked_add(written as u64)?;
                    if self.written > self.size {
                        return None;
                    }
                    for byte in &output[ZIP_RESPONSE..ZIP_RESPONSE + written] {
                        self.crc = crc(self.crc, *byte);
                    }
                    if end {
                        if self.remaining != 0 || self.consumed != self.filled {
                            return None;
                        }
                        self.phase = Phase::FileEnd;
                    } else if read == 0 && written == 0 {
                        if self.consumed != self.filled || self.remaining == 0 {
                            return None;
                        }
                        self.phase = Phase::DataNext;
                    }
                    if written != 0 {
                        response(output, ZIP_WRITE, 0, written);
                        return Some(ZIP_RESPONSE + written);
                    }
                }
                Phase::FileEnd => {
                    if self.written != self.size {
                        return None;
                    }
                    // 교시: "동일한 바이트코드가 wasm32/64 으로 변환해 실행해야
                    // 한다." Match the complementary CRC words before
                    // publishing bytes.
                    if u64::from(self.crc) + u64::from(self.checksum)
                        != u64::from(u32::MAX)
                    {
                        return None;
                    }
                    let padding = (TAR_BLOCK as u64
                        - self.size % TAR_BLOCK as u64)
                        % TAR_BLOCK as u64;
                    self.phase = Phase::Next;
                    if padding != 0 {
                        output[ZIP_RESPONSE..ZIP_RESPONSE + padding as usize]
                            .fill(0);
                        response(output, ZIP_WRITE, 0, padding as usize);
                        return Some(ZIP_RESPONSE + padding as usize);
                    }
                }
                Phase::End => {
                    output[ZIP_RESPONSE..ZIP_RESPONSE + TAR_END].fill(0);
                    self.phase = Phase::Done;
                    response(output, ZIP_WRITE, 0, TAR_END);
                    return Some(ZIP_RESPONSE + TAR_END);
                }
                Phase::Done => return Some(response(output, ZIP_DONE, 0, 0)),
            }
        }
    }
}

fn number16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes
            .get(offset..offset + size_of::<u16>())?
            .try_into()
            .ok()?,
    ))
}
fn number32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes
            .get(offset..offset + size_of::<u32>())?
            .try_into()
            .ok()?,
    ))
}
fn number64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes
            .get(offset..offset + size_of::<u64>())?
            .try_into()
            .ok()?,
    ))
}
fn response(output: &mut [u8], kind: u32, offset: u64, count: usize) -> usize {
    output[..size_of::<u64>()].copy_from_slice(&offset.to_le_bytes());
    output[size_of::<u64>()..ZIP_RESPONSE - size_of::<u32>()]
        .copy_from_slice(&(count as u32).to_le_bytes());
    output[ZIP_RESPONSE - size_of::<u32>()..ZIP_RESPONSE]
        .copy_from_slice(&kind.to_le_bytes());
    ZIP_RESPONSE
}
fn decimal(mut value: u64, output: &mut [u8]) -> usize {
    let mut reversed = [0; DECIMAL_BYTES];
    let mut length = 0;
    loop {
        reversed[length] = b'0' + (value % 10) as u8;
        length += 1;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    for index in 0..length {
        output[index] = reversed[length - index - 1];
    }
    length
}
fn record_digits(size: usize) -> usize {
    let mut digits = 1;
    loop {
        let mut number = size + digits;
        let mut count = 1;
        while number >= 10 {
            number /= 10;
            count += 1;
        }
        if count == digits {
            return digits;
        }
        digits = count;
    }
}
fn octal(mut value: u64, output: &mut [u8]) {
    output.fill(b'0');
    let last = output.len() - 1;
    output[last] = 0;
    for index in (0..last).rev() {
        output[index] = b'0' + (value & 7) as u8;
        value >>= 3;
    }
}
fn header(
    output: &mut [u8],
    name: &[u8],
    kind: u8,
    size: u64,
    modified: u64,
    mode: u64,
) {
    output.fill(0);
    output[..name.len()].copy_from_slice(name);
    octal(mode, &mut output[TAR_MODE]);
    octal(0, &mut output[TAR_UID]);
    octal(0, &mut output[TAR_GID]);
    octal(size, &mut output[TAR_SIZE]);
    octal(modified, &mut output[TAR_TIME]);
    output[TAR_CHECKSUM].fill(b' ');
    output[TAR_KIND] = kind;
    output[TAR_MAGIC].copy_from_slice(TAR_MAGIC_BYTES);
    let checksum = output.iter().map(|byte| u64::from(*byte)).sum();
    let range = TAR_CHECKSUM;
    octal(checksum, &mut output[range.start..range.end - 1]);
}
fn timestamp(date: u16, time: u16) -> Option<u64> {
    if date == 0 {
        return Some(0);
    }
    let year = 1980 + u64::from(date >> 9);
    let month = usize::from((date >> 5) & 15);
    let day = u64::from(date & 31);
    if month == 0 || month > MONTH_DAYS.len() || day == 0 {
        return None;
    }
    let leap =
        |year: u64| year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let mut days = 0;
    for year in 1970..year {
        days += if leap(year) { 366 } else { 365 };
    }
    for index in 0..month - 1 {
        days += MONTH_DAYS[index] + u64::from(index == 1 && leap(year));
    }
    days += day - 1;
    Some(
        ((days * 24 + u64::from(time >> 11)) * 60
            + u64::from((time >> 5) & 63))
            * 60
            + u64::from(time & 31) * 2,
    )
}
