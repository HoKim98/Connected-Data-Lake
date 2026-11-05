use super::MemoryContext;
use std::{
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

pub enum PointerEncoding {
    Raw,
    Keyed([u64; 2]),
    Weak,
    Unavailable,
}

pub enum RestrictedPointer {
    Default,
    Raw,
    Hidden,
    Interrupt,
}

pub struct PrintSymbol {
    pub address: u64,
    pub size: u64,
    pub name: String,
    pub module: Option<String>,
}

pub struct PrintContext {
    encoding: PointerEncoding,
    restricted: RestrictedPointer,
    symbols: Vec<PrintSymbol>,
}

impl PrintContext {
    pub fn new(
        encoding: PointerEncoding,
        restricted: RestrictedPointer,
        symbols: Vec<PrintSymbol>,
    ) -> Result<Self, String> {
        for (index, symbol) in symbols.iter().enumerate() {
            let end = symbol
                .address
                .checked_add(symbol.size)
                .filter(|_| symbol.size != 0)
                .ok_or("printing symbol extent")?;
            if symbol.name.is_empty()
                || symbol.name.as_bytes().contains(&0)
                || symbols
                    .get(index + 1)
                    .is_some_and(|next| next.address < end)
            {
                return Err("printing symbol ordering".into());
            }
        }
        Ok(Self {
            encoding,
            restricted,
            symbols,
        })
    }

    fn symbol(&self, address: u64, kind: u8) -> Vec<u8> {
        let lookup = address.wrapping_sub(u64::from(kind == b'B'));
        let index = self
            .symbols
            .partition_point(|symbol| symbol.address <= lookup);
        let Some(symbol) = index
            .checked_sub(1)
            .and_then(|index| self.symbols.get(index))
            .filter(|symbol| lookup - symbol.address < symbol.size)
        else {
            return format!("0x{address:x}").into_bytes();
        };
        let mut text = symbol.name.clone();
        if kind != b's' {
            text.push_str(&format!(
                "+0x{:x}/0x{:x}",
                address - symbol.address,
                symbol.size
            ));
        }
        if let Some(module) = &symbol.module {
            text.push_str(&format!(" [{module}]"));
        }
        text.into_bytes()
    }
}

#[derive(Copy, Clone, Default)]
struct Spec {
    width: Option<usize>,
    left: bool,
    zero: bool,
    plus: bool,
    space: bool,
}

enum Failure {
    Errno(i32),
    Context,
    Address,
}

struct Output {
    bytes: Vec<u8>,
    capacity: usize,
    total: usize,
}

impl Output {
    fn repeat(&mut self, byte: u8, count: usize) -> Result<(), Failure> {
        let available = self.capacity.saturating_sub(self.bytes.len());
        self.bytes
            .resize(self.bytes.len() + count.min(available), byte);
        self.total = self
            .total
            .checked_add(count)
            .filter(|&total| total < i32::MAX as usize)
            .ok_or(Failure::Errno(libc::EOVERFLOW))?;
        Ok(())
    }

    fn append(&mut self, bytes: &[u8]) -> Result<(), Failure> {
        let available = self.capacity.saturating_sub(self.bytes.len());
        self.bytes
            .extend_from_slice(&bytes[..bytes.len().min(available)]);
        self.total = self
            .total
            .checked_add(bytes.len())
            .filter(|&total| total < i32::MAX as usize)
            .ok_or(Failure::Errno(libc::EOVERFLOW))?;
        Ok(())
    }

    fn text(&mut self, text: &[u8], spec: Spec) -> Result<(), Failure> {
        let padding = spec.width.unwrap_or(0).saturating_sub(text.len());
        if !spec.left {
            self.repeat(b' ', padding)?;
        }
        self.append(text)?;
        if spec.left {
            self.repeat(b' ', padding)?;
        }
        Ok(())
    }

    fn number(
        &mut self,
        value: u64,
        signed: bool,
        base: u8,
        upper: bool,
        spec: Spec,
    ) -> Result<(), Failure> {
        let negative = signed && (value as i64) < 0;
        let magnitude = if negative {
            value.wrapping_neg()
        } else {
            value
        };
        let digits = if base == 10 {
            magnitude.to_string()
        } else if upper {
            format!("{magnitude:X}")
        } else {
            format!("{magnitude:x}")
        };
        let sign = if negative {
            Some(b'-')
        } else if signed && spec.plus {
            Some(b'+')
        } else if signed && spec.space {
            Some(b' ')
        } else {
            None
        };
        let padding = spec
            .width
            .unwrap_or(0)
            .saturating_sub(digits.len() + usize::from(sign.is_some()));
        if !spec.left && !spec.zero {
            self.repeat(b' ', padding)?;
        }
        if let Some(sign) = sign {
            self.append(&[sign])?;
        }
        if !spec.left && spec.zero {
            self.repeat(b'0', padding)?;
        }
        self.append(digits.as_bytes())?;
        if spec.left {
            self.repeat(b' ', padding)?;
        }
        Ok(())
    }

    fn pointer(&mut self, value: u64, mut spec: Spec) -> Result<(), Failure> {
        if spec.width.is_none() {
            spec.width = Some(16);
            spec.zero = true;
        }
        self.number(value, false, 16, false, spec)
    }
}

fn space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t'..=b'\r')
}
fn delimiter(byte: u8) -> bool {
    byte == 0 || space(byte) || byte.is_ascii_punctuation()
}

fn text_input(
    owner: &MemoryContext,
    address: u64,
    kind: u8,
    maximum: usize,
) -> Result<Vec<u8>, Failure> {
    if maximum == 0 {
        return Err(Failure::Errno(libc::ENOSPC));
    }
    let mut bytes = Vec::new();
    for offset in 0..maximum {
        let at = address.checked_add(offset as u64).ok_or(Failure::Address)?;
        let pointer = match kind {
            b'u' => owner.user_address(at, 1),
            b'k' => owner.kernel_address(at, 1),
            _ => owner
                .kernel_address(at, 1)
                .or_else(|| owner.user_address(at, 1)),
        };
        let Some(pointer) = pointer else {
            if address == 0 || owner.kernel_fault(at, 1) {
                return Ok(Vec::new());
            }
            return Err(Failure::Context);
        };
        // The context owns every successfully resolved byte.
        let byte = unsafe { *pointer };
        if byte == 0 {
            return Ok(bytes);
        }
        if offset + 1 < maximum {
            bytes.push(byte);
        }
    }
    Ok(bytes)
}

fn pointer_output(
    owner: &MemoryContext,
    output: &mut Output,
    value: u64,
    spec: Spec,
) -> Result<(), Failure> {
    if value == 0 || value >= u64::MAX - 4094 {
        return output.pointer(value, spec);
    }
    let context = owner.printing.as_ref().ok_or(Failure::Context)?;
    let value = match context.encoding {
        PointerEncoding::Raw => value,
        PointerEncoding::Weak => value.wrapping_mul(0x61c8864680b583eb) >> 32,
        PointerEncoding::Keyed(key) => {
            #[allow(deprecated)]
            use std::hash::{Hasher, SipHasher};
            #[allow(deprecated)]
            let mut state = SipHasher::new_with_keys(key[0], key[1]);
            state.write(&value.to_le_bytes());
            state.finish() & 0xffff_ffff
        }
        PointerEncoding::Unavailable => {
            return output.text(
                b"(____ptrval____)",
                Spec {
                    width: Some(16),
                    ..spec
                },
            );
        }
    };
    output.pointer(value, spec)
}

fn render(
    owner: &MemoryContext,
    format: &[u8],
    arguments: &[u64],
    capacity: usize,
) -> Result<Output, Failure> {
    let mut output = Output {
        bytes: Vec::new(),
        capacity,
        total: 0,
    };
    let at = |index: usize| format.get(index).copied().unwrap_or(0);
    let mut index = 0;
    let mut consumed = 0;
    let mut binary = 0usize;
    while index < format.len() {
        let byte = at(index);
        if byte.is_ascii() && !matches!(byte, b' '..=b'~') && !space(byte) {
            return Err(Failure::Errno(libc::EINVAL));
        }
        index += 1;
        if byte != b'%' {
            output.append(&[byte])?;
            continue;
        }
        if at(index) == b'%' {
            index += 1;
            output.append(b"%")?;
            continue;
        }
        let value = *arguments
            .get(consumed)
            .ok_or(Failure::Errno(libc::EINVAL))?;
        consumed += 1;
        let mut spec = Spec::default();
        loop {
            match at(index) {
                b'0' => spec.zero = true,
                b'-' => spec.left = true,
                b'+' => spec.plus = true,
                b' ' => spec.space = true,
                _ => break,
            }
            index += 1;
        }
        while at(index).is_ascii_digit() {
            spec.width = Some(
                spec.width
                    .unwrap_or(0)
                    .checked_mul(10)
                    .and_then(|width| {
                        width.checked_add(usize::from(at(index) - b'0'))
                    })
                    .filter(|&width| width <= i32::MAX as usize)
                    .ok_or(Failure::Context)?,
            );
            index += 1;
        }
        match at(index) {
            b'c' => {
                binary += 1;
                output.text(&[value as u8], spec)?;
            }
            b's' => {
                if !delimiter(at(index + 1)) {
                    return Err(Failure::Errno(libc::EINVAL));
                }
                let text = text_input(
                    owner,
                    value,
                    b's',
                    512usize.saturating_sub(binary),
                )?;
                binary += text.len() + 1;
                output.text(&text, spec)?;
            }
            b'p' => {
                let start = index + 1;
                let kind = at(start);
                if delimiter(kind) {
                    binary = (binary + 3) & !3;
                    binary += 8;
                    pointer_output(owner, &mut output, value, spec)?;
                } else if matches!(kind, b'k' | b'u') && at(start + 1) == b's' {
                    if !delimiter(at(start + 2)) {
                        return Err(Failure::Errno(libc::EINVAL));
                    }
                    let text = text_input(
                        owner,
                        value,
                        kind,
                        512usize.saturating_sub(binary),
                    )?;
                    binary += text.len() + 1;
                    if output.total >= capacity {
                        return Err(Failure::Context);
                    }
                    output.append(&text)?;
                } else if matches!(kind, b'i' | b'I')
                    && matches!(at(start + 1), b'4' | b'6')
                {
                    let length = if at(start + 1) == b'4' { 4 } else { 16 };
                    if binary + length > 512 {
                        return Err(Failure::Errno(libc::ENOSPC));
                    }
                    let bytes = if let Some(pointer) =
                        owner.kernel_address(value, length)
                    {
                        unsafe { core::slice::from_raw_parts(pointer, length) }
                            .to_vec()
                    } else if value == 0 || owner.kernel_fault(value, length) {
                        vec![0; length]
                    } else {
                        return Err(Failure::Context);
                    };
                    let text = if length == 4 {
                        bytes
                            .iter()
                            .map(|byte| {
                                if kind == b'i' {
                                    format!("{byte:03}")
                                } else {
                                    byte.to_string()
                                }
                            })
                            .collect::<Vec<_>>()
                            .join(".")
                    } else {
                        bytes
                            .chunks_exact(2)
                            .map(|word| {
                                format!("{:02x}{:02x}", word[0], word[1])
                            })
                            .collect::<Vec<_>>()
                            .join(if kind == b'I' { ":" } else { "" })
                    };
                    binary += text.len() + 1;
                    if output.total >= capacity {
                        return Err(Failure::Context);
                    }
                    output.append(text.as_bytes())?;
                } else if matches!(kind, b's' | b'S' | b'B') {
                    if matches!(at(start + 1), b'b' | b'R') {
                        return Err(Failure::Context);
                    }
                    let text = owner
                        .printing
                        .as_ref()
                        .ok_or(Failure::Context)?
                        .symbol(value, kind);
                    if kind == b'B' {
                        binary += text.len() + 1;
                        if output.total >= capacity {
                            return Err(Failure::Context);
                        }
                        output.append(&text)?;
                    } else {
                        binary = (binary + 3) & !3;
                        binary += 8;
                        output.text(&text, spec)?;
                    }
                } else if matches!(kind, b'x' | b'K') {
                    binary = (binary + 3) & !3;
                    binary += 8;
                    if kind == b'x' {
                        output.pointer(value, spec)?;
                    } else {
                        match owner
                            .printing
                            .as_ref()
                            .ok_or(Failure::Context)?
                            .restricted
                        {
                            RestrictedPointer::Default => {
                                pointer_output(owner, &mut output, value, spec)?
                            }
                            RestrictedPointer::Raw => {
                                output.pointer(value, spec)?
                            }
                            RestrictedPointer::Hidden => {
                                output.pointer(0, spec)?
                            }
                            RestrictedPointer::Interrupt => output.text(
                                b"pK-error",
                                Spec {
                                    width: Some(spec.width.unwrap_or(16)),
                                    ..spec
                                },
                            )?,
                        }
                    }
                } else {
                    return Err(Failure::Errno(libc::EINVAL));
                }
                while at(index + 1).is_ascii_alphanumeric() {
                    index += 1;
                }
            }
            _ => {
                let mut wide = false;
                for _ in 0..2 {
                    if at(index) == b'l' {
                        wide = true;
                        index += 1;
                    }
                }
                let kind = at(index);
                if !matches!(kind, b'd' | b'i' | b'u' | b'x' | b'X') {
                    return Err(Failure::Errno(libc::EINVAL));
                }
                let signed = matches!(kind, b'd' | b'i');
                let value = if wide {
                    value
                } else if signed {
                    (value as i32 as i64) as u64
                } else {
                    value as u32 as u64
                };
                binary = (binary + 3) & !3;
                binary += if wide { 8 } else { 4 };
                output.number(
                    value,
                    signed,
                    if matches!(kind, b'x' | b'X') { 16 } else { 10 },
                    kind == b'X',
                    spec,
                )?;
            }
        }
        if binary > 512 {
            return Err(Failure::Errno(libc::ENOSPC));
        }
        index += 1;
    }
    Ok(output)
}

pub(super) fn trace(
    owner: &mut MemoryContext,
    ordinal: u32,
    arguments: &[u64; 5],
    status: *mut u32,
) -> u64 {
    let run = || -> Result<Output, Failure> {
        let size = arguments[1] as u32 as usize;
        let pointer =
            owner.address(arguments[0], size).ok_or(Failure::Address)?;
        let bytes = unsafe { core::slice::from_raw_parts(pointer, size) };
        let end = bytes
            .iter()
            .position(|&byte| byte == 0)
            .ok_or(Failure::Errno(libc::EINVAL))?;
        let values = if ordinal == 6 {
            arguments[2..].to_vec()
        } else {
            let length = arguments[3] as u32 as usize;
            if length % 8 != 0
                || length > 96
                || length != 0 && arguments[2] == 0
            {
                return Err(Failure::Errno(libc::EINVAL));
            }
            if length == 0 {
                Vec::new()
            } else {
                let pointer = owner
                    .address(arguments[2], length)
                    .ok_or(Failure::Address)?;
                unsafe { core::slice::from_raw_parts(pointer, length) }
                    .chunks_exact(8)
                    .map(|word| u64::from_ne_bytes(word.try_into().unwrap()))
                    .collect()
            }
        };
        render(owner, &bytes[..end], &values, 1024)
    };
    match run() {
        Ok(mut output) => {
            output.bytes.truncate(1023);
            if let Some(end) = output.bytes.iter().position(|&byte| byte == 0) {
                output.bytes.truncate(end);
            }
            owner.trace.push(output.bytes);
            output.total as u64
        }
        Err(error) => failure(error, status),
    }
}

fn failure(error: Failure, status: *mut u32) -> u64 {
    match error {
        Failure::Errno(errno) => (-i64::from(errno)) as u64,
        error => {
            unsafe {
                *status = if matches!(error, Failure::Address) {
                    5
                } else {
                    4
                };
            }
            0
        }
    }
}

pub(super) fn snprintf(
    owner: &mut MemoryContext,
    arguments: &[u64; 5],
    status: *mut u32,
) -> u64 {
    let run = || -> Result<u64, Failure> {
        let size = arguments[1] as u32 as usize;
        let data_len = arguments[4] as u32 as usize;
        if data_len % 8 != 0
            || data_len > 12 * 8
            || data_len != 0 && arguments[3] == 0
        {
            return Err(Failure::Errno(libc::EINVAL));
        }
        let values = if data_len == 0 {
            Vec::new()
        } else {
            let pointer = owner
                .address(arguments[3], data_len)
                .ok_or(Failure::Address)?;
            unsafe { core::slice::from_raw_parts(pointer, data_len) }
                .chunks_exact(8)
                .map(|word| u64::from_ne_bytes(word.try_into().unwrap()))
                .collect()
        };
        let mut format = Vec::new();
        loop {
            if format.len() == 65536 {
                return Err(Failure::Context);
            }
            let address = arguments[2]
                .checked_add(format.len() as u64)
                .ok_or(Failure::Address)?;
            let pointer =
                owner.kernel_address(address, 1).ok_or(Failure::Address)?;
            let byte = unsafe { *pointer };
            if byte == 0 {
                break;
            }
            format.push(byte);
        }
        let destination = if size == 0 {
            None
        } else {
            Some(owner.address(arguments[0], size).ok_or(Failure::Address)?)
        };
        let output = render(owner, &format, &values, size)?;
        if let Some(destination) = destination {
            let length = output.bytes.len().min(size - 1);
            unsafe {
                core::ptr::copy_nonoverlapping(
                    output.bytes.as_ptr(),
                    destination,
                    length,
                );
                *destination.add(length) = 0;
            }
        }
        Ok((output.total + 1) as u64)
    };
    match run() {
        Ok(value) => value,
        Err(error) => failure(error, status),
    }
}

pub(super) fn snprintf_btf(
    owner: &mut MemoryContext,
    arguments: &[u64; 5],
    status: *mut u32,
) -> u64 {
    let mut entered = false;
    let mut run = || -> Result<u64, Failure> {
        if arguments[4] & !15 != 0 || arguments[3] as u32 != 16 {
            return Err(Failure::Errno(libc::EINVAL));
        }
        let pointer =
            owner.address(arguments[2], 16).ok_or(Failure::Address)?;
        let header = unsafe { core::slice::from_raw_parts(pointer, 16) };
        let address = u64::from_ne_bytes(header[..8].try_into().unwrap());
        let id = i32::from_ne_bytes(header[8..12].try_into().unwrap());
        if id <= 0 {
            return Err(Failure::Errno(libc::EINVAL));
        }
        let types = owner.printing_types.as_ref().ok_or(Failure::Context)?;
        let length = match types.0(id as u32) {
            Ok(length) => { entered = true; length }
            Err((error, found)) => {
                entered = found;
                return Err(Failure::Errno(error));
            }
        };
        if length > 1 << 20 {
            return Err(Failure::Context);
        }
        let pointer = match owner.kernel_address(address, length) {
            Some(pointer) => pointer,
            None if owner
                .read_policy
                .is_some_and(|policy| !policy.allows(address)) =>
            {
                return Err(Failure::Errno(libc::ERANGE));
            }
            None if owner.kernel_fault(address, length) => {
                return Err(Failure::Errno(libc::EFAULT));
            }
            None => return Err(Failure::Context),
        };
        let data = unsafe { core::slice::from_raw_parts(pointer, length) };
        let size = arguments[1] as u32 as usize;
        if size > i32::MAX as usize {
            return Err(Failure::Context);
        }
        let output = (types.1)(
                id as u32,
                data,
                arguments[4],
                size.saturating_sub(1),
                &mut |value, raw| {
                    let mut output = Output {
                        bytes: Vec::new(),
                        capacity: 32,
                        total: 0,
                    };
                    if raw {
                        output.pointer(value, Spec::default()).ok()?;
                    } else {
                        pointer_output(
                            owner,
                            &mut output,
                            value,
                            Spec::default(),
                        )
                        .ok()?;
                    }
                    Some(output.bytes)
                },
            )
            .ok_or(Failure::Context)?;
        if output.0.len() > size.saturating_sub(1)
            || output.0.len() > output.1
            || output.1 > i32::MAX as usize
        {
            return Err(Failure::Context);
        }
        if size != 0 {
            let destination =
                owner.address(arguments[0], size).ok_or(Failure::Address)?;
            unsafe {
                core::ptr::copy_nonoverlapping(
                    output.0.as_ptr(),
                    destination,
                    output.0.len(),
                );
                *destination.add(output.0.len()) = 0;
            }
        }
        Ok(output.1 as u64)
    };
    let value = match run() {
        Ok(value) => value,
        Err(error) => failure(error, status),
    };
    if entered && owner.formatted_outputs.is_some() {
        let size = arguments[1] as u32 as usize;
        if size > 4096 || owner.formatted_outputs.as_ref().unwrap().len() >= 128
        {
            return failure(Failure::Context, status);
        }
        let bytes = if size == 0 {
            Vec::new()
        } else if let Some(pointer) = owner.address(arguments[0], size) {
            // The invocation owns this initialized output buffer.
            unsafe { core::slice::from_raw_parts(pointer, size) }.to_vec()
        } else {
            return failure(Failure::Address, status);
        };
        owner
            .formatted_outputs
            .as_mut()
            .unwrap()
            .push((value, bytes));
    }
    value
}
