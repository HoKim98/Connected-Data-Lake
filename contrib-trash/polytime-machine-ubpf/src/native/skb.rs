//! Owned linear Ethernet frames and VLAN metadata for traffic-control BPF.

use super::{NativeHelper, PacketBounds, PacketGeometry};
use core::{cell::Cell, ffi::c_void, ptr};
use std::string::String;

pub fn checksum_partial(bytes: &[u8]) -> u32 {
    let mut sum = 0u64;
    for bytes in bytes.chunks(8) {
        let mut word = [0u8; 8];
        word[..bytes.len()].copy_from_slice(bytes);
        let (next, carry) = sum.overflowing_add(u64::from_le_bytes(word));
        sum = next.wrapping_add(u64::from(carry));
    }
    let (sum, carry) = (sum as u32).overflowing_add((sum >> 32) as u32);
    sum.wrapping_add(u32::from(carry))
}

pub fn checksum_fold(sum: u32) -> u16 {
    let sum = (sum & 0xffff) + (sum >> 16);
    !((sum & 0xffff) + (sum >> 16)) as u16
}

pub(super) fn checksum_replace(
    sum: u32,
    from: u32,
    to: u32,
    offset: usize,
) -> u32 {
    let add = |left: u32, right| {
        let (sum, carry) = left.overflowing_add(right);
        sum.wrapping_add(u32::from(carry))
    };
    let shift = if offset & 1 != 0 { 8 } else { 0 };
    add(add(sum, !from.rotate_right(shift)), to.rotate_right(shift))
}

pub struct SkbFields {
    input: [u8; 192],
}

impl SkbFields {
    pub fn new(input: &[u8]) -> Result<Self, String> {
        if input
            .get(192..)
            .is_some_and(|tail| tail.iter().any(|&b| b != 0))
        {
            return Err("skb context trailing fields".into());
        }
        let mut fields = [0; 192];
        let length = input.len().min(fields.len());
        fields[..length].copy_from_slice(&input[..length]);
        for range in [0..8, 12..32, 44..48, 68..80, 84..152, 168..176, 180..184]
        {
            if fields[range].iter().any(|&byte| byte != 0) {
                return Err("skb context input fields".into());
            }
        }
        Ok(Self { input: fields })
    }

    fn word(&self, offset: usize) -> u32 {
        u32::from_ne_bytes(self.input[offset..offset + 4].try_into().unwrap())
    }

    pub fn linear_length(&self) -> Option<usize> {
        let length = self.word(80);
        (length != 0).then_some(length as usize)
    }

    pub fn interface(&self) -> u32 {
        self.word(40).max(1)
    }

    pub fn apply(&self, fields: &mut [u8]) -> Result<(), String> {
        if fields.len() != self.input.len() {
            return Err("skb context dimensions".into());
        }
        let length = u32::from_ne_bytes(fields[..4].try_into().unwrap());
        let wire_length = self.word(160);
        if wire_length != 0 && (wire_length < length || wire_length > 65536) {
            return Err("skb wire length".into());
        }
        if self.word(164) > 65535 {
            return Err("skb segment count".into());
        }
        for range in [8..12, 32..40, 48..68, 152..168, 176..180, 184..192] {
            fields[range.clone()].copy_from_slice(&self.input[range]);
        }
        fields[40..44].copy_from_slice(&self.interface().to_ne_bytes());
        if wire_length == 0 {
            fields[160..164].copy_from_slice(&length.to_ne_bytes());
        }
        Ok(())
    }

    pub fn output(&self, fields: &[u8]) -> Result<[u8; 192], String> {
        if fields.len() != self.input.len() {
            return Err("skb context dimensions".into());
        }
        let mut output = self.input;
        for range in [8..12, 32..44, 48..68, 152..168, 184..192] {
            output[range.clone()].copy_from_slice(&fields[range]);
        }
        Ok(output)
    }
}

#[derive(Copy, Clone)]
pub struct SkbBuffer {
    context: *mut u8,
    lower: usize,
    upper: usize,
    prefix: usize,
    headers: *const SkbHeaders,
}

pub(super) struct SkbHeaders {
    network: Cell<usize>,
    link: Cell<usize>,
    maximum_length: u32,
    encapsulated: Cell<bool>,
}

impl SkbBuffer {
    /// # Safety
    /// Context owns 192 initialized writable UAPI bytes. Lower through upper
    /// is a disjoint initialized packet allocation. Both remain live and
    /// exclusively owned through synchronous helper calls and native access.
    /// The initial packet starts at its Ethernet header, with its network
    /// header at byte 14. Packet storage stays disjoint from maps and code.
    pub unsafe fn new(
        context: *mut u8,
        lower: *mut u8,
        upper: *mut u8,
    ) -> Result<Self, String> {
        let context_end = (context as usize)
            .checked_add(192)
            .ok_or("skb context extent")?;
        let (lower, upper) = (lower as usize, upper as usize);
        if context.is_null()
            || lower > upper
            || upper > u32::MAX as usize
            || (context as usize) < upper && lower < context_end
        {
            return Err("skb storage ownership".into());
        }
        let buffer = Self {
            context,
            lower,
            upper,
            prefix: 0,
            headers: ptr::null(),
        };
        unsafe { buffer.positions() }.ok_or("skb initial geometry")?;
        Ok(buffer)
    }

    /// # Safety
    /// Context owns 192 writable bytes and lower through upper owns the
    /// complete initialized frame, including its non-linear payload.
    pub unsafe fn with_segments(
        context: *mut u8,
        lower: *mut u8,
        upper: *mut u8,
        prefix: usize,
    ) -> Result<Self, String> {
        if !matches!(prefix, 0 | 14) {
            return Err("skb link prefix".into());
        }
        let mut buffer = unsafe { Self::new(context, lower, upper) }?;
        buffer.prefix = prefix;
        unsafe { buffer.payload() }.ok_or("skb segmented payload extent")?;
        Ok(buffer)
    }

    unsafe fn read(&self, offset: usize) -> u32 {
        unsafe { ptr::read_unaligned(self.context.add(offset).cast::<u32>()) }
    }

    unsafe fn write(&self, offset: usize, value: u32) {
        unsafe {
            ptr::write_unaligned(self.context.add(offset).cast::<u32>(), value);
        }
    }

    /// # Safety
    /// The constructor's ownership and admission requirements hold.
    pub unsafe fn positions(&self) -> Option<(usize, usize)> {
        let (data, end) =
            unsafe { (self.read(76) as usize, self.read(80) as usize) };
        if self.lower <= data && data <= end && end <= self.upper {
            Some((data, end))
        } else {
            None
        }
    }

    pub(super) fn context(&self) -> u64 {
        self.context as u64
    }

    pub(super) unsafe fn attach_headers(&mut self, headers: *const SkbHeaders) {
        self.headers = headers;
    }

    pub(super) unsafe fn initial_headers(
        &self,
        maximum_length: u32,
    ) -> Option<SkbHeaders> {
        let (start, _, end) = unsafe { self.payload() }?;
        let network = start.checked_add(14)?;
        (network <= end).then(|| SkbHeaders {
            network: Cell::new(network),
            link: Cell::new(start),
            maximum_length,
            encapsulated: Cell::new(false),
        })
    }

    pub(super) unsafe fn headers(&self) -> Option<(usize, usize)> {
        let (start, _, end) = unsafe { self.payload() }?;
        let (network, link) = if self.headers.is_null() {
            (start.checked_add(14)?, start)
        } else {
            let headers = unsafe { &*self.headers };
            (headers.network.get(), headers.link.get())
        };
        (start <= network && network <= end && start <= link && link <= end)
            .then_some((network, link))
    }

    pub(super) unsafe fn payload(&self) -> Option<(usize, usize, usize)> {
        let (data, linear_end) = unsafe { self.positions() }?;
        let start = data.checked_sub(self.prefix)?;
        let end = data.checked_add(unsafe { self.read(0) } as usize)?;
        (self.lower <= start && linear_end <= end && end <= self.upper)
            .then_some((start, data, end))
    }

    unsafe fn pull(&mut self, length: u32) -> Result<u64, ()> {
        let (_, data, end) = unsafe { self.payload() }.ok_or(())?;
        let (_, linear_end) = unsafe { self.positions() }.ok_or(())?;
        let length = if length == 0 {
            linear_end - data
        } else {
            length as usize
        };
        if length > end - data {
            return Ok((-libc::EFAULT as i64) as u64);
        }
        unsafe { self.write(80, linear_end.max(data + length) as u32) };
        Ok(0)
    }

    pub(super) unsafe fn metadata(&self) -> Option<(*mut u8, usize)> {
        let (data, _) = unsafe { self.positions() }?;
        let metadata = unsafe { self.read(140) } as usize;
        (self.lower <= metadata && metadata <= data)
            .then(|| (metadata as *mut u8, data - metadata))
    }

    unsafe fn replace_l3_checksum(&mut self, args: &[u64]) -> Result<u64, ()> {
        let offset = args[1] as u32;
        let flags = args[4];
        if flags & !15 != 0 {
            return Ok((-i64::from(libc::EINVAL)) as u64);
        }
        if offset > 65535 || offset & 1 != 0 {
            return Ok((-i64::from(libc::EFAULT)) as u64);
        }
        let writable = unsafe { self.pull(offset + 2) }?;
        if writable != 0 {
            return Ok(writable);
        }
        let (data, _) = unsafe { self.positions() }.ok_or(())?;
        let pointer = (data + offset as usize) as *mut u16;
        let previous = unsafe { pointer.read_unaligned() };
        let sum = match flags {
            0 if args[2] == 0 => {
                let (sum, carry) =
                    (!(u32::from(previous))).overflowing_add(args[3] as u32);
                checksum_fold(sum.wrapping_add(u32::from(carry)))
            }
            2 => {
                let add = |left: u16, right| {
                    let (sum, carry) = left.overflowing_add(right);
                    sum.wrapping_add(u16::from(carry))
                };
                !add(add(!previous, !(args[2] as u16)), args[3] as u16)
            }
            4 => checksum_fold(checksum_replace(
                !u32::from(previous),
                args[2] as u32,
                args[3] as u32,
                0,
            )),
            _ => return Ok((-i64::from(libc::EINVAL)) as u64),
        };
        unsafe { pointer.write_unaligned(sum) };
        Ok(0)
    }

    /// # Safety
    /// The constructor's ownership and admission requirements hold.
    pub unsafe fn bounds(&self) -> Option<PacketBounds> {
        let (start, data, end) = unsafe { self.payload() }?;
        let (network, link) = unsafe { self.headers() }?;
        let base = self.context as usize;
        Some(PacketBounds {
            start: start.checked_sub(base)?,
            data: data.checked_sub(base)?,
            network: network.checked_sub(base)?,
            link: Some(link.checked_sub(base)?),
            end: end.checked_sub(base)?,
        })
    }

    unsafe fn change_head(
        &mut self,
        amount: u32,
        flags: u64,
    ) -> Result<u64, ()> {
        let headers = unsafe { self.headers.as_ref() }.ok_or(())?;
        let (_, data, _) = unsafe { self.payload() }.ok_or(())?;
        let length = unsafe { self.read(0) };
        let Some(new_length) = length.checked_add(amount) else {
            return Ok((-libc::EINVAL as i64) as u64);
        };
        let gso = unsafe { self.read(176) } != 0;
        if flags != 0
            || amount > i32::MAX as u32
            || !gso && new_length > headers.maximum_length
        {
            return Ok((-libc::EINVAL as i64) as u64);
        }
        let (metadata, metadata_length) =
            unsafe { self.metadata() }.ok_or(())?;
        let next = data.checked_sub(amount as usize).ok_or(())?;
        let next_metadata = next.checked_sub(metadata_length).ok_or(())?;
        if next_metadata < self.lower
            || next.checked_sub(self.prefix).is_none_or(|p| p < self.lower)
        {
            return Err(());
        }
        unsafe {
            ptr::copy(metadata, next_metadata as *mut u8, metadata_length);
            ptr::write_bytes(next as *mut u8, 0, amount as usize);
            self.write(0, new_length);
            self.write(76, next as u32);
            self.write(140, next_metadata as u32);
        }
        headers.link.set(next);
        Ok(0)
    }

    unsafe fn moved(&self, data: usize, end: usize) {
        unsafe {
            self.write(0, (end - data) as u32);
            self.write(76, data as u32);
            self.write(140, data as u32);
        }
    }

    unsafe fn adjust_room(
        &mut self,
        difference: i32,
        mode: u32,
        flags: u64,
    ) -> Result<u64, ()> {
        let error = |errno: i32| Ok((-i64::from(errno)) as u64);
        if flags & !(0x1ff | (0xffu64 << 56)) != 0 {
            return error(libc::EINVAL);
        }
        let amount = difference.unsigned_abs() as usize;
        if amount > 0xfff {
            return error(libc::EFAULT);
        }
        let protocol = u16::from_be(unsafe { self.read(16) } as u16);
        let base = match protocol {
            0x0800 => 20,
            0x86dd => 40,
            _ => return error(524),
        };
        if mode > 1 {
            return error(524);
        }
        let shrinking = difference < 0;
        let minimum = match flags & 0x180 {
            0 => base,
            0x80 if shrinking => 20,
            0x100 if shrinking => 40,
            _ => return error(libc::EINVAL),
        };
        let headers = unsafe { self.headers.as_ref() }.ok_or(())?;
        let (start, data, end) = unsafe { self.payload() }.ok_or(())?;
        let (_, linear_end) = unsafe { self.positions() }.ok_or(())?;
        let (network, link) = unsafe { self.headers() }.ok_or(())?;
        if self.prefix != 0 || start != data || link != data {
            return Err(());
        }
        let current = end.checked_sub(network).ok_or(())?;
        let offset = network - data + if mode == 0 { base } else { 0 };
        let gso = unsafe { self.read(176) } != 0;
        if shrinking && (amount >= current || current - amount < minimum)
            || !shrinking
                && end - data + amount > headers.maximum_length as usize
                && !gso
        {
            return error(524);
        }
        if shrinking && flags & !(1 | 32 | 0x180) != 0 {
            return error(libc::EINVAL);
        }
        // A segmented packet additionally needs its captured GSO type.
        if gso {
            return Err(());
        }
        let encapsulating = !shrinking && flags & 6 != 0;
        if encapsulating {
            let inner_mac = (flags >> 56) as usize;
            if flags & 6 == 6
                || flags & 24 == 24
                || flags & 64 != 0 && inner_mac < 14
                || inner_mac > amount
            {
                return error(libc::EINVAL);
            }
            if headers.encapsulated.get() {
                return error(libc::EALREADY);
            }
        }
        let (metadata, metadata_length) =
            unsafe { self.metadata() }.ok_or(())?;
        let next = if shrinking {
            if offset
                .checked_add(amount)
                .is_none_or(|size| size > end - data)
            {
                return error(libc::ENOMEM);
            }
            data + amount
        } else {
            if offset > linear_end - data {
                return Err(());
            }
            data.checked_sub(amount).ok_or(())?
        };
        let next_metadata = next.checked_sub(metadata_length).ok_or(())?;
        if next_metadata < self.lower {
            return Err(());
        }
        unsafe {
            if shrinking {
                ptr::copy(data as *const u8, next as *mut u8, offset);
                ptr::copy(metadata, next_metadata as *mut u8, metadata_length);
                self.write(80, linear_end.max(data + offset + amount) as u32);
            } else {
                ptr::copy(metadata, next_metadata as *mut u8, metadata_length);
                ptr::copy(data as *const u8, next as *mut u8, offset);
                ptr::write_bytes((next + offset) as *mut u8, 0, amount);
            }
            self.moved(next, end);
            self.write(140, next_metadata as u32);
        }
        headers.network.set(next + (network - data));
        headers.link.set(next);
        if encapsulating {
            headers.encapsulated.set(true);
        }
        let next_protocol = if shrinking {
            match flags & 0x180 {
                0x80 => 0x0800u16,
                0x100 => 0x86ddu16,
                _ => protocol,
            }
        } else {
            match flags & 6 {
                2 => 0x0800u16,
                4 => 0x86ddu16,
                _ => protocol,
            }
        };
        unsafe { self.write(16, u32::from(next_protocol.to_be())) };
        Ok(0)
    }

    unsafe fn remove(
        &mut self,
        data: usize,
        end: usize,
    ) -> Result<(usize, u16), u64> {
        if end - data < 18 {
            return Err((-libc::ENOMEM as i64) as u64);
        }
        let protocol =
            unsafe { ptr::read_unaligned((data + 16) as *const u16) };
        let tci = u16::from_be(unsafe {
            ptr::read_unaligned((data + 14) as *const u16)
        });
        let protocol = if u16::from_be(protocol) >= 1536 {
            protocol
        } else if end - data < 20 {
            return Err(u64::MAX);
        } else if unsafe { ptr::read_unaligned((data + 18) as *const u16) }
            == u16::MAX
        {
            1u16.to_be()
        } else {
            4u16.to_be()
        };
        unsafe {
            ptr::copy(data as *const u8, (data + 4) as *mut u8, 12);
            self.write(16, protocol as u32);
            self.moved(data + 4, end);
        }
        Ok((data + 4, tci))
    }

    unsafe fn vlan(
        &mut self,
        ordinal: u32,
        arguments: &[u64],
    ) -> Result<u64, ()> {
        let (mut data, end) = unsafe { self.positions() }.ok_or(())?;
        if self.prefix != 0 || end - data < 14 {
            return Err(());
        }
        let vlan = |p: u32| matches!(u16::from_be(p as u16), 0x8100 | 0x88a8);
        if ordinal == 18 {
            if unsafe { self.read(20) } != 0 {
                let Some(next) =
                    data.checked_sub(4).filter(|&n| n >= self.lower)
                else {
                    return Err(());
                };
                unsafe {
                    ptr::copy(data as *const u8, next as *mut u8, 12);
                    ptr::write_unaligned(
                        (next + 12) as *mut u16,
                        self.read(28) as u16,
                    );
                    ptr::write_unaligned(
                        (next + 14) as *mut u16,
                        (self.read(24) as u16).to_be(),
                    );
                    self.write(16, self.read(28));
                    self.moved(next, end);
                }
            }
            let protocol = arguments[1] as u16;
            let protocol = if vlan(protocol as u32) {
                protocol
            } else {
                0x8100u16.to_be()
            };
            unsafe {
                self.write(20, 1);
                self.write(24, arguments[2] as u16 as u32);
                self.write(28, protocol as u32);
            }
        } else if ordinal == 19 {
            if unsafe { self.read(20) } != 0 {
                unsafe {
                    self.write(20, 0);
                    self.write(24, 0);
                    self.write(28, 0);
                }
            } else if vlan(unsafe { self.read(16) }) {
                match unsafe { self.remove(data, end) } {
                    Ok((next, _)) => data = next,
                    Err(u64::MAX) => return Err(()),
                    Err(errno) => return Ok(errno),
                }
            } else {
                return Ok(0);
            }
            let protocol = unsafe { self.read(16) };
            if vlan(protocol) {
                match unsafe { self.remove(data, end) } {
                    Ok((_, tci)) => unsafe {
                        self.write(20, 1);
                        self.write(24, tci as u32);
                        self.write(28, protocol);
                    },
                    Err(u64::MAX) => return Err(()),
                    Err(errno) => return Ok(errno),
                }
            }
        } else {
            return Err(());
        }
        Ok(0)
    }
}

pub struct SkbContext {
    buffer: SkbBuffer,
    geometry: *mut PacketGeometry,
    helper: Option<NativeHelper>,
    owner: *mut c_void,
}

impl SkbContext {
    /// # Safety
    /// Buffer retains its ownership requirements; geometry is a live exclusive
    /// invocation object, disjoint from guest storage, kept at a stable
    /// address. Helper and owner meet NativeHelper's requirements.
    pub unsafe fn new(
        buffer: SkbBuffer,
        geometry: *mut PacketGeometry,
        helper: Option<NativeHelper>,
        owner: *mut c_void,
    ) -> Result<Self, String> {
        if geometry.is_null() {
            return Err("skb packet geometry owner".into());
        }
        let bounds = unsafe { buffer.bounds() }.ok_or("skb packet geometry")?;
        unsafe { (*geometry).update(Some(bounds)) }?;
        Ok(Self {
            buffer,
            geometry,
            helper,
            owner,
        })
    }
}

/// # Safety
/// Owner names a live exclusively borrowed SkbContext. Arguments holds five
/// words and status names writable storage for this synchronous invocation.
pub unsafe extern "C" fn skb_helper(
    owner: *mut c_void,
    ordinal: u32,
    arguments: *const u64,
    status: *mut u32,
) -> u64 {
    if owner.is_null() {
        unsafe {
            *status = 4;
        }
        return 0;
    }
    let owner = unsafe { &mut *owner.cast::<SkbContext>() };
    if !matches!(ordinal, 10 | 18 | 19 | 39 | 43 | 50) {
        return match owner.helper {
            Some(helper) => unsafe {
                helper(owner.owner, ordinal, arguments, status)
            },
            None => {
                unsafe {
                    *status = 4;
                }
                0
            }
        };
    }
    let args = unsafe { core::slice::from_raw_parts(arguments, 5) };
    if args[0] != owner.buffer.context() {
        unsafe {
            *status = 5;
        }
        return 0;
    }
    let outcome = if ordinal == 10 {
        unsafe { owner.buffer.replace_l3_checksum(args) }
    } else if ordinal == 39 {
        unsafe { owner.buffer.pull(args[1] as u32) }
    } else if ordinal == 43 {
        unsafe { owner.buffer.change_head(args[1] as u32, args[2]) }
    } else if ordinal == 50 {
        unsafe {
            owner.buffer.adjust_room(
                args[1] as u32 as i32,
                args[2] as u32,
                args[3],
            )
        }
    } else {
        unsafe { owner.buffer.vlan(ordinal, args) }
    };
    let Some(bounds) = (unsafe { owner.buffer.bounds() }) else {
        unsafe {
            *status = 5;
        }
        return 0;
    };
    if unsafe { (*owner.geometry).update(Some(bounds)) }.is_err() {
        unsafe {
            *status = 5;
        }
        return 0;
    }
    match outcome {
        Ok(value) => {
            if ordinal == 50 && value == 0 && args[3] & 32 == 0 {
                let reset = [args[0], 3, 0, 0, 0];
                if let Some(helper) = owner.helper {
                    unsafe { helper(owner.owner, 135, reset.as_ptr(), status) };
                } else {
                    unsafe { *status = 4 };
                }
            }
            value
        }
        Err(()) => {
            unsafe {
                *status = 4;
            }
            0
        }
    }
}

const _: NativeHelper = skb_helper;
