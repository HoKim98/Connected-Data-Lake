use super::{linux::MemoryContext, xdp::XdpBuffer};
use core::{cell::Cell, ptr};

pub(super) use crate::consts::native::dynptr::SIZE_MASK;
pub use crate::consts::native::dynptr::{
    ADJUST, Copy, Clone, FROM_SKB, FROM_SKB_META, FROM_XDP, IS_NULL, IS_RDONLY,
    MEMSET, PROBE_KERNEL, PROBE_KERNEL_STR, PROBE_USER, PROBE_USER_STR, SIZE,
    SLICE, SLICE_RDWR,
};

#[derive(Copy, Clone, Default)]
#[repr(C)]
pub(super) struct Descriptor {
    pub(super) data: u64,
    pub(super) size: u32,
    pub(super) offset: u32,
}

impl Descriptor {
    fn length(self) -> u64 {
        u64::from(self.size & SIZE_MASK)
    }

    fn readonly(self) -> bool {
        self.size & (1 << 31) != 0
    }

    fn kind(self) -> u32 {
        (self.size & !(1 << 31)) >> 28
    }

    fn contains(self, offset: u64, length: u64) -> bool {
        length <= self.length() && offset <= self.length() - length
    }
}

fn errno(value: i32) -> u64 {
    (-i64::from(value)) as u64
}

struct Storage<'a> {
    memory: &'a MemoryContext,
    xdp: Option<XdpBuffer>,
    skb: Option<LinearSkb<'a>>,
}

#[derive(Copy, Clone)]
pub(super) struct LinearSkb<'a> {
    pub(super) context: u64,
    pub(super) data: *mut u8,
    pub(super) length: usize,
    pub(super) readonly: bool,
    pub(super) metadata: Option<(*mut u8, usize)>,
    pub(super) checksum: &'a Cell<Option<u32>>,
}

impl LinearSkb<'_> {
    pub(super) unsafe fn store(
        &self,
        offset: u32,
        source: *const u8,
        length: usize,
        flags: u64,
    ) -> Result<u64, ()> {
        if self.readonly {
            return Err(());
        }
        if flags & !3 != 0 {
            return Ok(errno(libc::EINVAL));
        }
        let offset = offset as usize;
        if offset > i32::MAX as usize
            || offset > self.length
            || length > self.length - offset
        {
            return Ok(errno(libc::EFAULT));
        }
        let destination = unsafe { self.data.add(offset) };
        let old = if flags & 1 != 0 {
            self.checksum.get().map(|sum| {
                (
                    sum,
                    super::skb::checksum_partial(unsafe {
                        core::slice::from_raw_parts(destination, length)
                    }),
                )
            })
        } else {
            None
        };
        unsafe { ptr::copy(source, destination, length) };
        if let Some((sum, old)) = old {
            let next = super::skb::checksum_partial(unsafe {
                core::slice::from_raw_parts(destination, length)
            });
            self.checksum.set(Some(super::skb::checksum_replace(
                sum, old, next, offset,
            )));
        }
        if flags & 2 != 0 {
            unsafe {
                ptr::write_unaligned(
                    (self.context as *mut u8).add(68).cast::<u32>(),
                    0,
                )
            };
        }
        Ok(0)
    }
}

impl Storage<'_> {
    unsafe fn probe(
        &self,
        destination: *mut u8,
        source: u64,
        length: usize,
        string: bool,
        user: bool,
    ) -> Result<u64, ()> {
        unsafe {
            super::linux::probe_copy(
                destination,
                source,
                length,
                string,
                user,
                |address, length| {
                    if user {
                        self.memory.user_address(address, length)
                    } else {
                        self.external(address, length, false)
                            .map(|pointer| pointer.cast_const())
                            .or_else(|| {
                                self.memory.kernel_address(address, length)
                            })
                    }
                },
            )
        }
    }

    unsafe fn external(
        &self,
        address: u64,
        length: usize,
        write: bool,
    ) -> Option<*mut u8> {
        if let Some(pointer) = self.memory.address(address, length) {
            return Some(pointer);
        }
        if let Some(buffer) = self.xdp {
            return unsafe { buffer.address(address, length) };
        }
        if let Some(packet) = self.skb {
            if write && packet.readonly {
                return None;
            }
            for (data, extent) in core::iter::once((packet.data, packet.length))
                .chain(packet.metadata)
            {
                if let Some(offset) = usize::try_from(address)
                    .ok()
                    .and_then(|address| address.checked_sub(data as usize))
                    .filter(|offset| {
                        *offset <= extent && length <= extent - offset
                    })
                {
                    return Some(unsafe { data.add(offset) });
                }
            }
        }
        None
    }

    unsafe fn descriptor(&self, address: u64) -> Result<Descriptor, ()> {
        let pointer = self.memory.address(address, 16).ok_or(())?;
        let descriptor =
            unsafe { ptr::read_unaligned(pointer.cast::<Descriptor>()) };
        if descriptor.data != 0 && !matches!(descriptor.kind(), 1..=5) {
            return Err(());
        }
        Ok(descriptor)
    }

    unsafe fn assign(
        &self,
        address: u64,
        descriptor: Descriptor,
    ) -> Result<(), ()> {
        let pointer = self.memory.address(address, 16).ok_or(())?;
        unsafe {
            ptr::write_unaligned(pointer.cast::<Descriptor>(), descriptor)
        };
        Ok(())
    }

    unsafe fn direct(
        &self,
        descriptor: Descriptor,
        offset: u64,
        length: u64,
    ) -> Result<Option<*mut u8>, ()> {
        if descriptor.data == 0 || !descriptor.contains(offset, length) {
            return Ok(None);
        }
        let offset =
            u64::from(descriptor.offset).checked_add(offset).ok_or(())?;
        match descriptor.kind() {
            1 | 2 => Ok(Some(
                self.memory
                    .address(
                        descriptor.data.checked_add(offset).ok_or(())?,
                        length as usize,
                    )
                    .ok_or(())?,
            )),
            4 => {
                let buffer = self
                    .xdp
                    .filter(|buffer| buffer.context() == descriptor.data)
                    .ok_or(())?;
                Ok(unsafe {
                    buffer.contiguous(offset as usize, length as usize)
                }?)
            }
            3 | 5 => {
                let packet = self
                    .skb
                    .filter(|packet| packet.context == descriptor.data)
                    .ok_or(())?;
                let (data, extent) = if descriptor.kind() == 5 {
                    packet.metadata.ok_or(())?
                } else {
                    (packet.data, packet.length)
                };
                let offset = usize::try_from(offset).map_err(|_| ())?;
                let length = usize::try_from(length).map_err(|_| ())?;
                if offset > extent || length > extent - offset {
                    return Err(());
                }
                Ok(Some(unsafe { data.add(offset) }))
            }
            _ => Err(()),
        }
    }

    unsafe fn transfer(
        &self,
        descriptor: Descriptor,
        offset: u64,
        external: *mut u8,
        length: u64,
        write: bool,
        flags: u64,
    ) -> Result<u64, ()> {
        if descriptor.data == 0
            || write && descriptor.readonly()
            || !write && flags != 0
        {
            return Ok(errno(libc::EINVAL));
        }
        if !descriptor.contains(offset, length) {
            return Ok(errno(libc::E2BIG));
        }
        let at = u64::from(descriptor.offset).checked_add(offset).ok_or(())?;
        if write && descriptor.kind() == 3 {
            let packet = self
                .skb
                .filter(|packet| packet.context == descriptor.data)
                .ok_or(())?;
            return unsafe {
                packet.store(
                    u32::try_from(at).map_err(|_| ())?,
                    external,
                    length as usize,
                    flags,
                )
            };
        }
        if flags != 0 {
            return Ok(errno(libc::EINVAL));
        }
        if descriptor.kind() == 4 {
            let buffer = self
                .xdp
                .filter(|buffer| buffer.context() == descriptor.data)
                .ok_or(())?;
            return unsafe {
                buffer.copy_bytes(at as u32, external, length as u32, write)
            };
        }
        let pointer =
            unsafe { self.direct(descriptor, offset, length) }?.ok_or(())?;
        unsafe {
            if write {
                ptr::copy(external, pointer, length as usize);
            } else {
                ptr::copy(pointer, external, length as usize);
            }
        }
        Ok(0)
    }

    unsafe fn call(
        &self,
        ordinal: u32,
        a: &[u64],
        program: u32,
        context: u64,
    ) -> Result<u64, ()> {
        if matches!(ordinal, 112..=115) {
            let length = a[1] as u32 as usize;
            let destination = if length == 0 {
                core::ptr::NonNull::<u8>::dangling().as_ptr()
            } else {
                unsafe { self.external(a[0], length, true) }.ok_or(())?
            };
            let value = unsafe {
                self.probe(
                    destination,
                    a[2],
                    length,
                    ordinal >= 114,
                    matches!(ordinal, 112 | 114),
                )
            }?;
            if (value as i64) < 0 {
                unsafe { ptr::write_bytes(destination, 0, length) };
            }
            return Ok(value);
        }
        if matches!(ordinal, 197 | FROM_XDP | FROM_SKB | FROM_SKB_META) {
            let (destination, descriptor, error) = if ordinal == 197 {
                let error = if a[1] > u64::from(SIZE_MASK) {
                    libc::E2BIG
                } else if a[2] != 0 {
                    libc::EINVAL
                } else {
                    0
                };
                if error == 0 {
                    self.memory.address(a[0], a[1] as usize).ok_or(())?;
                }
                (
                    a[3],
                    Descriptor {
                        data: a[0],
                        size: (a[1] as u32) | (1 << 28),
                        offset: 0,
                    },
                    error,
                )
            } else if ordinal == FROM_XDP {
                if program != 6 || a[0] != context {
                    return Err(());
                }
                let buffer = self.xdp.ok_or(())?;
                let length = unsafe { buffer.length() }.ok_or(())?;
                if length > SIZE_MASK as usize {
                    return Err(());
                }
                (
                    a[2],
                    Descriptor {
                        data: buffer.context(),
                        size: (length as u32) | (4 << 28),
                        offset: 0,
                    },
                    if a[1] == 0 { 0 } else { libc::EINVAL },
                )
            } else {
                let packet = self
                    .skb
                    .filter(|packet| {
                        packet.context == a[0]
                            && (packet.context == context || program == 32)
                    })
                    .ok_or(())?;
                let (kind, length, readonly) = if ordinal == FROM_SKB_META {
                    if !matches!(program, 3 | 4) {
                        return Err(());
                    }
                    (5, packet.metadata.ok_or(())?.1, false)
                } else {
                    (3, packet.length, packet.readonly)
                };
                if length > SIZE_MASK as usize {
                    return Err(());
                }
                (
                    a[2],
                    Descriptor {
                        data: packet.context,
                        size: length as u32
                            | (kind << 28)
                            | (u32::from(readonly) << 31),
                        offset: 0,
                    },
                    if a[1] == 0 { 0 } else { libc::EINVAL },
                )
            };
            unsafe {
                self.assign(
                    destination,
                    if error == 0 {
                        descriptor
                    } else {
                        Descriptor::default()
                    },
                )
            }?;
            return Ok(if error == 0 { 0 } else { errno(error) });
        }
        if ordinal == 201 || ordinal == 202 {
            let (address, offset, external, length, write) = if ordinal == 201 {
                (a[2], a[3], a[0], a[1], false)
            } else {
                (a[0], a[1], a[2], a[3], true)
            };
            let descriptor = unsafe { self.descriptor(address) }?;
            let external = unsafe {
                self.external(
                    external,
                    usize::try_from(length).map_err(|_| ())?,
                    !write,
                )
            }
            .ok_or(())?;
            return unsafe {
                self.transfer(descriptor, offset, external, length, write, a[4])
            };
        }
        let mut descriptor = unsafe { self.descriptor(a[0]) }?;
        match ordinal {
            PROBE_KERNEL | PROBE_KERNEL_STR | PROBE_USER | PROBE_USER_STR => {
                let string =
                    matches!(ordinal, PROBE_KERNEL_STR | PROBE_USER_STR);
                let user = matches!(ordinal, PROBE_USER | PROBE_USER_STR);
                if !descriptor.readonly()
                    && let Some(destination) =
                        unsafe { self.direct(descriptor, a[1], a[2]) }?
                {
                    return unsafe {
                        self.probe(
                            destination,
                            a[3],
                            a[2] as usize,
                            string,
                            user,
                        )
                    };
                }
                if !descriptor.contains(a[1], a[2]) {
                    return Ok(errno(libc::E2BIG));
                }
                let mut buffer = [0u8; 256];
                let mut offset = 0;
                while offset < a[2] {
                    let chunk = (a[2] - offset).min(buffer.len() as u64);
                    let source = a[3].checked_add(offset).ok_or(())?;
                    let count = unsafe {
                        self.probe(
                            buffer.as_mut_ptr(),
                            source,
                            chunk as usize,
                            string,
                            user,
                        )
                    }?;
                    if (count as i64) < 0 {
                        return Ok(count);
                    }
                    let written = if string { count } else { chunk };
                    let error = unsafe {
                        self.transfer(
                            descriptor,
                            a[1] + offset,
                            buffer.as_mut_ptr(),
                            written,
                            true,
                            0,
                        )
                    }?;
                    if error != 0 {
                        return Ok(error);
                    }
                    if string && (count < chunk || chunk == 1) {
                        return Ok(offset + count);
                    }
                    offset += if string { chunk - 1 } else { chunk };
                }
                Ok(if string { offset } else { 0 })
            }
            IS_NULL => Ok(u64::from(descriptor.data == 0)),
            IS_RDONLY => {
                Ok(u64::from(descriptor.data != 0 && descriptor.readonly()))
            }
            SIZE => Ok(if descriptor.data == 0 {
                errno(libc::EINVAL)
            } else {
                descriptor.length()
            }),
            CLONE => {
                unsafe {
                    self.assign(
                        a[1],
                        if descriptor.data == 0 {
                            Descriptor::default()
                        } else {
                            descriptor
                        },
                    )
                }?;
                Ok(if descriptor.data == 0 {
                    errno(libc::EINVAL)
                } else {
                    0
                })
            }
            ADJUST => {
                if descriptor.data == 0 || a[1] > a[2] {
                    return Ok(errno(libc::EINVAL));
                }
                if a[2] > descriptor.length() {
                    return Ok(errno(libc::ERANGE));
                }
                descriptor.offset =
                    descriptor.offset.checked_add(a[1] as u32).ok_or(())?;
                descriptor.size =
                    (descriptor.size & !SIZE_MASK) | (a[2] - a[1]) as u32;
                unsafe { self.assign(a[0], descriptor) }?;
                Ok(0)
            }
            203 | SLICE | SLICE_RDWR => {
                let length = if ordinal == 203 { a[2] } else { a[3] };
                if ordinal != SLICE && descriptor.readonly()
                    || ordinal == 203 && matches!(descriptor.kind(), 3..=5)
                {
                    return Ok(0);
                }
                if let Some(pointer) =
                    unsafe { self.direct(descriptor, a[1], length) }?
                {
                    return Ok(pointer as u64);
                }
                if ordinal == 203
                    || a[2] == 0
                    || descriptor.data == 0
                    || !descriptor.contains(a[1], length)
                {
                    return Ok(0);
                }
                let buffer = self
                    .xdp
                    .filter(|buffer| {
                        descriptor.kind() == 4
                            && buffer.context() == descriptor.data
                    })
                    .ok_or(())?;
                let destination =
                    self.memory.address(a[2], length as usize).ok_or(())?;
                let offset =
                    u64::from(descriptor.offset).checked_add(a[1]).ok_or(())?;
                unsafe {
                    buffer.copy_span(
                        offset as usize,
                        destination,
                        length as usize,
                        false,
                    )
                }?;
                Ok(a[2])
            }
            COPY => {
                let source = unsafe { self.descriptor(a[2]) }?;
                let src = unsafe { self.direct(source, a[3], a[4]) }?;
                let dst = if descriptor.readonly() {
                    None
                } else {
                    unsafe { self.direct(descriptor, a[1], a[4]) }?
                };
                if let (Some(src), Some(dst)) = (src, dst) {
                    unsafe { ptr::copy(src, dst, a[4] as usize) };
                    return Ok(0);
                }
                if let Some(src) = src {
                    return unsafe {
                        self.transfer(descriptor, a[1], src, a[4], true, 0)
                    };
                }
                if let Some(dst) = dst {
                    return unsafe {
                        self.transfer(source, a[3], dst, a[4], false, 0)
                    };
                }
                if !descriptor.contains(a[1], a[4])
                    || !source.contains(a[3], a[4])
                {
                    return Ok(errno(libc::E2BIG));
                }
                let mut buffer = [0u8; 256];
                let mut at = 0;
                while at < a[4] {
                    let length = (a[4] - at).min(256);
                    let error = unsafe {
                        self.transfer(
                            source,
                            a[3] + at,
                            buffer.as_mut_ptr(),
                            length,
                            false,
                            0,
                        )
                    }?;
                    if error != 0 {
                        return Ok(error);
                    }
                    let error = unsafe {
                        self.transfer(
                            descriptor,
                            a[1] + at,
                            buffer.as_mut_ptr(),
                            length,
                            true,
                            0,
                        )
                    }?;
                    if error != 0 {
                        return Ok(error);
                    }
                    at += length;
                }
                Ok(0)
            }
            MEMSET => {
                if !descriptor.readonly()
                    && let Some(pointer) =
                        unsafe { self.direct(descriptor, a[1], a[2]) }?
                {
                    unsafe {
                        ptr::write_bytes(pointer, a[3] as u8, a[2] as usize)
                    };
                    return Ok(0);
                }
                if descriptor.readonly() {
                    return Ok(errno(libc::EINVAL));
                }
                if !descriptor.contains(a[1], a[2]) {
                    return Ok(errno(libc::E2BIG));
                }
                let mut buffer = [a[3] as u8; 256];
                let mut at = 0;
                while at < a[2] {
                    let length = (a[2] - at).min(256);
                    let error = unsafe {
                        self.transfer(
                            descriptor,
                            a[1] + at,
                            buffer.as_mut_ptr(),
                            length,
                            true,
                            0,
                        )
                    }?;
                    if error != 0 {
                        return Ok(error);
                    }
                    at += length;
                }
                Ok(0)
            }
            _ => Err(()),
        }
    }
}

pub(super) unsafe fn dispatch(
    ordinal: u32,
    arguments: &[u64],
    memory: &MemoryContext,
    xdp: Option<XdpBuffer>,
    skb: Option<LinearSkb<'_>>,
    program: u32,
    context: u64,
) -> Option<Result<u64, ()>> {
    if !matches!(ordinal,112..=115|197|201..=203|FROM_XDP..=PROBE_USER_STR) {
        return None;
    }
    Some(unsafe {
        Storage { memory, xdp, skb }.call(ordinal, arguments, program, context)
    })
}
