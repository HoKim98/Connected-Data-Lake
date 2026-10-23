//! Linux scalar helpers for a synchronous native invocation.

#[cfg(target_arch = "x86_64")]
use super::NativeHelper;
use core::ffi::c_void;
#[cfg(target_arch = "x86_64")]
use std::string::String;

/// Explicit storage backing kernel-address operands in a native invocation.
#[cfg(target_arch = "x86_64")]
pub struct MemoryContext {
    data: *mut u8,
    data_length: usize,
    stack: *mut u8,
    stack_length: usize,
    helper: Option<NativeHelper>,
    helper_owner: *mut c_void,
}

#[cfg(target_arch = "x86_64")]
impl MemoryContext {
    /// # Safety
    /// Both regions contain initialized bytes and remain exclusively owned
    /// throughout every synchronous invocation using this context. The
    /// delegate and its owner meet `NativeHelper`'s requirements. These
    /// regions represent kernel memory; converted context layouts belong
    /// outside the supplied regions.
    pub unsafe fn new(
        data: *mut u8,
        data_length: usize,
        stack: *mut u8,
        stack_length: usize,
        helper: Option<NativeHelper>,
        helper_owner: *mut c_void,
    ) -> Result<Self, String> {
        let data_end = (data as usize)
            .checked_add(data_length)
            .ok_or("data extent overflow")?;
        let stack_end = (stack as usize)
            .checked_add(stack_length)
            .ok_or("stack extent overflow")?;
        if (data.is_null() && data_length != 0)
            || stack.is_null()
            || ((data as usize) < stack_end && (stack as usize) < data_end)
        {
            return Err("kernel memory storage ownership".into());
        }
        Ok(Self {
            data,
            data_length,
            stack,
            stack_length,
            helper,
            helper_owner,
        })
    }

    pub(super) fn address(
        &self,
        address: u64,
        length: usize,
    ) -> Option<*mut u8> {
        let address = usize::try_from(address).ok()?;
        for (base, size) in [
            (self.data, self.data_length),
            (self.stack, self.stack_length),
        ] {
            if base.is_null() {
                continue;
            }
            if let Some(offset) = address.checked_sub(base as usize) {
                if offset <= size && length <= size - offset {
                    // SAFETY: new's caller retains the full allocation.
                    return Some(unsafe { base.add(offset) });
                }
            }
        }
        None
    }
}

/// Implements kernel reads over explicit owned storage and forwards other
/// helpers.
///
/// # Safety
/// The owner points to a live `MemoryContext` meeting its constructor's
/// requirements. Arguments holds five words and status is writable.
#[cfg(target_arch = "x86_64")]
pub unsafe extern "C" fn memory_helper(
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
    let owner = unsafe { &*owner.cast::<MemoryContext>() };
    if matches!(ordinal, 105 | 106) {
        let args = unsafe { core::slice::from_raw_parts(arguments, 5) };
        let Some(destination) = owner.address(args[3], 8) else {
            unsafe {
                *status = 5;
            }
            return 0;
        };
        unsafe {
            core::ptr::write_unaligned(destination.cast::<u64>(), 0);
        }
        let Ok(length) = usize::try_from(args[1]) else {
            unsafe {
                *status = 5;
            }
            return 0;
        };
        if length == 0
            || args[2] & !31 != 0
            || !matches!(args[2], 0 | 8 | 10 | 16)
        {
            return (-libc::EINVAL as i64) as u64;
        }
        let Some(source) = owner.address(args[0], length) else {
            unsafe {
                *status = 5;
            }
            return 0;
        };
        let bytes = unsafe { core::slice::from_raw_parts(source, length) };
        match parse_number(bytes, args[2] as u32, ordinal == 105) {
            Ok((value, consumed)) => {
                unsafe {
                    core::ptr::write_unaligned(
                        destination.cast::<u64>(),
                        value,
                    );
                }
                consumed as u64
            }
            Err(errno) => (-errno as i64) as u64,
        }
    } else if ordinal != 113 {
        return match owner.helper {
            Some(helper) => unsafe {
                helper(owner.helper_owner, ordinal, arguments, status)
            },
            None => {
                unsafe {
                    *status = 4;
                }
                0
            }
        };
    } else {
        let size = unsafe { *arguments.add(1) } as u32 as usize;
        let destination = unsafe { *arguments };
        let source = unsafe { *arguments.add(2) };
        let Some(mut destination) = owner.address(destination, size) else {
            unsafe {
                *status = 5;
            }
            return 0;
        };
        if source == 0 {
            // x86-64 rejects the user address range before touching source
            // bytes.
            unsafe {
                core::ptr::write_bytes(destination, 0, size);
            }
            return (-libc::ERANGE as i64) as u64;
        }
        let Some(mut source) = owner.address(source, size) else {
            // An external kernel address requires a backing region from the
            // owner.
            unsafe {
                *status = 4;
            }
            return 0;
        };
        let mut remaining = size;
        // x86-64 kernel nofault copies proceed forward in 8/4/2/1-byte units.
        // Reading each unit before writing also preserves overlapping-source
        // effects.
        for width in [8, 4, 2, 1] {
            while remaining >= width {
                unsafe {
                    match width {
                        8 => core::ptr::write_unaligned(
                            destination.cast::<u64>(),
                            core::ptr::read_unaligned(source.cast::<u64>()),
                        ),
                        4 => core::ptr::write_unaligned(
                            destination.cast::<u32>(),
                            core::ptr::read_unaligned(source.cast::<u32>()),
                        ),
                        2 => core::ptr::write_unaligned(
                            destination.cast::<u16>(),
                            core::ptr::read_unaligned(source.cast::<u16>()),
                        ),
                        _ => *destination = *source,
                    }
                    source = source.add(width);
                    destination = destination.add(width);
                }
                remaining -= width;
            }
        }
        0
    }
}

fn parse_number(
    bytes: &[u8],
    mut radix: u32,
    signed: bool,
) -> Result<(u64, usize), i32> {
    let mut at = 0;
    while bytes
        .get(at)
        .is_some_and(|byte| matches!(byte, 9..=13 | 32))
    {
        at += 1;
    }
    let negative = bytes.get(at) == Some(&b'-');
    at += usize::from(negative);
    let end = at.saturating_add(63).min(bytes.len());
    let hexadecimal = bytes.get(at) == Some(&b'0')
        && bytes
            .get(at + 1)
            .is_some_and(|byte| matches!(byte, b'x' | b'X'));
    if radix == 0 {
        radix =
            if hexadecimal && at + 2 < end && bytes[at + 2].is_ascii_hexdigit()
            {
                16
            } else if bytes.get(at) == Some(&b'0') {
                8
            } else {
                10
            };
    }
    if radix == 16 && hexadecimal {
        at += 2;
    }
    let first = at;
    let mut value = 0u64;
    while at < end {
        let digit = match bytes[at] {
            b'0'..=b'9' => bytes[at] - b'0',
            b'a'..=b'f' => bytes[at] - b'a' + 10,
            b'A'..=b'F' => bytes[at] - b'A' + 10,
            _ => break,
        } as u32;
        if digit >= radix {
            break;
        }
        value = value
            .checked_mul(radix as u64)
            .and_then(|value| value.checked_add(digit as u64))
            .ok_or(libc::ERANGE)?;
        at += 1;
    }
    if at == first || negative && !signed {
        return Err(libc::EINVAL);
    }
    if signed && value > i64::MAX as u64 + u64::from(negative) {
        return Err(libc::ERANGE);
    }
    Ok((
        if negative {
            value.wrapping_neg()
        } else {
            value
        },
        at,
    ))
}

pub(super) fn checksum_difference(from: &[u8], to: &[u8], seed: u32) -> u64 {
    let fold32 = |mut sum: u64| {
        while sum > u32::MAX as u64 {
            sum = (sum & u32::MAX as u64) + (sum >> 32);
        }
        sum as u32
    };
    let partial = |bytes: &[u8], seed: u32| {
        let mut sum = seed as u64;
        for pair in bytes.chunks(2) {
            sum += u16::from_le_bytes([
                pair[0],
                pair.get(1).copied().unwrap_or(0),
            ]) as u64;
        }
        fold32(sum)
    };
    let sum = match (from.is_empty(), to.is_empty()) {
        (true, true) => seed,
        (true, false) => partial(to, seed),
        (false, true) => !partial(from, !seed),
        (false, false) => {
            fold32(partial(to, seed) as u64 + (!partial(from, 0)) as u64)
        }
    };
    let folded = (sum & 0xffff) + (sum >> 16);
    ((folded & 0xffff) + (folded >> 16)) as u64
}

pub struct ScalarContext {
    pub program_type: u32,
    pub context_address: u64,
    pub cgroup_classid: Option<u32>,
}

/// Supplies Linux scalar helpers from the invocation and operating system.
///
/// # Safety
/// The dispatcher supplies live arguments and a writable status cell. For
/// helper 17, a non-null owner points to a live `ScalarContext`. The caller
/// supplies its task or socket class ID for the selected execution context.
pub unsafe extern "C" fn scalar_helper(
    owner: *mut c_void,
    ordinal: u32,
    arguments: *const u64,
    status: *mut u32,
) -> u64 {
    if ordinal == 8 {
        #[cfg(target_os = "linux")]
        {
            let cpu = unsafe { libc::sched_getcpu() };
            if cpu >= 0 {
                return cpu as u64;
            }
        }
        unsafe {
            *status = 4;
        }
        return 0;
    }
    if ordinal == 14 {
        return (unsafe { libc::getpid() } as u64) << 32
            | (unsafe { libc::syscall(libc::SYS_gettid) } as u32 as u64);
    }
    if ordinal == 15 {
        return (unsafe { libc::getgid() } as u64) << 32
            | unsafe { libc::getuid() } as u64;
    }
    if ordinal == 5 {
        let mut clock = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        let outcome =
            unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut clock) };
        let value = u64::try_from(clock.tv_sec)
            .ok()
            .and_then(|s| s.checked_mul(1_000_000_000))
            .and_then(|n| {
                u64::try_from(clock.tv_nsec)
                    .ok()
                    .and_then(|s| n.checked_add(s))
            });
        if outcome == 0 {
            if let Some(value) = value {
                return value;
            }
        }
        unsafe {
            *status = 5;
        }
        return 0;
    }
    if ordinal == 17 {
        if owner.is_null() {
            unsafe {
                *status = 4;
            }
            return 0;
        }
        let context = unsafe { &*owner.cast::<ScalarContext>() };
        if matches!(context.program_type, 3 | 4 | 10 | 11 | 12)
            && unsafe { *arguments } != context.context_address
        {
            unsafe {
                *status = 5;
            }
            return 0;
        }
        if let Some(classid) = context.cgroup_classid {
            return classid as u64;
        }
        unsafe {
            *status = 4;
        }
        return 0;
    }
    if ordinal != 7 {
        // SAFETY: The dispatcher supplies this live status cell.
        unsafe {
            *status = 4;
        }
        return 0;
    }
    let mut bytes = [0u8; 4];
    let mut offset = 0;
    while offset < bytes.len() {
        // SAFETY: The writable suffix lies inside the local byte array.
        let n = unsafe {
            libc::getrandom(
                bytes[offset..].as_mut_ptr().cast(),
                bytes.len() - offset,
                0,
            )
        };
        if n < 0
            && std::io::Error::last_os_error().raw_os_error()
                == Some(libc::EINTR)
        {
            continue;
        }
        if n <= 0 {
            // SAFETY: The dispatcher supplies this live status cell.
            unsafe {
                *status = 5;
            }
            return 0;
        }
        offset += n as usize;
    }
    u32::from_ne_bytes(bytes) as u64
}
