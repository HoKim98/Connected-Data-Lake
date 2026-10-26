use core::slice;

use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
};

use crate::{
    dylib::abi::CURRENT_GUEST,
    edma::link::LinkOptions,
    error::{ErrorKind, bail},
    primitive::{Primitive, U64Primitive},
    result::Result,
    time::Duration,
};

impl crate::builtins::clock::Clock for super::LocalIocp {
    const __FILL_RANDOM_RAW_OPTIONS: LinkOptions = LinkOptions::FORCE_BLOCKING;
    const __WALL_CLOCK_NOW_RAW_OPTIONS: LinkOptions =
        LinkOptions::FORCE_BLOCKING;

    #[inline]
    async unsafe fn fill_random_raw(
        &self,
        dst_ptr: *mut u8,
        dst_len: u64,
    ) -> Result<()> {
        unsafe { self::fill_random_raw(dst_ptr, dst_len) }
    }

    #[inline]
    async unsafe fn wall_clock_now_raw(&self) -> Result<Duration> {
        self::wall_clock_now_raw()
    }
}

const RANDOM_CHUNK_SIZE: usize = 256;

#[inline]
fn fill_random(dst: &mut [u8]) -> Result<()> {
    fill_random_with(dst, read_random)
}

fn fill_random_with<F>(dst: &mut [u8], mut read: F) -> Result<()>
where
    F: FnMut(&mut [u8]) -> Result<usize>,
{
    let mut filled = 0;
    while filled < dst.len() {
        let end = dst.len().min(filled.saturating_add(RANDOM_CHUNK_SIZE));
        let chunk = &mut dst[filled..end];
        match read(chunk) {
            Ok(0) => bail!(UnexpectedEof, "random source returned no data"),
            Ok(read) if read > chunk.len() => {
                bail!(InvalidData, "random source overfilled the destination")
            }
            Ok(read) => filled = filled.saturating_add(read),
            Err(error) if matches!(error.kind(), ErrorKind::Interrupted) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

#[inline]
pub(crate) unsafe fn fill_random_raw(
    dst_ptr: *mut u8,
    dst_len: u64,
) -> Result<()> {
    if dst_len == 0 {
        return Ok(());
    }
    let dst_len = match dst_len.try_to_usize() {
        Some(dst_len) => dst_len,
        None => bail!(InvalidInput, "random destination too large"),
    };

    // Validate the guest memory boundary.
    // SAFETY: impl u8: Copy
    unsafe { CURRENT_GUEST.map_slice_with_ptr(dst_ptr, dst_len)? };

    // SAFETY: The guest memory boundary and length are validated above.
    let dst = unsafe { slice::from_raw_parts_mut(dst_ptr, dst_len) };
    fill_random(dst)
}

#[inline]
pub(crate) fn wall_clock_now_raw() -> Result<Duration> {
    use crate::primitive::SplitPrimitive;
    let mut timespec = core::mem::MaybeUninit::uninit();
    unsafe {
        windows_sys::Win32::System::SystemInformation::GetSystemTimeAsFileTime(
            timespec.as_mut_ptr(),
        )
    };
    let timespec = unsafe { timespec.assume_init() };
    let ticks =
        u64::from_halves(timespec.dwHighDateTime, timespec.dwLowDateTime);
    Ok(Duration::new_unchecked(
        (ticks / 10_000_000).to_i64() - 11_644_473_600,
        ((ticks % 10_000_000) * 100).try_to_i32().unwrap(),
    ))
}

fn read_random(dst: &mut [u8]) -> Result<usize> {
    let ret = unsafe {
        BCryptGenRandom(
            core::ptr::null_mut(),
            dst.as_mut_ptr(),
            dst.len().try_to_u32().unwrap(),
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if ret < 0 {
        Err(ErrorKind::Other.into())
    } else {
        Ok(dst.len())
    }
}
