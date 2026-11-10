use core::{ffi::c_void, mem, slice};

use crate::{
    dylib::abi::CURRENT_GUEST,
    edma::link::LinkOptions,
    error::{Error, ErrorKind, bail},
    primitive::Primitive,
    result::Result,
    time::Duration,
};

use super::consts;

const RANDOM_CHUNK_SIZE: usize = 256;

impl crate::builtins::clock::Clock for super::Blocking {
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

fn read_random(dst: &mut [u8]) -> Result<usize> {
    cfg_select! {
        any(target_os = "android", target_os = "linux") => {
            let ret = unsafe {
                ::libc::getrandom(
                    dst.as_mut_ptr().cast::<c_void>(),
                    dst.len(),
                    0,
                )
            };
            if ret < 0 {
                Err(Error::last_os_error())
            } else {
                Ok(ret.cast_unsigned())
            }
        }
        any(
            target_os = "dragonfly",
            target_os = "freebsd",
            target_os = "haiku",
            target_os = "macos",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "solaris"
        ) => {
            let ret = unsafe {
                ::libc::getentropy(dst.as_mut_ptr().cast::<c_void>(), dst.len())
            };
            if ret < 0 {
                Err(Error::last_os_error())
            } else {
                Ok(dst.len())
            }
        }
        _ => {
            bail!(Unsupported, "random source unavailable: {} bytes", dst.len())
        }
    }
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
    let clock_id = consts::CLOCK_REALTIME;
    let mut timespec = mem::MaybeUninit::uninit();
    let tp = timespec.as_mut_ptr();
    let handle = move || unsafe {
        // SAFETY: Valid parameters
        ::libc::clock_gettime(clock_id, tp)
    };
    super::asyncify::AsyncifyBuilder::default()
        .repeat(handle)
        .return_ok()
        .block_once()?;

    // Return
    // SAFETY: The output is ready.
    let timespec = unsafe { timespec.assume_init() };
    Ok(Duration {
        secs: timespec.tv_sec,
        // SAFETY: `tv_nsec` is the sub-second part of a timestamp, which the
        // kernel keeps below one second and an `i32` therefore holds whole.
        nsecs: unsafe { timespec.tv_nsec.to_i32_unchecked() },
    })
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::vec::Vec;

    use super::*;

    #[test]
    fn random_fill_is_bounded_and_retries_interrupts() {
        let mut calls = Vec::new();
        let mut interrupted = true;
        let mut output = [0; RANDOM_CHUNK_SIZE * 2 + 1];

        fill_random_with(&mut output, |chunk| {
            calls.push(chunk.len());
            if interrupted {
                interrupted = false;
                return Err(ErrorKind::Interrupted.into());
            }
            chunk.fill(0x5a);
            Ok(chunk.len())
        })
        .unwrap();

        assert_eq!(
            calls,
            [RANDOM_CHUNK_SIZE, RANDOM_CHUNK_SIZE, RANDOM_CHUNK_SIZE, 1,]
        );
        assert!(output.iter().all(|byte| *byte == 0x5a));
    }

    #[test]
    fn random_fill_propagates_errors() {
        let mut output = [0; 1];
        let error = fill_random_with(&mut output, |_| {
            Err(ErrorKind::PermissionDenied.into())
        })
        .unwrap_err();

        assert_eq!(error.kind(), &ErrorKind::PermissionDenied);
    }

    #[test]
    fn zero_length_raw_fill_skips_pointer_validation() {
        unsafe { fill_random_raw(::core::ptr::null_mut(), 0) }.unwrap();
    }
}
