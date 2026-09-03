#[cfg(all(feature = "std", feature = "sys", unix))]
use crate::error::{Error, bail};
use crate::result::Result;

pub const STACK_ALIGN_EXP: usize = cfg_select! {
    target_family = "wasm" => 4, // 16
    any(target_arch = "x86_64", target_arch = "aarch64") => 4, // 16
    target_arch = "x86" => 2, // 4
    _ => match option_env!("STACK_ALIGN_EXP") {
        None | Some("4") => 4, // 16
        _ => panic!("unsupported stack alignment"),
    },
};

pub const STACK_ALIGN_MASK: usize = STACK_ALIGN - 1;
pub const STACK_ALIGN: usize = 1 << STACK_ALIGN_EXP; // 16

#[inline]
pub const fn is_stack_align(value: usize) -> bool {
    value & STACK_ALIGN_MASK == 0
}

#[inline]
pub const fn stack_align(value: usize) -> usize {
    value & !STACK_ALIGN_MASK
}

#[inline]
pub const fn stack_align_upper(value: usize) -> usize {
    value.next_multiple_of(STACK_ALIGN)
}

/// How many bytes of stack this host lends one thread, where it says.
///
/// A figure and never a ceiling: two runs of one binary on one kernel answer
/// differently, because the limit is inherited from whoever started the
/// process and a thread spawned with its own attribute carries a third
/// answer. So this is asked and never written down, and a caller that needs
/// the number holds what it was answered rather than a constant that agreed
/// on the day it was written.
///
/// Absent where the host states no limit. That is one answer and not a
/// failure: a stack the kernel lets grow until it meets another mapping has
/// no length to report, and a figure invented for it would be a bound nothing
/// enforces.
#[inline]
pub fn stack_bytes() -> Result<Option<usize>> {
    cfg_select! {
        all(feature = "std", feature = "sys", unix) => {
            let mut limit = ::core::mem::MaybeUninit::<::libc::rlimit>::uninit();
            // SAFETY: the call fills the whole structure or answers a failure, and the
            // resource is one this platform defines.
            let answered =
                unsafe { ::libc::getrlimit(::libc::RLIMIT_STACK, limit.as_mut_ptr()) };
            if answered != 0 {
                return Err(Error::last_os_error());
            }
            // SAFETY: the call answered success, which is what fills the structure.
            let limit = unsafe { limit.assume_init() };
            if limit.rlim_cur == ::libc::RLIM_INFINITY {
                return Ok(None);
            }
            match usize::try_from(limit.rlim_cur) {
                Err(_) => bail!(
                    InvalidData,
                    "this host lends a stack wider than one address"
                ),
                Ok(bytes) => Ok(Some(bytes)),
            }
        },
        _ => Ok(None),
    }
}

/// The widest stack this host would lend if a caller raised its own limit.
///
/// The companion of [`stack_bytes`], which reports what is lent now. A caller
/// that wants more asks this first, because a request past it is refused by
/// the kernel rather than granted quietly at some smaller size.
///
/// Absent where the host states no ceiling, for the same reason
/// [`stack_bytes`] is.
#[inline]
pub fn stack_bytes_upper() -> Result<Option<usize>> {
    cfg_select! {
        all(feature = "std", feature = "sys", unix) => {
            let mut limit = ::core::mem::MaybeUninit::<::libc::rlimit>::uninit();
            // SAFETY: the call fills the whole structure or answers a failure, and the
            // resource is one this platform defines.
            let answered =
                unsafe { ::libc::getrlimit(::libc::RLIMIT_STACK, limit.as_mut_ptr()) };
            if answered != 0 {
                return Err(Error::last_os_error());
            }
            // SAFETY: the call answered success, which is what fills the structure.
            let limit = unsafe { limit.assume_init() };
            if limit.rlim_max == ::libc::RLIM_INFINITY {
                return Ok(None);
            }
            match usize::try_from(limit.rlim_max) {
                Err(_) => bail!(
                    InvalidData,
                    "this host would lend a stack wider than one address"
                ),
                Ok(bytes) => Ok(Some(bytes)),
            }
        },
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stack_align() {
        assert!(is_stack_align(0));
        assert!(!is_stack_align(1));
        assert!(!is_stack_align(15));
        assert!(is_stack_align(16));
        assert!(!is_stack_align(17));

        assert_eq!(stack_align(0), 0);
        assert_eq!(stack_align(1), 0);
        assert_eq!(stack_align(15), 0);
        assert_eq!(stack_align(16), 16);
        assert_eq!(stack_align(17), 16);

        assert_eq!(stack_align_upper(0), 0);
        assert_eq!(stack_align_upper(1), 16);
        assert_eq!(stack_align_upper(15), 16);
        assert_eq!(stack_align_upper(16), 16);
        assert_eq!(stack_align_upper(17), 32);
    }

    #[test]
    fn a_lent_stack_is_never_wider_than_one_this_host_would_lend() {
        let lent =
            stack_bytes().expect("the host refused to say what it lends");
        let widest = stack_bytes_upper()
            .expect("the host refused to say what it would lend");
        match (lent, widest) {
            (Some(lent), Some(widest)) => assert!(lent <= widest),
            (Some(_), None) => (),
            (None, _) => (),
        }
    }

    #[test]
    fn a_lent_stack_holds_whole_alignments() {
        if let Some(bytes) = stack_bytes().expect("the host refused to say") {
            assert!(is_stack_align(bytes));
        }
    }
}
