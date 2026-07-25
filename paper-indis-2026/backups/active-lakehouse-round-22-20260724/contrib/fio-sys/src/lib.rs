#![allow(clippy::missing_safety_doc)]
#![allow(non_camel_case_types)]
#![allow(non_snake_case)]
#![allow(non_upper_case_globals)]
#![allow(unsafe_op_in_unsafe_fn)]
#![feature(const_default)]
#![feature(const_trait_impl)]

// bindgen
include!(concat!(env!("OUT_DIR"), "/bindings.rs"));

macro_rules! derive_default_zeroed {
    ( $ty:ty ) => {
        const impl Default for $ty {
            fn default() -> Self {
                let s = ::core::mem::MaybeUninit::<Self>::zeroed();
                unsafe { s.assume_init() }
            }
        }
    };
}

derive_default_zeroed!(fio_option);
derive_default_zeroed!(flist_head);
derive_default_zeroed!(ioengine_ops);

#[inline]
pub unsafe fn fio_ro_check(td: *const thread_data, io_u: *mut io_u) {
    let td = td.as_ref_unchecked();
    let io_u = io_u.as_ref_unchecked();
    assert!(
        (io_u.ddir != fio_ddir::DDIR_WRITE || td_write(td))
            && !(io_u.ddir == fio_ddir::DDIR_TRIM
                && !(td_trim(td) || td.trim_verify)),
    );

    /*
     * The last line above allows trim operations during trim/verify
     * workloads. For these workloads we cannot simply set the trim bit for
     * the thread's ddir because then fio would assume that
     * ddir={trimewrite, randtrimwrite}.
     */
}

#[inline]
const unsafe fn td_trim(td: *const thread_data) -> bool {
    unsafe { (*td).o.td_ddir & td_ddir::TD_DDIR_TRIM != 0 }
}

#[inline]
const unsafe fn td_write(td: *const thread_data) -> bool {
    unsafe { (*td).o.td_ddir & td_ddir::TD_DDIR_WRITE != 0 }
}
