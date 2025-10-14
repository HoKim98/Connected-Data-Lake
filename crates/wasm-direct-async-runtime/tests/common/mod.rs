pub(crate) mod rt;

use std::{mem, slice};

#[allow(dead_code)]
#[derive(Clone, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Message<'a> {
    pub int: i32,
    pub str: &'a str,
    pub string: String,
}

#[allow(dead_code)]
impl Message<'static> {
    pub fn sample() -> Self {
        Self {
            int: 42,
            str: "foo",
            string: String::from("bar"),
        }
    }

    pub const fn as_bytes(&self) -> &[u8] {
        let data = (self as *const Self).cast();
        let len = size_of::<Self>();
        // SAFETY: Valid ptr and size
        unsafe { slice::from_raw_parts(data, len) }
    }

    pub unsafe fn from_bytes_unchecked(bytes: &[mem::MaybeUninit<u8>]) -> &Self {
        let ptr: *const Self = bytes.as_ptr().cast();
        {
            let len = bytes.len();
            assert_eq!(len, size_of::<Self>())
        }
        // SAFETY: The caller should take care of the safety.
        unsafe { ptr.as_ref().unwrap() }
    }
}
