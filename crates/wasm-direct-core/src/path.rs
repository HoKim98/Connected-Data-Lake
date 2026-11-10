use core::{
    ffi::{CStr, c_char},
    fmt, ops,
};

/// A Unix-like file path based on [`CStr`] with length.
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct Path {
    slice: CStr,
}

impl fmt::Debug for Path {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s: &str = self;
        s.fmt(f)
    }
}

const impl ops::Deref for Path {
    type Target = str;

    #[inline]
    fn deref(&self) -> &Self::Target {
        unsafe { str::from_utf8_unchecked(self.slice.to_bytes()) }
    }
}

impl Path {
    /// Returns the inner pointer to this C string.
    #[inline]
    pub const fn as_ptr(&self) -> *const c_char {
        self.slice.as_ptr()
    }

    /// Returns the file name.
    pub const fn file_name(&self) -> Option<&str> {
        let bytes = self.slice.to_bytes();
        let mut end = self.len_without_nul();
        let mut index = end - 1;
        loop {
            // Find a delimiter
            if bytes[index] == b'/' {
                if end == index {
                    // Skip the trailing slash
                    end -= 1;
                } else {
                    let v = &bytes[(index + 1)..end];
                    // SAFETY: Valid file name
                    break Some(unsafe { str::from_utf8_unchecked(v) });
                }
            }

            // Terminate
            if index == 0 {
                break None;
            }

            // Step
            index -= 1;
        }
    }

    /// Returns the length of string, containing the trailing `\0`.
    #[inline]
    pub const fn len_with_nul(&self) -> usize {
        self.slice.to_bytes_with_nul().len()
    }

    /// Returns the length of string, excluding the trailing `\0`.
    #[inline]
    pub const fn len_without_nul(&self) -> usize {
        self.slice.to_bytes().len()
    }

    /// Returns the base directory path if exists.
    pub fn parent(&self) -> Option<&str> {
        let bytes = self.slice.to_bytes();
        let mut end = self.len_without_nul();
        let mut index = end - 1;
        loop {
            // Terminate
            if index == 0 {
                break None;
            }

            // Find a delimiter
            if bytes[index] == b'/' {
                if end == index {
                    // Skip the trailing slash
                    end -= 1;
                } else {
                    let v = &bytes[..index];
                    // SAFETY: Valid file name
                    break Some(unsafe { str::from_utf8_unchecked(v) });
                }
            }

            // Step
            index -= 1;
        }
    }
}

cfg_select! {
    feature = "alloc" => {
        extern crate alloc;

        use alloc::{ffi::CString, string::String, vec::Vec};
        use core::mem;

        use crate::{error::Error, result::Result};

        /// A Unix-like owned file path based on [`CString`] with length.
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[repr(transparent)]
        pub struct PathBuf {
            slice: CString,
        }

        impl fmt::Debug for PathBuf {
            #[inline]
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                let s: &str = self;
                s.fmt(f)
            }
        }

        impl ops::Deref for PathBuf {
            type Target = Path;

            #[inline]
            fn deref(&self) -> &Self::Target {
                unsafe { mem::transmute::<&CStr, &Path>(&self.slice) }
            }
        }

        impl TryFrom<&[u8]> for PathBuf {
            type Error = Error;

            #[inline]
            fn try_from(s: &[u8]) -> Result<Self> {
                Self::try_new(s)
            }
        }

        impl TryFrom<&str> for PathBuf {
            type Error = Error;

            #[inline]
            fn try_from(s: &str) -> Result<Self> {
                Self::try_new(s)
            }
        }

        impl TryFrom<String> for PathBuf {
            type Error = Error;

            #[inline]
            fn try_from(s: String) -> Result<Self> {
                Self::try_new(s.into_bytes())
            }
        }

        impl TryFrom<Vec<u8>> for PathBuf {
            type Error = Error;

            #[inline]
            fn try_from(v: Vec<u8>) -> Result<Self> {
                Self::try_new(v)
            }
        }

        #[cfg(feature = "bytes")]
        impl TryFrom<::bytes::Bytes> for PathBuf {
            type Error = Error;

            #[inline]
            fn try_from(v: ::bytes::Bytes) -> Result<Self> {
                if v.is_unique() {
                    Vec::from(v).try_into()
                } else {
                    Self::try_new(&v[..])
                }
            }
        }

        impl ::core::str::FromStr for PathBuf {
            type Err = Error;

            #[inline]
            fn from_str(s: &str) -> Result<Self> {
                Self::try_new(s)
            }
        }

        const impl From<CString> for PathBuf {
            #[inline]
            fn from(slice: CString) -> Self {
                Self { slice }
            }
        }

        #[cfg(feature = "serde")]
        impl ::serde::Serialize for PathBuf {
            #[inline]
            fn serialize<S>(
                &self,
                serializer: S,
            ) -> ::core::result::Result<S::Ok, S::Error>
            where
                S: ::serde::Serializer,
            {
                let s: &str = self;
                s.serialize(serializer)
            }
        }

        #[cfg(feature = "serde")]
        impl<'de> ::serde::Deserialize<'de> for PathBuf {
            #[inline]
            fn deserialize<D>(
                deserializer: D,
            ) -> ::core::result::Result<Self, D::Error>
            where
                D: ::serde::Deserializer<'de>,
            {
                let s: CString =
                    ::serde::Deserialize::deserialize(deserializer)?;
                Ok(s.into())
            }
        }

        impl Path {
            /// Creates a cloned [`PathBuf`].
            #[inline]
            pub fn to_path_buf(&self) -> PathBuf {
                PathBuf {
                    slice: self.slice.into(),
                }
            }
        }

        impl PathBuf {
            /// Creates a [`PathBuf`] with given buffer.
            #[inline]
            pub fn try_new<T>(v: T) -> Result<Self>
            where
                T: Into<Vec<u8>>,
            {
                let slice = CString::new(v)?;
                Ok(slice.into())
            }

            /// Creates a [`PathBuf`] without checking for interior `\0` bytes.
            /// The given bytes must have a `\0` byte.
            ///
            /// # Safety
            ///
            /// The given [`Vec`] **must** have one `\0` byte as its last
            /// element. This means it cannot be empty nor have any other `\0`
            /// byte anywhere else.
            #[inline]
            pub unsafe fn from_vec_with_nul_unchecked(v: Vec<u8>) -> Self {
                Self {
                    slice: unsafe { CString::from_vec_with_nul_unchecked(v) },
                }
            }

            /// Creates a [`PathBuf`] without checking for interior `\0` bytes.
            /// The given bytes must not have `\0` bytes.
            ///
            /// # Safety
            ///
            /// The given [`Vec`] **must not** have one `\0` byte anywhere.
            #[inline]
            pub unsafe fn from_vec_without_nul_unchecked(v: Vec<u8>) -> Self {
                Self {
                    slice: unsafe { CString::from_vec_unchecked(v) },
                }
            }

            /// Moves the path relative to the current path.
            pub fn join(&self, name: &str) -> Self {
                let mut buf = self.slice.clone().into_bytes();

                // Reuse trailing delimiter
                if !buf.ends_with(b"/") {
                    buf.push(b'/')
                }

                // Extend
                buf.reserve(name.len());
                for byte in name.as_bytes().iter().copied() {
                    if byte == b'\0' {
                        continue;
                    }
                    buf.push(byte)
                }

                // SAFETY: Valid string
                unsafe { Self::from_vec_without_nul_unchecked(buf) }
            }
        }
    }
    _ => {}
}

cfg_select! {
    feature = "std" => {
        #[cfg(feature = "std")]
        extern crate std;

        #[cfg(feature = "std")]
        impl Path {
            /// Returns the Rust's [`std::path::Path`].
            #[inline]
            pub const fn to_std<'a>(&'a self) -> &'a std::path::Path {
                unsafe {
                    mem::transmute::<&[u8], &'a std::path::Path>(
                        self.slice.to_bytes(),
                    )
                }
            }
        }

        #[cfg(feature = "std")]
        impl TryFrom<std::ffi::OsString> for PathBuf {
            type Error = Error;

            #[inline]
            fn try_from(s: std::ffi::OsString) -> Result<Self> {
                s.into_encoded_bytes().try_into()
            }
        }

        #[cfg(feature = "std")]
        impl TryFrom<std::path::PathBuf> for PathBuf {
            type Error = Error;

            #[inline]
            fn try_from(path: std::path::PathBuf) -> Result<Self> {
                path.into_os_string().try_into()
            }
        }
    }
    _ => {}
}

#[cfg(all(feature = "std", test))]
mod tests {
    extern crate std;

    #[test]
    fn test_path() {
        let pathbuf_std = std::path::PathBuf::from("./hello/world");
        let pathbuf = super::PathBuf::try_from(pathbuf_std.clone()).unwrap();
        assert_eq!(pathbuf_std.as_os_str().len(), pathbuf.len());
        assert_eq!(pathbuf_std.as_os_str().len(), pathbuf.len_without_nul());
        assert_eq!(pathbuf_std.as_os_str().len() + 1, pathbuf.len_with_nul());

        let path_std = pathbuf.to_std();
        assert_eq!(pathbuf_std, path_std);
        assert_eq!("./hello", path_std.parent().unwrap());
        assert_eq!("world", path_std.file_name().unwrap());

        let pathbuf_child_std = pathbuf_std.join("foo");
        let pathbuf_child = pathbuf.join("foo");
        assert_eq!(pathbuf_child_std, pathbuf_child.to_std());
        assert_eq!("./hello/world", pathbuf_child.parent().unwrap());
        assert_eq!("foo", pathbuf_child.file_name().unwrap());
    }
}
