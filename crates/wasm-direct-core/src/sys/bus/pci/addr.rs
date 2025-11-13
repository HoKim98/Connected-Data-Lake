extern crate alloc;

use alloc::{ffi::CString, string::ToString};
use core::{fmt, str::FromStr};

use crate::error::{Error, error};

#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PciBusAddr {
    domain: u16,
    bus: u8,
    device: u8,
    function: u8,
}

impl FromStr for PciBusAddr {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        const RADIX: u32 = 16;

        let build_error = || error!(InvalidInput, "invalid PCI address");
        let convert_error = |_| build_error();

        let (idx_domain, idx_bus, idx_device, idx_function) = match s.len() {
            7 => (None, 0, 3, 6),
            12 => (Some(0), 5, 8, 11),
            _ => return Err(build_error()),
        };

        let domain = match idx_domain {
            Some(offset) => {
                let len = 4;
                let src = &s[offset..(offset + len)];
                u16::from_str_radix(src, RADIX).map_err(convert_error)?
            }
            None => 0, // "0000"
        };
        let bus = {
            let offset = idx_bus;
            let len = 2;
            let src = &s[offset..(offset + len)];
            u8::from_str_radix(src, RADIX).map_err(convert_error)?
        };
        let device = {
            let offset = idx_device;
            let len = 2;
            let src = &s[offset..(offset + len)];
            u8::from_str_radix(src, RADIX).map_err(convert_error)?
        };
        let function = {
            let offset = idx_function;
            let len = 1;
            let src = &s[offset..(offset + len)];
            u8::from_str_radix(src, RADIX).map_err(convert_error)?
        };

        // Validate values
        if device >= 1 << 5 {
            // max value: 31 (5 bits)
            return Err(build_error());
        }
        if function >= 1 << 3 {
            // max value: 7 (3 bits)
            return Err(build_error());
        }

        Ok(Self {
            domain,
            bus,
            device,
            function,
        })
    }
}

impl fmt::Debug for PciBusAddr {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl fmt::Display for PciBusAddr {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            bus,
            device,
            domain,
            function,
        } = self;

        write!(f, "{domain:04x}:{bus:02x}:{device:02x}.{function:01x}")
    }
}

#[cfg(feature = "serde")]
impl<'de> ::serde::de::Deserialize<'de> for PciBusAddr {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: ::serde::de::Deserializer<'de>,
    {
        #[derive(Copy, Clone)]
        struct Visitor;

        impl<'de> ::serde::de::Visitor<'de> for Visitor {
            type Value = PciBusAddr;

            #[inline]
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                write!(f, "an unexpected error has been occurred")
            }

            #[inline]
            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: ::serde::de::Error,
            {
                v.parse().map_err(|msg| ::serde::de::Error::custom(msg))
            }
        }

        deserializer.deserialize_str(Visitor)
    }
}

impl PciBusAddr {
    #[inline]
    pub fn to_os_string(self) -> CString {
        // SAFETY: Valid string w/o trailing zero
        unsafe { CString::from_vec_unchecked(self.to_string().into_bytes()) }
    }
}
