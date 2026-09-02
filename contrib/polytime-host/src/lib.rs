#![no_std]

#[cfg(feature = "host-linux")]
extern crate alloc;

/// Declares one fixed aligned guest memory for a host test module.
///
/// Every host test drives the same `PortableGuestMemory` over one inline
/// array, so the bounds and out-of-bounds reporting stay described exactly
/// once and a module varies only its byte length.
#[cfg(all(feature = "host-linux", test))]
macro_rules! fixed_test_memory {
    ($name:ident, $bytes:literal) => {
        #[repr(align(8))]
        struct $name([u8; $bytes]);

        impl PortableGuestMemory for $name {
            fn linear_base_ptr(&self) -> *const u8 {
                self.0.as_ptr()
            }

            fn linear_base_mut_ptr(&mut self) -> *mut u8 {
                self.0.as_mut_ptr()
            }

            fn len(&self) -> usize {
                self.0.len()
            }

            fn read(
                &self,
                address: u64,
                len: usize,
                function: u32,
                pc: u32,
            ) -> ::polytime_runtime::Result<&[u8]> {
                let (start, end) =
                    fixed_test_memory!(@span self, address, len, function, pc);
                self.0.get(start..end).ok_or_else(|| {
                    failure(
                        ::polytime_runtime::ErrorKind::MemoryOutOfBounds,
                        function,
                        pc,
                    )
                })
            }

            fn write(
                &mut self,
                address: u64,
                len: usize,
                function: u32,
                pc: u32,
            ) -> ::polytime_runtime::Result<&mut [u8]> {
                let (start, end) =
                    fixed_test_memory!(@span self, address, len, function, pc);
                self.0.get_mut(start..end).ok_or_else(|| {
                    failure(
                        ::polytime_runtime::ErrorKind::MemoryOutOfBounds,
                        function,
                        pc,
                    )
                })
            }
        }
    };
    (@span $memory:ident, $address:ident, $len:ident, $function:ident, $pc:ident) => {{
        let start = usize::try_from($address).map_err(|_| {
            failure(
                ::polytime_runtime::ErrorKind::MemoryOutOfBounds,
                $function,
                $pc,
            )
        })?;
        let end = start.checked_add($len).ok_or_else(|| {
            failure(
                ::polytime_runtime::ErrorKind::MemoryOutOfBounds,
                $function,
                $pc,
            )
        })?;
        (start, end)
    }};
}

/// Declares the `Host` overrides that route back to a type's `PortableHost`.
///
/// Both hosted providers expose the wider numeric `wasm-direct-core` table by
/// delegating to their own portable half, so that delegation is written once.
#[cfg(feature = "host-linux")]
macro_rules! portable_host_override {
    () => {
        #[inline]
        fn supports_portable(&self, id: Id) -> bool {
            PortableHost::supports(self, id)
        }

        #[inline(always)]
        fn portable_call(
            &mut self,
            id: Id,
            args: &[u64],
            memory: &mut dyn PortableGuestMemory,
            function: u32,
            pc: u32,
        ) -> ::polytime_runtime::Result<u64> {
            PortableHost::call(self, id, args, memory, function, pc)
        }

        #[inline(always)]
        unsafe fn portable_call_admitted(
            &mut self,
            id: Id,
            args: &[u64],
            memory: &mut dyn PortableGuestMemory,
            function: u32,
            pc: u32,
        ) -> ::polytime_runtime::Result<u64> {
            unsafe {
                PortableHost::call_admitted(
                    self, id, args, memory, function, pc,
                )
            }
        }
    };
}

#[cfg(feature = "host-linux")]
mod global;
mod consts;
#[cfg(feature = "host-linux")]
mod core_host;
mod error;

#[cfg(feature = "host-linux")]
pub use self::core_host::{CoreAbi, CorePortableHost, UnavailableCoreAbi};
pub use self::error::map_result;
