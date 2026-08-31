#![no_std]

extern crate alloc;

pub extern crate polyasm;
pub extern crate wasm_direct_core;

pub mod error;
pub mod fixed;
#[cfg(feature = "guard")]
pub mod limits;
pub mod portable;
pub mod syscall;
pub mod value;
::polyasm_format::polyasm_supported_host! { all()
    pub mod linux;
}
::polyasm_format::polyasm_supported_host! { all()
    pub mod virtual_memory;
}
