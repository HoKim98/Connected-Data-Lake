#![no_std]

extern crate alloc;

pub extern crate polyasm;
pub extern crate wasm_direct_core;

mod global;
mod consts;

pub mod backend;
pub mod error;
pub mod fixed;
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
