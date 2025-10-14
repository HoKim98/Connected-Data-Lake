#![feature(associated_type_defaults)]
#![feature(const_option_ops)]
#![feature(const_trait_impl)]
#![feature(const_try)]
#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub extern crate dlmalloc;

mod file;

mod http;

pub mod core {
    pub use wasm_direct_bindgen_sdk::bindings::core::*;
}

pub mod prelude {
    pub use alloc::{string::String, vec, vec::Vec};
    #[cfg(feature = "serde-json")]
    pub use serde_json::json;
    pub use wasm_direct_bindgen_sdk::bindings::{
        core::{
            error::{Error, ErrorKind, IoErrorKind},
            filesystem::{
                ChunkMode, EntryOptions, File, FileEntry, Filesystem, Metadata, RemoveOptions,
            },
        },
        export as export_with, exports,
        exports::wasm_direct::core::metadata,
    };
    pub use wasm_direct_bindgen_sdk::prelude::*;
    pub use wasm_direct_derive::attribute_rpc as rpc;

    pub use crate::file::*;

    pub use crate::export;

    #[macro_export]
    macro_rules! export {
        ( $export:ident ) => {
            mod __export {
                type Component = super::$export;

                // export! defines that the `Echo` struct defined below is going to define
                // the exports of the `world`, namely the `run` function.
                $crate::prelude::export_with!(Component with_types_in $crate::prelude);
            }
        };
    }
}

pub mod proto {
    pub use wasm_direct_bindgen_sdk::bindings::exports::wasm_direct::proto::*;

    pub mod http {
        pub use wasm_direct_bindgen_sdk::bindings::proto::http::{
            HeaderMap, Method, Request, Response, StatusCode,
        };

        pub use crate::http::*;
    }
}
