#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub extern crate wasm_direct_utils as utils;

#[cfg(feature = "broker")]
pub mod broker;
#[cfg(feature = "builder")]
pub mod builder;
#[cfg(feature = "fs")]
pub mod fs;

#[cfg(all(feature = "broker", feature = "fs"))]
use wasm_direct_async_runtime::{buf::BufDyn, ops};

#[cfg(all(feature = "broker", feature = "fs"))]
pub trait Plugin
where
    Self:
        self::fs::Filesystem<Self::BytesMut, File = self::fs::BoxedFile<Self::BytesMut>> + 'static,
{
    type BytesMut: ::core::fmt::Debug + Default + BufDyn + ops::BufOp + Send + Sync;
}

#[cfg(all(feature = "broker", feature = "fs"))]
pub trait PluginBuilder
where
    Self: self::builder::Builder,
    Self::Target: Plugin,
{
}

#[cfg(all(feature = "broker", feature = "fs"))]
impl<T> PluginBuilder for T
where
    Self: self::builder::Builder,
    Self::Target: Plugin,
{
}
