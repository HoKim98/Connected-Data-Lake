#![feature(const_default)]
#![feature(const_trait_impl)]
#![feature(derive_const)]
#![feature(type_alias_impl_trait)]

#[path = "support/epipe_adapter.rs"]
pub mod epipe_adapter;

fn main() {
    epipe_adapter::run_exact();
}
