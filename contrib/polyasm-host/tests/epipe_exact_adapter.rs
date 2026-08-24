#![feature(const_default)]
#![feature(const_trait_impl)]
#![feature(derive_const)]
#![feature(type_alias_impl_trait)]

mod support;

use support::epipe_adapter;

fn main() {
    epipe_adapter::run_exact();
}
