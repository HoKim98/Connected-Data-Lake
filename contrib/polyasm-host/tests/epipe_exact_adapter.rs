#![feature(const_trait_impl)]

mod support;

use support::epipe_adapter;

fn main() {
    epipe_adapter::run_exact();
}
