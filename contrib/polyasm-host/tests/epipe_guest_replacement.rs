#![feature(const_default)]
#![feature(const_trait_impl)]
#![feature(derive_const)]
#![feature(type_alias_impl_trait)]

#[path = "support/epipe_adapter.rs"]
pub mod epipe_adapter;

#[test]
fn unchanged_guest_runs_the_positive_consume_through_the_internal_runtime() {
    epipe_adapter::run();
}
