#![feature(const_trait_impl)]

mod support;

use support::epipe_adapter;

#[test]
fn unchanged_guest_runs_the_positive_consume_through_the_internal_runtime() {
    epipe_adapter::run();
}
