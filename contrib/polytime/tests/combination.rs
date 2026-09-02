//! What the facade must be true of, asserted here.
//!
//! Three things are worth a test here and nothing else is, because the crate
//! decides nothing: that the baseline combination is assembled from `()` and
//! runs, that swapping one boundary swaps exactly that boundary, and that a
//! refusal from a boundary reaches the caller unchanged instead of being
//! absorbed. Everything past those is the behaviour of the crate that owns
//! the boundary, and is tested there.

use ::polyasm_format::ir::Program;
use ::polytime_core::{
    backend::{Extent, Reach, Reacher},
    capability::Capabilities,
    placement::Placement,
    plugin::Guard,
};
use ::polytime::Runtime;

/// The baseline combination is four no-ops, and each one says so by name.
///
/// `()` is the identity of every boundary, so a report that prints what a run
/// was assembled from has to show the baseline rather than showing nothing.
#[test]
fn the_baseline_is_four_no_ops() {
    let runtime: Runtime = Runtime::default();
    assert_eq!(Reacher::name(runtime.backend()), "noop");
    assert_eq!(Placement::<()>::name(runtime.placement()), "()");
    assert_eq!(
        Guard::name(runtime.plugin()),
        ::polyasm_format::plugin::Role::Noop
    );
}

/// Swapping one boundary leaves the other three where they were.
///
/// The combination is the type, so this is really a compile-time assertion
/// with a run-time witness: the answer of `with_backend` is a `Runtime` of a
/// different type, and the three boundaries it carried are the same values.
#[test]
fn swapping_one_boundary_keeps_the_others() {
    let runtime: Runtime =
        Runtime::<(), (), (), ()>::default().with_backend(());
    assert_eq!(Reacher::name(runtime.backend()), "noop");
    assert_eq!(Placement::<()>::name(runtime.placement()), "()");
    assert_eq!(
        Guard::name(runtime.plugin()),
        ::polyasm_format::plugin::Role::Noop
    );
}

/// The no-op frontend answers the empty program rather than refusing.
///
/// A pipeline assembled without a frontend has to fail where the program is
/// run and not where it is built, which is what lets a caller assemble a
/// combination one boundary at a time.
#[test]
fn the_no_op_frontend_answers_the_empty_program() {
    let runtime: Runtime = Runtime::default();
    let program = runtime
        .translate(&[])
        .expect("the no-op frontend refuses nothing");
    assert_eq!(program.records(), 0);
    assert_eq!(program.entry(), None);
    assert_eq!(program.encoded(), None);
}

/// The no-op plugin rewrites nothing and refuses nothing.
#[test]
fn the_no_op_plugin_refuses_nothing() {
    let runtime: Runtime = Runtime::default();
    let mut program = runtime
        .translate(&[])
        .expect("the no-op frontend refuses nothing");
    assert!(
        runtime
            .transform(&mut program, &Capabilities::default())
            .is_ok()
    );
}

/// A program that carries no bytes is refused at the backend boundary.
///
/// The empty program has no `encoded()`, and every backend in this tree reads
/// encoded PolyASM, so the refusal is the boundary's own and the facade
/// hands it back untouched. Asserting it here is what proves the facade adds
/// no error path of its own: a `Runtime` that swallowed this would report a
/// zero-record compilation as a success.
#[test]
fn an_ir_with_no_bytes_is_refused_by_the_backend() {
    let runtime: Runtime = Runtime::default();
    let program = runtime
        .translate(&[])
        .expect("the no-op frontend refuses nothing");
    assert!(
        runtime
            .extent(&program, Reach::Loaded, &Capabilities::default())
            .is_err()
    );
    assert!(runtime.reach(&program, Reach::Loaded, &mut ()).is_err());
    assert!(runtime.run(&[], Reach::Loaded, &mut ()).is_err());
}

/// The no-op backend sizes a caller's buffers at nothing.
///
/// Read through the boundary rather than through the facade, because this is
/// the fact the facade forwards: a caller that allocated from a non-zero
/// answer here would reserve room for code the no-op backend never writes.
#[test]
fn the_no_op_backend_asks_for_nothing() {
    let extent =
        Reacher::extent(&(), &[], Reach::Loaded, &(), &Capabilities::default())
            .expect("the no-op backend refuses nothing");
    assert_eq!(extent, Extent::default());
}
