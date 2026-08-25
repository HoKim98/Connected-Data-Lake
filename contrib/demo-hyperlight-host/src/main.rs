use hyperlight_host::{MultiUseSandbox, UninitializedSandbox};

/// Guest binary used when the caller names none.
const DEFAULT_GUEST_PATH: &str =
    "./target/x86_64-hyperlight-none/debug/demo-hyperlight-guest";

fn main() -> ::hyperlight_host::Result<()> {
    // create an uninitialized sandbox with a guest binary; the first
    // argument names it, so no one build layout is baked in
    let path = ::std::env::args()
        .nth(1)
        .unwrap_or_else(|| DEFAULT_GUEST_PATH.to_owned());
    let mut uninitialized_sandbox = UninitializedSandbox::new(
        ::hyperlight_host::GuestBinary::FilePath(path),
        None, // default configuration
    )?;

    // register a host function to make it available to be called by the guest
    // note: this function is unused by the guest code below, it is just here
    // for demonstration purposes
    uninitialized_sandbox.register("wasm-direct::add", |a: i32, b: i32| {
        let c = a.wrapping_add(b);
        Ok(c)
    })?;

    // initialize the sandbox to be able to call host functions
    let mut multi_use_sandbox: MultiUseSandbox =
        uninitialized_sandbox.evolve()?;

    // call a function in the guest; in order to call a function it first must
    // be defined in the guest and exposed so that the host can call it
    let a: i32 = 2;
    let b: i32 = 3;
    let expected = a.wrapping_add(b);

    let args = (a, b);
    let given =
        multi_use_sandbox.call::<i32>("wasm-direct::add-guest", args)?;
    assert_eq!(expected, given);

    Ok(())
}
