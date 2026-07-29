use hyperlight_host::{MultiUseSandbox, UninitializedSandbox};

fn main() -> hyperlight_host::Result<()> {
    // Create an uninitialized sandbox with a guest binary
    let path = "./target/x86_64-hyperlight-none/debug/demo-hyperlight-guest";
    let mut uninitialized_sandbox = UninitializedSandbox::new(
        hyperlight_host::GuestBinary::FilePath(path.to_string()),
        None, // default configuration
    )?;

    // Registering a host function makes it available to be called by the guest
    uninitialized_sandbox.register("wasm-direct::add", |a: i32, b: i32| {
        let c = a.wrapping_add(b);
        Ok(c)
    })?;
    // Note: This function is unused by the guest code below, it's just here for
    // demonstration purposes

    // Initialize sandbox to be able to call host functions
    let mut multi_use_sandbox: MultiUseSandbox =
        uninitialized_sandbox.evolve()?;

    // Call a function in the guest
    let a: i32 = 2;
    let b: i32 = 3;
    // in order to call a function it first must be defined in the guest and
    // exposed so that the host can call it
    let expected = a.wrapping_add(b);

    let args = (a, b);
    let given =
        multi_use_sandbox.call::<i32>("wasm-direct::add-guest", args)?;
    assert_eq!(expected, given);

    Ok(())
}
