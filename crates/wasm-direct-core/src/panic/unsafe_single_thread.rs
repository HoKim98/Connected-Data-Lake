/// Whether panic has been consumed.
///
static mut IS_CONSUMED: bool = true;

/// Enters panic handling mode for the current thread.
///
#[unsafe(no_mangle)]
unsafe extern "C" fn __rust_panic_enter() -> bool {
    unsafe {
        let is_consumed = IS_CONSUMED;
        IS_CONSUMED = false;
        is_consumed
    }
}

/// Consumes the panic for the current thread.
/// If there is no panic being handled, nothing changes.
///
#[unsafe(no_mangle)]
unsafe extern "C" fn __rust_panic_consume() {
    unsafe { IS_CONSUMED = true }
}

/// Exits panic handling mode for the current thread.
///
#[unsafe(no_mangle)]
unsafe extern "C" fn __rust_panic_exit() -> bool {
    unsafe { IS_CONSUMED }
}
