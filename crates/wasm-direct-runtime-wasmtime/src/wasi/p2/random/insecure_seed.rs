use wasm_direct_bindgen_abi_wasmtime::bindings::wasi::random::insecure_seed::*;

use super::Store;

impl Host for Store {
    #[inline]
    fn insecure_seed(&mut self) -> (u64, u64) {
        super::PCG_DEFAULT_SEED
    }
}
