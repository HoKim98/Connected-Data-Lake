use rand::RngCore;
use wasm_direct_bindgen_abi_wasmtime::bindings::wasi::random::insecure::*;

use super::Store;

impl Host for Store {
    fn get_insecure_random_bytes(&mut self, len: u64) -> Vec<u8> {
        let mut buf = vec![0; len as _];
        self.rng_weak.fill_bytes(&mut buf);
        buf
    }

    fn get_insecure_random_u64(&mut self) -> u64 {
        self.rng_weak.next_u64()
    }
}
