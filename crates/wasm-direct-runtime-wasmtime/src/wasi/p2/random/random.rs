use rand::RngCore;
use wasm_direct_bindgen_abi_wasmtime::bindings::wasi::random::random::*;

use super::Store;

impl Host for Store {
    fn get_random_bytes(&mut self, len: u64) -> Vec<u8> {
        let mut buf = vec![0; len as _];
        self.rng_strong.fill_bytes(&mut buf);
        buf
    }

    fn get_random_u64(&mut self) -> u64 {
        self.rng_strong.next_u64()
    }
}
