mod insecure;
mod insecure_seed;
#[allow(clippy::module_inception)]
mod random;

use rand::rngs::ThreadRng;
use rand_pcg::Lcg64Xsh32;
use wasmtime::component::HasData;

const PCG_DEFAULT_STATE: u64 = 0xcafef00dd15ea5e5;
const PCG_DEFAULT_STREAM: u64 = 0xa02bdbf7bb3c0a7;

const PCG_DEFAULT_SEED: (u64, u64) = (PCG_DEFAULT_STATE, PCG_DEFAULT_STREAM);

#[derive(Debug)]
pub(crate) struct Store {
    rng_strong: ThreadRng,
    rng_weak: Lcg64Xsh32,
}

impl Default for Store {
    fn default() -> Self {
        Self {
            rng_strong: Default::default(),
            rng_weak: Lcg64Xsh32::new(PCG_DEFAULT_STATE, PCG_DEFAULT_STREAM),
        }
    }
}

impl HasData for Store {
    type Data<'a> = &'a mut Self;
}

impl Store {
    pub(super) fn clear(&mut self) {}
}
