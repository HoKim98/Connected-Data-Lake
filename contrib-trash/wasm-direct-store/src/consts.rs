//! Every constant this crate defines.

pub(crate) mod lock {
    pub(crate) const LEASE: i64 = 120_000;
}

pub(crate) mod store {
    pub(crate) const PAGE: usize = 100;
    pub(crate) const PARALLEL: usize = 64;

    pub(crate) const ATTEMPTS: usize = 16;
    pub(crate) const HEAD: u64 = 1024;

    pub(crate) const WHOLE: u64 = 262_144;
}
