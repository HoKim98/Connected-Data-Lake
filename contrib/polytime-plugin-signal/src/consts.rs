//! Every constant this crate defines.

/// Constants of [`crate::linux`].
pub(crate) mod linux {
    /// Constants of [`crate::linux::dynptr`].
    pub(crate) mod dynptr {
        pub(crate) const SLOT: u16 = 260;
        pub(crate) const SIZE: usize = 16;
    }

    /// Constants of [`crate::linux::irq`].
    pub(crate) mod irq {
        pub(crate) const SLOT: u16 = 258;
    }

    /// Constants of [`crate::linux::iterator`].
    pub(crate) mod iterator {
        pub(crate) const SLOT: u16 = 259;
        pub(crate) const NEW: u32 = 1 << 8;
        pub(crate) const NEXT: u32 = 1 << 9;
        pub(crate) const DESTROY: u32 = 1 << 10;
        pub(crate) const FLAGS: u32 = NEW | NEXT | DESTROY;
    }

    /// Constants of [`crate::linux::kernel_types`].
    pub(crate) mod kernel_types {
        pub(crate) const MAX_OBJECT_BYTES: usize = 64 * 1024 * 1024;
        pub(crate) const MAX_CATALOG_BYTES: usize = 256 * 1024 * 1024;
        pub(crate) const MAX_TYPES: usize = 0x000f_ffff;
        pub(crate) const MAX_DEPTH: usize = 32;
        pub(crate) const MAX_WALK_STEPS: usize = 1_048_576;
        pub(crate) const POINTER_BYTES: u32 = 8;
    }
}
