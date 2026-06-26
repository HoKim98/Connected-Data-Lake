use crate::primitive::Primitive;

extern crate portable_atomic as atomic;

/// A trait for atomic-compatible primitive types.
pub const trait FromAtomicPrimitive
where
    Self: AtomicPrimitive,
{
    /// Converts it into an [`atomic::Atomic`] reference.
    ///
    /// # Safety
    ///
    /// The pointer should be valid.
    unsafe fn from_ptr<'a>(ptr: *mut Self) -> &'a Self::Atomic;
}

/// A trait for atomic primitive types.
pub const trait AtomicPrimitive
where
    Self: [const] Primitive,
{
    /// Target [`atomic::Atomic`]-compatible type.
    type Atomic;

    /// Adds to the current value, returning the previous value.
    /// This operation wraps around on overflow.
    /// More documents on [`atomic::AtomicI32::fetch_add`].
    fn fetch_add(
        this: &Self::Atomic,
        val: Self,
        order: atomic::Ordering,
    ) -> Self;

    /// Loads a value from the atomic slot.
    /// More documents on [`atomic::AtomicI32::load`].
    fn load(this: &Self::Atomic, order: atomic::Ordering) -> Self;
}

macro_rules! impl_atomic_primitives {
    [ $( { $ty:ty => $atomic:ty } ),* $(,)? ] => {
        $(
            const impl FromAtomicPrimitive for $ty {
                #[inline]
                unsafe fn from_ptr<'a>(ptr: *mut Self) -> &'a Self::Atomic {
                    // SAFETY: The safety is handled by the caller.
                    unsafe { <$atomic>::from_ptr(ptr) }
                }
            }

            impl AtomicPrimitive for $ty {
                type Atomic = $atomic;

                #[inline]
                fn fetch_add(
                    this: &Self::Atomic,
                    val: Self,
                    order: atomic::Ordering,
                ) -> Self {
                    <$atomic>::fetch_add(this, val, order)
                }

                #[inline]
                fn load(
                    this: &Self::Atomic,
                    order: atomic::Ordering,
                ) -> Self {
                    <$atomic>::load(this, order)
                }
            }
        )*
    };
}

atomic::cfg_has_atomic_8! {
    impl_atomic_primitives![
        { i8 => atomic::AtomicI8 },
        { u8 => atomic::AtomicU8 },
    ];
}
atomic::cfg_has_atomic_16! {
    impl_atomic_primitives![
        { i16 => atomic::AtomicI16 },
        { u16 => atomic::AtomicU16 },
    ];
}
atomic::cfg_has_atomic_32! {
    impl_atomic_primitives![
        { i32 => atomic::AtomicI32 },
        { u32 => atomic::AtomicU32 },
    ];
}
atomic::cfg_has_atomic_64! {
    impl_atomic_primitives![
        { i64 => atomic::AtomicI64 },
        { u64 => atomic::AtomicU64 },
    ];
}
