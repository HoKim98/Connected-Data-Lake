use std::sync::atomic;

#[const_trait]
pub trait Primitive
where
    Self: Copy + PartialEq,
{
    const ZERO: Self;
    const ONE: Self;

    fn checked_add(self, rhs: Self) -> Option<Self>
    where
        Self: Sized;

    fn max(self, rhs: Self) -> Self
    where
        Self: Sized;

    fn wrapping_add(self, rhs: Self) -> Self
    where
        Self: Sized;
}

#[const_trait]
pub trait FromAtomicPrimitive
where
    Self: Primitive + atomic::AtomicPrimitive,
{
    unsafe fn from_ptr<'a>(ptr: *mut Self) -> &'a atomic::Atomic<Self>;
}

pub trait AtomicPrimitive
where
    Self: Primitive + atomic::AtomicPrimitive,
{
    fn fetch_add(this: &atomic::Atomic<Self>, val: Self, order: atomic::Ordering) -> Self;
}

macro_rules! impl_primitives {
    { $( $ty:ty => $atomic:ty, )* } => {
        $(
            impl const Primitive for $ty {
                const ZERO: Self = 0;
                const ONE: Self = 1;

                #[inline]
                fn checked_add(self, rhs: Self) -> Option<Self> {
                    <$ty>::checked_add(self, rhs)
                }

                #[inline]
                fn max(self, rhs: Self) -> Self {
                    if self >= rhs {
                        self
                    } else {
                        rhs
                    }
                }

                #[inline]
                fn wrapping_add(self, rhs: Self) -> Self {
                    <$ty>::wrapping_add(self, rhs)
                }
            }

            impl const FromAtomicPrimitive for $ty {
                #[inline]
                unsafe fn from_ptr<'a>(ptr: *mut Self) -> &'a atomic::Atomic<Self> {
                    // SAFETY: The safety is handled by the caller.
                    unsafe { <$atomic>::from_ptr(ptr) }
                }
            }

            impl AtomicPrimitive for $ty {
                #[inline]
                fn fetch_add(
                    this: &atomic::Atomic<Self>,
                    val: Self,
                    order: atomic::Ordering,
                ) -> Self {
                    <$atomic>::fetch_add(this, val, order)
                }
            }
        )*
    };
}

impl_primitives! {
    u8 => atomic::AtomicU8,
    u16 => atomic::AtomicU16,
    u32 => atomic::AtomicU32,
    u64 => atomic::AtomicU64,
    usize => atomic::AtomicUsize,
}
