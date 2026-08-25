extern crate portable_atomic as atomic;

use core::marker::ConstParamTy;

use crate::primitive::Primitive;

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

    /// Fetches the value, applies `f`, and stores the result, retrying on
    /// contention. More documents on [`atomic::AtomicI32::fetch_update`].
    fn fetch_update<F>(
        this: &Self::Atomic,
        set_order: atomic::Ordering,
        fetch_order: atomic::Ordering,
        f: F,
    ) -> Result<Self, Self>
    where
        F: FnMut(Self) -> Option<Self>;

    /// Loads a value from the atomic slot.
    /// More documents on [`atomic::AtomicI32::load`].
    fn load(this: &Self::Atomic, order: atomic::Ordering) -> Self;

    /// Stores a value into the atomic slot.
    /// More documents on [`atomic::AtomicI32::store`].
    fn store(this: &Self::Atomic, val: Self, order: atomic::Ordering);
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
                fn fetch_update<F>(
                    this: &Self::Atomic,
                    set_order: atomic::Ordering,
                    fetch_order: atomic::Ordering,
                    f: F,
                ) -> Result<Self, Self>
                where
                    F: FnMut(Self) -> Option<Self>,
                {
                    <$atomic>::fetch_update(this, set_order, fetch_order, f)
                }

                #[inline]
                fn load(
                    this: &Self::Atomic,
                    order: atomic::Ordering,
                ) -> Self {
                    <$atomic>::load(this, order)
                }

                #[inline]
                fn store(
                    this: &Self::Atomic,
                    val: Self,
                    order: atomic::Ordering,
                ) {
                    <$atomic>::store(this, val, order)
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

/// The access discipline for a shared primitive counter cell.
///
/// This is meant to be used as a `const` generic (e.g.
/// `SlabAlloc<T, MODE>`): the discipline is chosen at compile time, so
/// monomorphization folds the atomic overhead away when it is not needed. The
/// cell itself is stored as a plain primitive under every mode, so switching
/// modes never changes a struct's memory layout.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ConstParamTy)]
pub enum AccessMode {
    /// Non-atomic access for a pool confined to a single thread: every load and
    /// store is an ordinary memory access with no synchronization. The cheapest
    /// mode, and the default for pools that never leave one thread.
    LocalThread,
    /// Atomic access with `Relaxed` ordering: accesses never race (no data-race
    /// UB across threads/address spaces) but carry no happens-before ordering.
    /// Suitable for advisory/statistics counters — **not** for anything whose
    /// correctness depends on ordering (e.g. a reference count guarding a
    /// buffer's lifetime).
    AtomicRelaxed,
    /// Atomic access with the acquire/release ordering family (loads acquire,
    /// stores release, read-modify-writes `AcqRel`/`Acquire`). The right choice
    /// for a pool shared across address spaces whose correctness rests on
    /// release/acquire happens-before (the CXL case).
    AtomicAcqRel,
    /// Atomic access with sequential consistency (`SeqCst`) for every operation
    /// — the strongest ordering, for when a single global total order is
    /// required.
    AtomicSeqCst,
}

impl AccessMode {
    /// Whether this mode performs atomic (as opposed to plain) accesses.
    #[inline]
    #[must_use]
    pub const fn is_atomic(self) -> bool {
        !matches!(self, Self::LocalThread)
    }

    /// The ordering used by [`load`], and the fetch (load) half of [`update`].
    #[inline]
    const fn load_order(self) -> atomic::Ordering {
        match self {
            Self::LocalThread => atomic::Ordering::Relaxed,
            Self::AtomicRelaxed => atomic::Ordering::Relaxed,
            Self::AtomicAcqRel => atomic::Ordering::Acquire,
            Self::AtomicSeqCst => atomic::Ordering::SeqCst,
        }
    }

    /// The ordering used by [`store`], and the set (store) half of [`update`].
    #[inline]
    const fn store_order(self) -> atomic::Ordering {
        match self {
            Self::LocalThread => atomic::Ordering::Relaxed,
            Self::AtomicRelaxed => atomic::Ordering::Relaxed,
            Self::AtomicAcqRel => atomic::Ordering::Release,
            Self::AtomicSeqCst => atomic::Ordering::SeqCst,
        }
    }
}

/// Loads the primitive counter at `ptr` under the compile-time [`AccessMode`]
/// `MODE`.
///
/// For an atomic mode the cell is viewed as an atomic through
/// [`FromAtomicPrimitive::from_ptr`] and read via [`AtomicPrimitive::load`];
/// for [`AccessMode::LocalThread`] it is an ordinary read. Because `MODE` is a
/// `const` generic the branch is resolved at compile time.
///
/// # Safety
///
/// `ptr` must be valid and aligned for a `P`. In an atomic mode every access to
/// that location (here and in any other address space) must go through atomics
/// for the shared region's lifetime.
#[inline]
pub unsafe fn load<const MODE: AccessMode, P: FromAtomicPrimitive>(
    ptr: *mut P,
) -> P {
    if MODE.is_atomic() {
        // SAFETY: the caller upholds validity and the atomic-access discipline.
        let this = unsafe { P::from_ptr(ptr) };
        P::load(this, MODE.load_order())
    } else {
        // SAFETY: the caller upholds validity; single-threaded plain read.
        unsafe { ptr.read() }
    }
}

/// Stores `val` into the primitive counter at `ptr` under `MODE`; the
/// atomic/plain choice mirrors [`load`].
///
/// # Safety
///
/// Same contract as [`load`], and `ptr` must be writable.
#[inline]
pub unsafe fn store<const MODE: AccessMode, P: FromAtomicPrimitive>(
    ptr: *mut P,
    val: P,
) {
    if MODE.is_atomic() {
        // SAFETY: the caller upholds validity and the atomic-access discipline.
        let this = unsafe { P::from_ptr(ptr) };
        P::store(this, val, MODE.store_order());
    } else {
        // SAFETY: the caller upholds validity; single-threaded plain write.
        unsafe { ptr.write(val) }
    }
}

/// Read-modify-writes the primitive counter at `ptr` under `MODE`: an atomic
/// `fetch_update` for an atomic mode, a single load-modify-store for
/// [`AccessMode::LocalThread`]. Returns the previous value on success, or the
/// value that `f` rejected on `Err`.
///
/// # Safety
///
/// Same contract as [`store`].
#[inline]
pub unsafe fn update<const MODE: AccessMode, P: FromAtomicPrimitive, F>(
    ptr: *mut P,
    mut f: F,
) -> Result<P, P>
where
    F: FnMut(P) -> Option<P>,
{
    if MODE.is_atomic() {
        // SAFETY: the caller upholds validity and the atomic-access discipline.
        let this = unsafe { P::from_ptr(ptr) };
        P::fetch_update(this, MODE.store_order(), MODE.load_order(), f)
    } else {
        // SAFETY: the caller upholds validity; single-threaded
        // load-modify-store.
        let prev = unsafe { ptr.read() };
        match f(prev) {
            Some(next) => {
                // SAFETY: writable per the contract.
                unsafe { ptr.write(next) };
                Ok(prev)
            }
            None => Err(prev),
        }
    }
}
