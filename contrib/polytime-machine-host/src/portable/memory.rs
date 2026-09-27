extern crate alloc;

use alloc::{boxed::Box, vec::Vec};
use core::{mem, ops::Range};

use polyasm_format::executable::AtomicOperation;
use polyasm_format::syscall::PointerWidth;
use wasm_direct_core::{
    atomic,
    primitive::{BigPrimitive, Primitive, SignedPrimitive, UnsignedPrimitive},
};

use crate::consts::STACK_RESET_WINDOW;
pub use ::polytime_core::geometry::{
    guest_address_bytes, guest_address_bytes_for, max_memory_pages,
    max_memory_pages_for, stack_base, stack_base_for, stack_bytes, stack_top,
    stack_top_for,
};
use ::polytime_core::portable::error::{Error, ErrorKind, InSite, Result};
use ::polytime_core::portable::site::Site;

use crate::{
    consts::{ATOMIC_ALIGNMENT, SEQ_CST},
    fixed::{FixedMemory, MemoryLayout},
};

/// Returns whether one non-writable extent of a guest is one the host refuses.
///
/// One extent and never a run of them. The linker records where each of the
/// guest's non-writable objects begins and ends, and the writable heap stands
/// between two of them as often as not; a caller that took the first start
/// and the last end would hand this a window with the heap inside it and the
/// host would refuse the guest's own first allocation.
///
/// The linker records where a non-writable object actually ends and rounds to
/// nothing, because a page belongs to the host that maps. Narrowing inward is
/// what keeps the two answers safe together: the start climbs to the next
/// page and the end falls to the one below, so every byte protected is one
/// the image forbids writing, and an extent too short to hold a whole page
/// protects nothing and leaves the compiled lane its own test.
fn protect_one(layout: MemoryLayout, range: &Range<usize>) -> bool {
    if range.end > layout.bytes() {
        return false;
    }
    let start = ::wasm_direct_core::page::page_size_upper(range.start);
    let end = ::wasm_direct_core::page::page_size(range.end);
    let Some(bytes) = end.checked_sub(start).filter(|bytes| *bytes > 0) else {
        return false;
    };
    let Some(address) = layout.address().checked_add(start) else {
        return false;
    };
    let ptr = ::core::ptr::without_provenance_mut::<u8>(address);
    // SAFETY: the layout heads a live reservation and the window lies inside
    // the extent it captured.
    unsafe { crate::sys::linux::virtual_memory::protect_read_at(ptr, bytes) }
        .is_ok()
}

/// Returns whether the host refuses every write this guest's image forbids.
///
/// Every extent the linker recorded, each protected on its own. It answered
/// for one extent and refused the rest outright before this, which is the
/// same defect as folding them: a guest whose non-writable objects are two
/// runs with its heap between them is the ordinary shape of a linked image,
/// and both readings answered it wrongly — one by refusing to protect
/// anything, the other by protecting the heap.
///
/// A guest with no such extent has nothing to refuse and is answered `true`,
/// which is what makes a lane emit no test for it at all: this is a PolyASM
/// semantic that WebAssembly has no counterpart for, so a guest that does not
/// use it must not pay for it.
fn protect_read_only(layout: MemoryLayout, read_only: &[Range<usize>]) -> bool {
    if read_only.is_empty() {
        return true;
    }
    if !layout.is_reserved() {
        return false;
    }
    let mut enforced = true;
    for range in read_only {
        enforced &= self::protect_one(layout, range);
    }
    enforced
}

/// Where one instance keeps its private PolyASM execution stack.
///
/// The compiled lane resolves a guest address by adding it to one base, and the
/// private stack is reachable that way only where it sits at its own guest
/// address inside the reservation the linear memory is taken from. Where that
/// placement is available it is taken; where it is not (an instance whose
/// linear memory is an ordinary allocation rather than the reservation) the
/// stack is an ordinary allocation too and only the switch loop can run the
/// guest.
/// What a capture leaves in the bytes the image it lands does not cover.
///
/// A schema and not a `bool`. `build(.., true, true)` said neither which of
/// the two flags it was answering nor what either answer meant, and the two
/// stood side by side so a call written the other way round was the same
/// program; these names cannot be handed to each other's slot.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Residue {
    /// Every byte outside the image is written to zero first.
    Zeroed,

    /// Whatever the allocation already held is left where it is.
    Kept,
}

impl Residue {
    /// Answers whether the bytes outside the image are cleared.
    #[inline]
    #[must_use]
    pub const fn zeroed(self) -> bool {
        match self {
            Self::Zeroed => true,
            Self::Kept => false,
        }
    }
}

/// Whether the window a capture takes carries the guest's own private stack.
///
/// The second of the two flags `build` took positionally, named apart from
/// the first so that neither can stand in the other's slot.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PrivateStack {
    /// The window holds a stack for portable code, and must have room for it.
    Present,

    /// The window holds no stack, because nothing portable runs over it.
    Absent,
}

impl PrivateStack {
    /// Answers whether a stack is asked for.
    #[inline]
    #[must_use]
    pub const fn wanted(self) -> bool {
        match self {
            Self::Present => true,
            Self::Absent => false,
        }
    }
}

enum StackStore {
    /// An ordinary allocation, at whatever address it is given.
    Owned(Vec<u8>),
    /// One admitted window of the guest address-space reservation.
    Placed {
        ptr: ::core::ptr::NonNull<u8>,
        len: usize,
    },
}

// SAFETY: the placed variant owns its window until drop, exactly as the owned
// variant owns its allocation, and neither exposes shared mutation.
unsafe impl Send for StackStore {}
// SAFETY: the same reasoning; a shared borrow exposes only immutable bytes.
unsafe impl Sync for StackStore {}

impl StackStore {
    /// Answers the private stack of one window, or why none could be held.
    ///
    /// What is checked is the reservation: a stack the guest's own address
    /// space already holds is taken where the layout reserved one of exactly
    /// this length, and allocated beside it otherwise.
    fn try_reserved(layout: MemoryLayout, bytes: usize) -> Result<Self> {
        if bytes == 0 {
            return Ok(Self::Owned(Vec::new()));
        }
        if let Some(placed) = Self::placed(layout, bytes) {
            return Ok(placed);
        }
        let mut stack = Vec::new();
        stack
            .try_reserve_exact(bytes)
            .map_err(|_| Error::in_module(ErrorKind::MemoryUnavailable))?;
        stack.resize(bytes, 0);
        Ok(Self::Owned(stack))
    }

    fn placed(layout: MemoryLayout, bytes: usize) -> Option<Self> {
        if !layout.is_reserved() || stack_bytes() != Some(bytes) {
            return None;
        }
        let address = layout.address().checked_add(
            stack_base_for(layout.pointer_width())?.try_to_usize()?,
        )?;
        let ptr = ::core::ptr::without_provenance_mut::<u8>(address);
        // SAFETY: a reserved layout heads the guest address-space
        // reservation, and this window of it is the one the private stack's
        // own guest address names. `mprotect` refuses rather than corrupts if
        // it does not.
        unsafe { crate::sys::linux::virtual_memory::commit_at(ptr, bytes) }
            .ok()?;
        let ptr = ::core::ptr::NonNull::new(ptr)?;
        // SAFETY: the window is just admitted for reading and writing and
        // nothing else refers to it.
        unsafe { ::core::ptr::write_bytes(ptr.as_ptr(), 0, bytes) };
        Some(Self::Placed { ptr, len: bytes })
    }
}

impl ::core::ops::Deref for StackStore {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        match self {
            Self::Owned(stack) => stack,
            // SAFETY: the window is admitted and zeroed for its whole length.
            Self::Placed { ptr, len } => unsafe {
                ::core::slice::from_raw_parts(ptr.as_ptr(), *len)
            },
        }
    }
}

impl ::core::ops::DerefMut for StackStore {
    #[inline]
    fn deref_mut(&mut self) -> &mut [u8] {
        match self {
            Self::Owned(stack) => stack,
            // SAFETY: as the shared borrow, and this borrow is exclusive.
            Self::Placed { ptr, len } => unsafe {
                ::core::slice::from_raw_parts_mut(ptr.as_ptr(), *len)
            },
        }
    }
}

impl Drop for StackStore {
    fn drop(&mut self) {
        let Self::Placed { ptr, len } = self else {
            return;
        };
        // SAFETY: this value owns the window and no borrow of it survives.
        let _released = unsafe {
            crate::sys::linux::virtual_memory::release_at(ptr.as_ptr(), *len)
        };
    }
}

/// Returns whether one fixed linear extent leaves the 32-bit stack namespace
/// disjoint. The global format limit remains larger for stackless engines.
///
/// A method and no `const fn`, because the page the two windows meet at is
/// this run's and not this build's: the stack the host lends decides how many
/// pages are left below it. A host that lends none states no boundary, and
/// then no extent leaves the namespace disjoint.
pub fn private_stack_pages(pages: u32) -> bool {
    private_stack_pages_for(pages, PointerWidth::Bits32)
}

/// Whether an extent leaves the private stack disjoint at this pointer width.
pub fn private_stack_pages_for(pages: u32, width: PointerWidth) -> bool {
    pages != 0 && max_memory_pages_for(width).is_some_and(|most| pages <= most)
}

/// A permission-checked view of fixed PolyASM guest memory.
pub trait PortableGuestMemory {
    /// Returns the immutable physical base of the fixed linear allocation.
    fn linear_base_ptr(&self) -> *const u8;

    /// Returns the mutable physical base of the fixed linear allocation.
    fn linear_base_mut_ptr(&mut self) -> *mut u8;

    /// Returns whether the fixed linear memory is empty.
    #[inline]
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the fixed linear-memory byte length.
    fn len(&self) -> usize;

    /// Borrows a validated linear-memory or private-stack range.
    fn read(
        &self,
        address: u64,
        len: usize,
        site: Option<Site>,
    ) -> Result<&[u8]>;

    /// Mutably borrows a validated writable range.
    fn write(
        &mut self,
        address: u64,
        len: usize,
        site: Option<Site>,
    ) -> Result<&mut [u8]>;
}

pub struct Memory<M> {
    layout: MemoryLayout,
    // The stack releases its placed window before `linear` releases the
    // reservation that contains it: fields drop in declaration order.
    stack: StackStore,
    linear: Box<M>,
    read_only: Vec<Range<usize>>,
    /// Whether the host refuses every write the guest's image forbids.
    read_only_enforced: bool,
    stack_address: usize,
    stack_bytes: usize,
    guest_stack_base: u64,
    guest_stack_top: u64,
    /// Lowest private-stack offset any guest write has reached.
    ///
    /// The stack is entered at its top and grows down, so every byte a guest
    /// can still observe from an earlier entry lies at or above this offset,
    /// and nothing below it carries a guest write. Clearing the stack for the
    /// following entry therefore has to clear exactly this suffix; clearing
    /// the whole eight-megabyte extent restates the same guarantee at the cost
    /// of one full-extent `memset` per guest entry.
    stack_dirty: usize,
}

/// The low bytes of a wide value, at the width one access names.
///
/// A narrow atomic and a narrow store are both defined to act on the low bytes
/// of the value the instruction carried and to leave the rest untouched, so
/// the discard belongs to the instruction rather than to this crate.
/// `Primitive` names lossless conversions, checked ones and
/// saturating ones, and a width-defined discard is none of the three, so it is
/// named here: every implementation reads the little-endian bytes it keeps and
/// the array widths are what prove nothing is read that is not there.
trait Narrowed: Sized {
    /// Answers the low bytes of `value` at this width.
    fn narrowed(value: u64) -> Self;
}

impl Narrowed for u8 {
    #[inline]
    fn narrowed(value: u64) -> Self {
        let [low, ..] = value.to_le_bytes();
        low
    }
}

impl Narrowed for u16 {
    #[inline]
    fn narrowed(value: u64) -> Self {
        let [first, second, ..] = value.to_le_bytes();
        Self::from_le_bytes([first, second])
    }
}

impl Narrowed for u32 {
    #[inline]
    fn narrowed(value: u64) -> Self {
        let [first, second, third, fourth, ..] = value.to_le_bytes();
        Self::from_le_bytes([first, second, third, fourth])
    }
}

impl Narrowed for u64 {
    #[inline]
    fn narrowed(value: u64) -> Self {
        value
    }
}

/// Folds one read-modify-write over the value one atomic access observed.
///
/// `$fold` carries the checked slot, the operation and the two values the
/// instruction named. The stored value is read and written in the named byte
/// order, and the signed spelling exists only for the signed minimum and
/// maximum, the two operations that order a value rather than combine it.
///
/// A plain load and a plain store are refused before reaching here, because
/// neither is a read-modify-write; the arms for them answer nothing.
///
/// A compare-and-swap reports the value it observed whether or not it replaced
/// it, so both outcomes carry that value back.
macro_rules! atomic_fold {
    ($fold:expr, $from:ident, $to:ident, $unsigned:ty, $signed:ty) => {{
        let (slot, operation, expected, operand) = $fold;
        let expected = <$unsigned as Narrowed>::narrowed(expected);
        let operand = <$unsigned as Narrowed>::narrowed(operand);
        // SAFETY: identical to the atomic load and store beside this, and
        // `atomic_slot` additionally proved the slot is writable.
        let outcome = unsafe {
            atomic::update::<SEQ_CST, $unsigned, _>(slot.cast(), |stored| {
                let previous = <$unsigned>::$from(stored);
                let next = match operation {
                    AtomicOperation::Add => previous.wrapping_add(operand),
                    AtomicOperation::And => previous & operand,
                    AtomicOperation::CompareAndSwap if previous != expected => {
                        return None;
                    }
                    AtomicOperation::CompareAndSwap
                    | AtomicOperation::Exchange => operand,
                    AtomicOperation::Nand => !(previous & operand),
                    AtomicOperation::Or => previous | operand,
                    AtomicOperation::SignedMax => previous
                        .to_signed()
                        .max(operand.to_signed())
                        .to_unsigned(),
                    AtomicOperation::SignedMin => previous
                        .to_signed()
                        .min(operand.to_signed())
                        .to_unsigned(),
                    AtomicOperation::Sub => previous.wrapping_sub(operand),
                    AtomicOperation::UnsignedMax => previous.max(operand),
                    AtomicOperation::UnsignedMin => previous.min(operand),
                    AtomicOperation::Xor => previous ^ operand,
                    AtomicOperation::Load | AtomicOperation::Store => {
                        return None;
                    }
                };
                Some(next.$to())
            })
        };
        match outcome {
            Ok(stored) | Err(stored) => u64::from(<$unsigned>::$from(stored)),
        }
    }};
}

/// Defines one atomic load, one atomic store and one atomic read-modify-write
/// for one named byte order. Each performs a single indivisible access of the
/// requested width and then names its byte order through the `$from`/`$to`
/// host conversions, exactly as the plain accesses beside them name theirs.
/// Only a compare-and-swap reads `expected`, and it reports the value it
/// observed whether or not it replaced it, so a refused exchange is not an
/// error.
macro_rules! impl_atomic_accesses {
    [ $(
        { $load:ident, $store:ident, $update:ident, $from:ident, $to:ident }
    ),* $(,)? ] => {
        $(
            pub fn $load(
                &mut self,
                address: u64,
                len: usize,
                site: Option<Site>,
            ) -> Result<u64> {
                let slot =
                    self.atomic_slot(address, len, false, site)?;
                // SAFETY: `atomic_slot` proves the slot is owned, in bounds,
                // and naturally aligned for `len`, and every atomic access in
                // this engine shares one discipline.
                Ok(unsafe {
                    match len {
                        1 => u64::from(u8::$from(
                            atomic::load::<SEQ_CST, u8>(slot),
                        )),
                        2 => u64::from(u16::$from(
                            atomic::load::<SEQ_CST, u16>(slot.cast()),
                        )),
                        4 => u64::from(u32::$from(
                            atomic::load::<SEQ_CST, u32>(slot.cast()),
                        )),
                        _ => u64::$from(
                            atomic::load::<SEQ_CST, u64>(slot.cast()),
                        ),
                    }
                })
            }

            pub fn $store(
                &mut self,
                address: u64,
                len: usize,
                value: u64,
                site: Option<Site>,
            ) -> Result<()> {
                let slot =
                    self.atomic_slot(address, len, true, site)?;
                // SAFETY: identical to the atomic load above, and
                // `atomic_slot` additionally proved the slot is writable.
                unsafe {
                    match len {
                        1 => atomic::store::<SEQ_CST, u8>(
                            slot,
                            u8::narrowed(value).$to(),
                        ),
                        2 => atomic::store::<SEQ_CST, u16>(
                            slot.cast(),
                            u16::narrowed(value).$to(),
                        ),
                        4 => atomic::store::<SEQ_CST, u32>(
                            slot.cast(),
                            u32::narrowed(value).$to(),
                        ),
                        _ => atomic::store::<SEQ_CST, u64>(
                            slot.cast(),
                            value.$to(),
                        ),
                    }
                }
                Ok(())
            }

            /// Performs one indivisible read-modify-write of `len` bytes.
            ///
            /// A load names no source and a store no destination, so neither
            /// is a read-modify-write and neither belongs here; both are
            /// refused before the slot is touched.
            ///
            /// The two are named rather than asked about. The format answered
            /// this through `names_destination` and `names_source`, each a
            /// `matches!` against one operation name, and both are gone: the
            /// registry states `AtomicLoad`, `AtomicStore` and `Atomic` as
            /// three schemas, so a row reaches the body its schema names and
            /// the question no longer has an opcode to be asked of. What
            /// arrives here is a decoded operation and not a row, so the pair
            /// that is no fold is stated here, at the one body that cannot
            /// perform it.
            ///
            /// One atomic names more values than Clippy's argument count
            /// allows, and the narrowing and the widening around the accessed
            /// width both vanish at the widest one.
            #[allow(
                clippy::too_many_arguments,
                clippy::unnecessary_cast,
                clippy::useless_conversion,
                reason = "this macro writes one body per accessed width, and \
                          at the widest one the narrowing and the widening \
                          around it are both the identity"
            )]
            pub fn $update(
                &mut self,
                address: u64,
                len: usize,
                operation: AtomicOperation,
                expected: u64,
                operand: u64,
                site: Option<Site>,
            ) -> Result<u64> {
                if matches!(
                    operation,
                    AtomicOperation::Load | AtomicOperation::Store
                ) {
                    let kind = ErrorKind::InvalidArgument;
                    return Err(failure(kind, site));
                }
                let slot =
                    self.atomic_slot(address, len, true, site)?;
                let fold = (slot, operation, expected, operand);
                Ok(match len {
                    1 => atomic_fold!(fold, $from, $to, u8, i8),
                    2 => atomic_fold!(fold, $from, $to, u16, i16),
                    4 => atomic_fold!(fold, $from, $to, u32, i32),
                    _ => atomic_fold!(fold, $from, $to, u64, i64),
                })
            }
        )*
    };
}

impl<M> Memory<M>
where
    M: FixedMemory,
{
    impl_atomic_accesses![
        {
            atomic_load_little,
            atomic_store_little,
            atomic_update_little,
            from_le,
            to_le
        },
        {
            atomic_load_big,
            atomic_store_big,
            atomic_update_big,
            from_be,
            to_be
        },
    ];

    /// Captures one allocation, zeroing everything the image does not cover.
    ///
    /// Named for what it does to the bytes, which is the whole of what parts
    /// it from [`Self::preserving`].
    pub fn clearing(
        linear: M,
        pages: u32,
        initialized: &[u8],
        read_only: &[Range<usize>],
    ) -> Result<Self> {
        Self::clearing_with_width(
            linear,
            pages,
            initialized,
            read_only,
            PointerWidth::Bits32,
        )
    }

    /// Captures and clears a guest extent using its declared pointer ABI.
    pub fn clearing_with_width(
        linear: M,
        pages: u32,
        initialized: &[u8],
        read_only: &[Range<usize>],
        width: PointerWidth,
    ) -> Result<Self> {
        Self::build(
            linear,
            pages,
            initialized,
            read_only,
            Residue::Zeroed,
            PrivateStack::Present,
            width,
        )
    }

    /// Captures one allocation, leaving what the image does not cover alone.
    pub fn preserving(
        linear: M,
        pages: u32,
        initialized: &[u8],
        read_only: &[Range<usize>],
        stack: PrivateStack,
    ) -> Result<Self> {
        Self::preserving_with_width(
            linear,
            pages,
            initialized,
            read_only,
            stack,
            PointerWidth::Bits32,
        )
    }

    /// Captures an existing guest extent using its declared pointer ABI.
    pub fn preserving_with_width(
        linear: M,
        pages: u32,
        initialized: &[u8],
        read_only: &[Range<usize>],
        stack: PrivateStack,
        width: PointerWidth,
    ) -> Result<Self> {
        Self::build(
            linear,
            pages,
            initialized,
            read_only,
            Residue::Kept,
            stack,
            width,
        )
    }

    /// Captures one fixed allocation as this instance's guest memory.
    ///
    /// A previous instance over this same allocation may have left part of it
    /// non-writable, so a reserved layout is committed again before the image
    /// is written; the image is written before it is refused again.
    ///
    /// A domain carrying no linked PolyASM image runs no portable code and
    /// therefore owns no private stack; it is exactly as complete over its
    /// linear memory as one that does, so the extent is captured here and
    /// `observe` names that capture instead of the constant.
    ///
    /// LANG rule 12 makes an atomic unconditional, so an instance exists only
    /// over memory an atomic can be performed on: every base it has carries
    /// [`ATOMIC_ALIGNMENT`]. `observe` re-proves both pointers against exactly
    /// the values checked here, so `atomic_slot` decides on the guest address
    /// and never on where the host placed the memory.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "build_memory",
        level = tracing::Level::INFO,
        skip(linear, initialized, read_only),
        err(Display),
    ))]
    fn build(
        linear: M,
        pages: u32,
        initialized: &[u8],
        read_only: &[Range<usize>],
        residue: Residue,
        stack: PrivateStack,
        width: PointerWidth,
    ) -> Result<Self> {
        if stack.wanted() && !private_stack_pages_for(pages, width) {
            return Err(Error::in_module(ErrorKind::InvalidModule));
        }
        let (guest_stack_base, guest_stack_top) = if stack.wanted() {
            (
                stack_base_for(width).ok_or_else(|| {
                    Error::in_module(ErrorKind::MemoryUnavailable)
                })?,
                stack_top_for(width).ok_or_else(|| {
                    Error::in_module(ErrorKind::MemoryUnavailable)
                })?,
            )
        } else {
            (0, 0)
        };
        let mut linear = Box::new(linear);
        let layout =
            MemoryLayout::capture_for_width(&mut *linear, pages, width)
                .ok_or_else(|| {
                    Error::in_module(ErrorKind::MemoryUnavailable)
                })?;
        if initialized.len() > layout.bytes()
            || !valid_read_only(read_only, initialized.len())
        {
            return Err(Error::in_module(ErrorKind::InvalidModule));
        }

        if layout.is_reserved() {
            let base =
                ::core::ptr::without_provenance_mut::<u8>(layout.address());
            // SAFETY: the layout heads a live reservation and the window is
            // the extent it captured.
            let _committed = unsafe {
                crate::sys::linux::virtual_memory::commit_at(
                    base,
                    layout.bytes(),
                )
            };
            #[cfg(feature = "tracing")]
            if _committed.is_err() {
                ::tracing::error!(
                    bytes = layout.bytes(),
                    "a reserved guest window did not commit",
                );
            }
        }
        let bytes = linear.as_mut_slice();
        if residue.zeroed() {
            bytes.fill(0);
        }
        let head = bytes
            .get_mut(..initialized.len())
            .ok_or_else(|| Error::in_module(ErrorKind::MemoryUnavailable))?;
        head.copy_from_slice(initialized);
        let read_only_enforced = protect_read_only(layout, read_only);

        let stack_bytes = match stack {
            PrivateStack::Present => self::stack_bytes().ok_or_else(|| {
                Error::in_module(ErrorKind::MemoryUnavailable)
            })?,
            PrivateStack::Absent => 0,
        };
        let stack = StackStore::try_reserved(layout, stack_bytes)?;
        let stack_address = stack.as_ptr().addr();
        if !layout.address().is_multiple_of(ATOMIC_ALIGNMENT)
            || (stack_bytes > 0
                && !stack_address.is_multiple_of(ATOMIC_ALIGNMENT))
        {
            return Err(Error::in_module(ErrorKind::MemoryUnavailable));
        }

        Ok(Self {
            layout,
            linear,
            read_only: read_only.to_vec(),
            read_only_enforced,
            stack_dirty: stack.len(),
            stack,
            stack_address,
            stack_bytes,
            guest_stack_base,
            guest_stack_top,
        })
    }

    #[inline]
    pub const fn layout(&self) -> MemoryLayout {
        self.layout
    }

    #[inline]
    pub fn linear(&self) -> &M {
        &self.linear
    }

    #[inline]
    pub fn linear_mut(&mut self) -> &mut M {
        &mut self.linear
    }

    pub fn check_linear_identity(&mut self, site: Option<Site>) -> Result<()> {
        if self.layout.matches(&mut *self.linear) {
            return Ok(());
        }
        Err(failure(ErrorKind::MemoryUnavailable, site))
    }

    /// Re-proves that both guest extents are still the ones captured.
    ///
    /// Only the PolyASM machine calls this, and it executes on the private
    /// stack, so here the instance must both own that stack and still hold the
    /// extent captured for it.
    pub fn check_identity(&mut self, site: Option<Site>) -> Result<()> {
        self.check_linear_identity(site)?;
        if self.stack.as_ptr().addr() != self.stack_address
            || Some(self.stack.len()) != stack_bytes()
        {
            return Err(failure(ErrorKind::MemoryUnavailable, site));
        }
        Ok(())
    }

    /// Returns whether the host refuses every write the image forbids.
    #[inline]
    pub const fn read_only_enforced(&self) -> bool {
        self.read_only_enforced
    }

    /// Returns the non-writable ranges this instance is built over.
    pub fn read_only_ranges(&self) -> &[Range<usize>] {
        &self.read_only
    }

    /// Returns whether one linear-memory extent is non-writable.
    ///
    /// This is the exact test `write` performs, reached from compiled code
    /// only for a store the inline hull test could not answer.
    pub fn refuses_write(&self, offset: usize, len: usize) -> bool {
        match offset.checked_add(len) {
            Some(end) => self.is_read_only(&(offset..end)),
            None => true,
        }
    }

    /// Records that a body wrote the stack from `offset` upward.
    ///
    /// Every stack write this memory serves lowers the mark through here, so
    /// the next [`Self::reset_stack`] zeroes exactly what the last call
    /// dirtied. The three writing paths reached it by restating
    /// `stack_dirty.min(start)` in their own words, which is three readings of
    /// one rule and three places for it to drift; the offset is clamped to the
    /// stack here so no caller has to know the length to report a write.
    ///
    /// A compiled body writes the stack itself and reports the lowest offset
    /// it reached once, on the way out, rather than through this method on
    /// every store.
    pub fn mark_stack_dirty(&mut self, offset: usize) {
        self.stack_dirty = self.stack_dirty.min(offset.min(self.stack.len()));
    }

    /// Clears the private stack suffix the last entry reached.
    ///
    /// Only the suffix, because [`Self::mark_stack_dirty`] says how far down
    /// a guest writes and nothing below that mark carries a guest write.
    /// The mark is read through `get_mut` rather than sliced with,
    /// so a mark that has drifted past the stack refuses the reset instead of
    /// faulting the host in the middle of a guest entry.
    pub fn reset_stack(&mut self, site: Option<Site>) -> Result<()> {
        self.check_identity(site)?;
        let len = self.stack.len();
        let start =
            self.stack_dirty.max(len.saturating_sub(STACK_RESET_WINDOW));
        let Some(dirtied) = self.stack.get_mut(start..) else {
            return Err(failure(ErrorKind::MemoryOutOfBounds, site));
        };
        dirtied.fill(0);
        self.stack_dirty = len;
        Ok(())
    }

    /// Answers the address this process mapped the guest's memory at.
    ///
    /// Zero where nothing has mapped one, which is an address every access
    /// then faults on, and never a page it quietly reaches. It stands as a
    /// method and no `const fn`, because the answer is the kernel's and not
    /// this build's.
    #[inline]
    pub fn linear_base(&self) -> u64 {
        crate::global::linear_memory_base()
            .map_or(0, |base| u64::from_usize(base))
    }

    /// Answers the guest address a fresh stack pointer starts at.
    ///
    /// The top of the private stack window, because PolyASM pushes downward.
    /// Nothing where this host states no stack to place a guest on, which is
    /// the same absence every other figure of the window answers with.
    #[inline]
    pub fn stack_pointer(&self) -> Option<u64> {
        (self.stack_bytes > 0).then_some(self.guest_stack_top)
    }

    /// Returns the host address of byte zero of the private stack.
    ///
    /// A compiled body resolves guest addresses itself, so it needs the same
    /// two windows `region` resolves through rather than one call per access.
    #[inline]
    pub fn stack_base_mut_ptr(&mut self) -> *mut u8 {
        self.stack.as_mut_ptr()
    }

    /// Returns the private-stack byte length.
    #[inline]
    pub fn stack_len(&self) -> usize {
        self.stack.len()
    }

    #[inline]
    pub const fn stack_dirty_mut_ptr(&mut self) -> *mut usize {
        &raw mut self.stack_dirty
    }

    #[inline]
    pub const fn stack_reset_window() -> usize {
        STACK_RESET_WINDOW
    }

    #[inline]
    pub fn load_little(
        &self,
        address: u64,
        len: usize,
        site: Option<Site>,
    ) -> Result<u64> {
        let bytes = self.read(address, len, site)?;
        if len > mem::size_of::<u64>() {
            return Err(failure(ErrorKind::InvalidArgument, site));
        }
        let mut value = [0; mem::size_of::<u64>()];
        match len {
            1 => copy_head::<1>(&mut value, bytes, site)?,
            2 => copy_head::<2>(&mut value, bytes, site)?,
            4 => copy_head::<4>(&mut value, bytes, site)?,
            8 => copy_head::<8>(&mut value, bytes, site)?,
            _ => {
                let head = value
                    .get_mut(..len)
                    .filter(|head| head.len() == bytes.len());
                head.ok_or_else(|| failure(ErrorKind::InvalidArgument, site))?
                    .copy_from_slice(bytes);
            }
        }
        Ok(u64::from_le_bytes(value))
    }

    pub fn load_big(
        &self,
        address: u64,
        len: usize,
        site: Option<Site>,
    ) -> Result<u64> {
        let bytes = self.read(address, len, site)?;
        if len > mem::size_of::<u64>() {
            return Err(failure(ErrorKind::InvalidArgument, site));
        }
        let mut value = [0; mem::size_of::<u64>()];
        let tail = mem::size_of::<u64>()
            .checked_sub(len)
            .and_then(|start| value.get_mut(start..))
            .filter(|tail| tail.len() == bytes.len())
            .ok_or_else(|| failure(ErrorKind::InvalidArgument, site))?;
        tail.copy_from_slice(bytes);
        Ok(u64::from_be_bytes(value))
    }

    #[inline]
    pub fn store_little(
        &mut self,
        address: u64,
        len: usize,
        value: u64,
        site: Option<Site>,
    ) -> Result<()> {
        if len > mem::size_of::<u64>() {
            return Err(failure(ErrorKind::InvalidArgument, site));
        }
        let bytes = value.to_le_bytes();
        let slot = self.write(address, len, site)?;
        match len {
            1 => copy_head::<1>(slot, &bytes, site)?,
            2 => copy_head::<2>(slot, &bytes, site)?,
            4 => copy_head::<4>(slot, &bytes, site)?,
            8 => copy_head::<8>(slot, &bytes, site)?,
            _ => {
                let head =
                    bytes.get(..len).filter(|head| head.len() == slot.len());
                slot.copy_from_slice(head.ok_or_else(|| {
                    failure(ErrorKind::InvalidArgument, site)
                })?);
            }
        }
        Ok(())
    }

    pub fn store_big(
        &mut self,
        address: u64,
        len: usize,
        value: u64,
        site: Option<Site>,
    ) -> Result<()> {
        if len > mem::size_of::<u64>() {
            return Err(failure(ErrorKind::InvalidArgument, site));
        }
        let bytes = value.to_be_bytes();
        let tail = mem::size_of::<u64>()
            .checked_sub(len)
            .and_then(|start| bytes.get(start..))
            .ok_or_else(|| failure(ErrorKind::InvalidArgument, site))?;
        let slot = self.write(address, len, site)?;
        if slot.len() != tail.len() {
            return Err(failure(ErrorKind::InvalidArgument, site));
        }
        slot.copy_from_slice(tail);
        Ok(())
    }

    /// Resolves one indivisible access to a host slot, or refuses it.
    ///
    /// No machine an FPGA board can synthesize keeps an access that straddles
    /// its own width indivisible, so a misaligned address is refused exactly
    /// as an address outside the memory is. The guest address alone decides
    /// that: `build` proved both bases carry [`ATOMIC_ALIGNMENT`], so the host
    /// slot of an accepted address is aligned wherever the allocator placed
    /// the region.
    fn atomic_slot(
        &mut self,
        address: u64,
        len: usize,
        write: bool,
        site: Option<Site>,
    ) -> Result<*mut u8> {
        if !len.is_power_of_two() || len > mem::size_of::<u64>() {
            return Err(failure(ErrorKind::InvalidArgument, site));
        }
        if !address.is_multiple_of(u64::from_usize(len)) {
            return Err(failure(ErrorKind::MemoryOutOfBounds, site));
        }
        let slot = match self.region(address, len, site)? {
            Region::Linear(range) => {
                if write && self.is_read_only(&range) {
                    return Err(failure(ErrorKind::MemoryReadOnly, site));
                }
                self.linear
                    .as_mut_slice()
                    .get_mut(range)
                    .ok_or_else(|| failure(ErrorKind::MemoryOutOfBounds, site))?
                    .as_mut_ptr()
            }
            Region::Stack(range) => {
                if write {
                    self.mark_stack_dirty(range.start);
                }
                self.stack
                    .get_mut(range)
                    .ok_or_else(|| failure(ErrorKind::MemoryOutOfBounds, site))?
                    .as_mut_ptr()
            }
        };
        Ok(slot)
    }

    /// Answers whether `range` meets any non-writable range, by one search.
    ///
    /// `link` records one range per non-writable data record, so a module the
    /// size of a lakehouse guest carries hundreds of thousands of them and a
    /// scan here would cost that whole vector on every guest write. Only
    /// `valid_read_only` builds it, and it admits ascending, disjoint ranges
    /// alone, so the one item that can overlap is the last starting before
    /// `range` ends: any earlier overlap implies that one overlaps too.
    fn is_read_only(&self, range: &Range<usize>) -> bool {
        let index = self
            .read_only
            .partition_point(|item| item.start < range.end);
        index
            .checked_sub(1)
            .and_then(|index| self.read_only.get(index))
            .is_some_and(|item| item.end > range.start)
    }

    /// Re-proves both extents against exactly what is captured.
    ///
    /// The captured stack extent is what [`stack_bytes`] answered where the
    /// instance owns the private stack and zero where it does not, so a domain
    /// built without one serves its linear memory while a stack that moved or
    /// changed length still fails closed.
    #[inline]
    fn observe(&self) -> bool {
        self.linear.as_slice().as_ptr().addr() == self.layout.address()
            && self.linear.as_slice().len() == self.layout.bytes()
            && self.linear.is_pinned() == self.layout.is_pinned()
            && self.stack.as_ptr().addr() == self.stack_address
            && self.stack.len() == self.stack_bytes
    }

    #[inline]
    fn region(
        &self,
        address: u64,
        len: usize,
        site: Option<Site>,
    ) -> Result<Region> {
        if !self.observe() {
            return Err(failure(ErrorKind::MemoryUnavailable, site));
        }
        if let Some(range) = offset_range(address, len, self.linear.len()) {
            return Ok(Region::Linear(range));
        }
        if let Some(offset) = address.checked_sub(self.linear_base())
            && let Some(range) = offset_range(offset, len, self.linear.len())
        {
            return Ok(Region::Linear(range));
        }
        if let Some(offset) = address.checked_sub(self.guest_stack_base)
            && let Some(range) = offset_range(offset, len, self.stack.len())
        {
            return Ok(Region::Stack(range));
        }
        Err(failure(ErrorKind::MemoryOutOfBounds, site))
    }
}

// SAFETY: `linear` is boxed before its identity is captured, and the wrapper
// exposes neither replacement nor resize operations for that provider.
unsafe impl<M> FixedMemory for Memory<M>
where
    M: FixedMemory,
{
    #[inline]
    fn as_slice(&self) -> &[u8] {
        self.linear.as_slice()
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [u8] {
        self.linear.as_mut_slice()
    }

    #[inline]
    fn is_pinned(&self) -> bool {
        self.linear.is_pinned()
    }

    #[inline]
    fn is_reserved(&self) -> bool {
        self.linear.is_reserved()
    }
}

impl<M> PortableGuestMemory for Memory<M>
where
    M: FixedMemory,
{
    #[inline]
    fn linear_base_ptr(&self) -> *const u8 {
        self.linear.as_slice().as_ptr()
    }

    #[inline]
    fn linear_base_mut_ptr(&mut self) -> *mut u8 {
        self.linear.as_mut_slice().as_mut_ptr()
    }

    #[inline]
    fn len(&self) -> usize {
        self.linear.len()
    }

    /// Borrows a range through [`Self::region`], which is what `write` reads
    /// its range through.
    ///
    /// One resolution for both halves, so the two prove the same things about
    /// the memory before they answer. That matters to a caller holding both
    /// answers: `stepped` discards the error `write` carries and
    /// `polytime-backend-interpret` rebuilds a reason from the difference
    /// between the two, and a span lent for reading while refused for writing
    /// names the image's non-writable spans only where reading proved
    /// everything writing did. Reading three probes of its own proved the
    /// range and not the memory, so a provider that had moved underneath both
    /// refused the write for a reason the reader could not see and the caller
    /// stated the one reason left, which was the wrong one.
    #[inline]
    fn read(
        &self,
        address: u64,
        len: usize,
        site: Option<Site>,
    ) -> Result<&[u8]> {
        match self.region(address, len, site)? {
            Region::Linear(range) => self
                .linear
                .as_slice()
                .get(range)
                .ok_or_else(|| failure(ErrorKind::MemoryOutOfBounds, site)),
            Region::Stack(range) => self
                .stack
                .get(range)
                .ok_or_else(|| failure(ErrorKind::MemoryOutOfBounds, site)),
        }
    }

    #[inline]
    fn write(
        &mut self,
        address: u64,
        len: usize,
        site: Option<Site>,
    ) -> Result<&mut [u8]> {
        if !self.observe() {
            return Err(failure(ErrorKind::MemoryUnavailable, site));
        }
        if let Some(offset) = address.checked_sub(self.guest_stack_base)
            && let Some(range) = offset_range(offset, len, self.stack.len())
        {
            self.mark_stack_dirty(range.start);
            return self
                .stack
                .get_mut(range)
                .ok_or_else(|| failure(ErrorKind::MemoryOutOfBounds, site));
        }
        match self.region(address, len, site)? {
            Region::Linear(range) => {
                if self.is_read_only(&range) {
                    return Err(failure(ErrorKind::MemoryReadOnly, site));
                }
                self.linear
                    .as_mut_slice()
                    .get_mut(range)
                    .ok_or_else(|| failure(ErrorKind::MemoryOutOfBounds, site))
            }
            Region::Stack(range) => {
                self.mark_stack_dirty(range.start);
                self.stack
                    .get_mut(range)
                    .ok_or_else(|| failure(ErrorKind::MemoryOutOfBounds, site))
            }
        }
    }
}

enum Region {
    Linear(Range<usize>),
    Stack(Range<usize>),
}

/// Copies a fixed-width prefix from one byte run into another.
///
/// The width is a type parameter, so each of the four ordinary access widths
/// lowers to one move of a known size rather than to a call whose length is
/// only known at run time. A run too short for the width answers a refusal:
/// the callers derive both lengths from the same access, so the refusal is
/// dead, and it is a refusal because that is the form a
/// reader can check.
#[inline]
fn copy_head<const N: usize>(
    destination: &mut [u8],
    source: &[u8],
    site: Option<Site>,
) -> Result<()> {
    let source = source
        .first_chunk::<N>()
        .ok_or_else(|| failure(ErrorKind::InvalidArgument, site))?;
    let destination = destination
        .first_chunk_mut::<N>()
        .ok_or_else(|| failure(ErrorKind::InvalidArgument, site))?;
    *destination = *source;
    Ok(())
}

#[inline]
fn offset_range(
    address: u64,
    len: usize,
    bound: usize,
) -> Option<Range<usize>> {
    let start = usize::try_from(address).ok()?;
    let end = start.checked_add(len)?;
    (end <= bound).then_some(start..end)
}

fn valid_read_only(ranges: &[Range<usize>], initialized: usize) -> bool {
    let mut previous = 0;
    for range in ranges {
        if range.start > range.end
            || range.end > initialized
            || range.start < previous
        {
            return false;
        }
        previous = range.end;
    }
    true
}

#[inline]
fn failure(kind: ErrorKind, site: Option<Site>) -> Error {
    Error::in_site(InSite { kind, site })
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::{vec, vec::Vec};

    use ::wasm_direct_core::page::PAGE_SIZE;

    use super::*;

    struct Relocating {
        active: usize,
        allocations: [Vec<u8>; 2],
    }

    /// Deliberately violates `FixedMemory` to prove fail-closed identity
    /// checks.
    unsafe impl FixedMemory for Relocating {
        fn as_slice(&self) -> &[u8] {
            &self.allocations[self.active]
        }

        fn as_mut_slice(&mut self) -> &mut [u8] {
            &mut self.allocations[self.active]
        }
    }

    /// Places the guest base at a chosen residue of `ATOMIC_ALIGNMENT`, which
    /// is the one thing an atomic's outcome must never depend on.
    struct Skewed {
        bytes: Vec<u8>,
        skew: usize,
    }

    impl Skewed {
        /// Answers a buffer whose guest base sits at the residue named.
        fn at_residue(residue: usize) -> Self {
            let bytes = vec![0; PAGE_SIZE + ATOMIC_ALIGNMENT];
            let base = bytes.as_ptr().addr();
            let skew = (ATOMIC_ALIGNMENT + residue - base % ATOMIC_ALIGNMENT)
                % ATOMIC_ALIGNMENT;
            Self { bytes, skew }
        }
    }

    // SAFETY: the buffer is allocated once and the view never moves or resizes.
    unsafe impl FixedMemory for Skewed {
        fn as_slice(&self) -> &[u8] {
            &self.bytes[self.skew..self.skew + PAGE_SIZE]
        }

        fn as_mut_slice(&mut self) -> &mut [u8] {
            &mut self.bytes[self.skew..self.skew + PAGE_SIZE]
        }
    }

    #[test]
    fn allocation_identity_and_explicit_endian_are_stable() {
        let mut memory =
            Memory::clearing([0_u8; PAGE_SIZE], 1, &[1, 2, 3, 4], &[]).unwrap();
        let base = memory.linear_base_ptr();
        assert_eq!(memory.linear_base_mut_ptr().cast_const(), base);
        memory
            .store_big(8, 4, 0x0102_0304, Some(Site { function: 1, pc: 2 }))
            .unwrap();
        memory
            .store_little(12, 4, 0x0102_0304, Some(Site { function: 1, pc: 3 }))
            .unwrap();

        assert_eq!(
            memory
                .load_big(8, 4, Some(Site { function: 1, pc: 4 }))
                .unwrap(),
            0x0102_0304
        );
        assert_eq!(
            memory
                .load_little(12, 4, Some(Site { function: 1, pc: 5 }))
                .unwrap(),
            0x0102_0304
        );
        assert_eq!(
            memory
                .read(8, 8, Some(Site { function: 1, pc: 6 }))
                .unwrap(),
            &[1, 2, 3, 4, 4, 3, 2, 1]
        );
        assert_eq!(memory.linear_base_ptr(), base);
        assert_eq!(memory.stack_pointer(), stack_top());
        memory
            .check_identity(Some(Site { function: 1, pc: 7 }))
            .unwrap();
    }

    #[test]
    fn private_stack_namespace_has_one_exact_linear_page_limit() {
        let most = max_memory_pages().expect("this host lends no stack");
        let base = stack_base().expect("this host lends no stack");
        let top = stack_top().expect("this host lends no stack");
        let bytes = stack_bytes().expect("this host lends no stack");
        assert!(private_stack_pages(most));
        assert!(!private_stack_pages(0));
        assert!(!private_stack_pages(most + 1));
        assert_eq!(u64::from(most) * u64::from_usize(PAGE_SIZE), base);
        assert_eq!(base + u64::from_usize(bytes), top);

        let memory = Memory::clearing([0_u8; PAGE_SIZE], 1, &[], &[]).unwrap();
        assert!(
            memory
                .read(base, 1, Some(Site { function: 1, pc: 8 }))
                .is_ok()
        );
        assert!(
            memory
                .read(top - 1, 1, Some(Site { function: 1, pc: 9 }))
                .is_ok()
        );
        for address in [
            u64::from_usize(PAGE_SIZE),
            base - 1,
            top,
            guest_address_bytes() - 1,
        ] {
            assert_eq!(
                memory
                    .read(
                        address,
                        1,
                        Some(Site {
                            function: 1,
                            pc: 10
                        })
                    )
                    .unwrap_err()
                    .kind(),
                ErrorKind::MemoryOutOfBounds,
            );
        }
    }

    #[test]
    fn polyasm64_stack_uses_addresses_above_large_checkpoint_memory() {
        let Some(base) = stack_base_for(PointerWidth::Bits64) else {
            return;
        };
        let mut memory = Memory::clearing_with_width(
            [0_u8; PAGE_SIZE],
            1,
            &[],
            &[],
            PointerWidth::Bits64,
        )
        .unwrap();
        assert_eq!(memory.layout().pointer_width(), PointerWidth::Bits64);
        assert!(base > 65_u64 * (1 << 30));
        assert_eq!(memory.stack_pointer(), stack_top_for(PointerWidth::Bits64));
        memory.write(base, 1, None).unwrap()[0] = 0xa5;
        assert_eq!(memory.read(base, 1, None).unwrap(), &[0xa5]);
        assert_eq!(
            memory
                .read(stack_base().unwrap(), 1, None)
                .unwrap_err()
                .kind(),
            ErrorKind::MemoryOutOfBounds
        );
    }

    /// An atomic load must leave the location exactly as it found it, and a
    /// read-only range carries the plain permissions: readable, never
    /// writable.
    #[test]
    fn atomic_accesses_name_their_byte_order_and_refuse_misalignment() {
        let read_only = 4..8;
        let mut memory = Memory::clearing(
            [0_u8; PAGE_SIZE],
            1,
            &[0; 8],
            ::core::slice::from_ref(&read_only),
        )
        .unwrap();

        memory
            .atomic_store_little(
                8,
                4,
                0x0102_0304,
                Some(Site { function: 1, pc: 2 }),
            )
            .unwrap();
        memory
            .atomic_store_big(
                16,
                8,
                0x0102_0304,
                Some(Site { function: 1, pc: 3 }),
            )
            .unwrap();

        assert_eq!(
            memory
                .read(8, 4, Some(Site { function: 1, pc: 4 }))
                .unwrap(),
            &[4, 3, 2, 1]
        );
        assert_eq!(
            memory
                .read(16, 8, Some(Site { function: 1, pc: 5 }))
                .unwrap(),
            &[0, 0, 0, 0, 1, 2, 3, 4]
        );
        assert_eq!(
            memory
                .atomic_load_little(8, 4, Some(Site { function: 1, pc: 6 }))
                .unwrap(),
            0x0102_0304
        );
        assert_eq!(
            memory
                .atomic_load_big(16, 8, Some(Site { function: 1, pc: 7 }))
                .unwrap(),
            0x0102_0304
        );
        assert_eq!(
            memory
                .load_little(8, 4, Some(Site { function: 1, pc: 8 }))
                .unwrap(),
            0x0102_0304
        );
        assert_eq!(
            memory
                .atomic_load_little(4, 4, Some(Site { function: 1, pc: 9 }))
                .unwrap(),
            0
        );
        assert_eq!(
            memory
                .atomic_store_little(
                    4,
                    4,
                    1,
                    Some(Site {
                        function: 1,
                        pc: 10
                    })
                )
                .unwrap_err()
                .kind(),
            ErrorKind::MemoryReadOnly
        );
        assert_eq!(
            memory
                .atomic_load_big(
                    10,
                    4,
                    Some(Site {
                        function: 1,
                        pc: 11
                    })
                )
                .unwrap_err()
                .kind(),
            ErrorKind::MemoryOutOfBounds
        );
        assert_eq!(
            memory
                .atomic_store_little(
                    u64::from_usize(PAGE_SIZE),
                    4,
                    0,
                    Some(Site {
                        function: 1,
                        pc: 12
                    }),
                )
                .unwrap_err()
                .kind(),
            ErrorKind::MemoryOutOfBounds
        );
        assert_eq!(
            memory
                .atomic_load_little(
                    0,
                    3,
                    Some(Site {
                        function: 1,
                        pc: 13
                    })
                )
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidArgument
        );
    }

    /// A base an indivisible widest access cannot be performed on is refused
    /// before one instruction runs, so no accepted instance can let host
    /// placement decide an atomic. Judging the host slot instead would have
    /// accepted guest address 4 at width 8 on a base congruent to 4, and
    /// refused guest address 8 on the very same base.
    ///
    /// Every aligned neighbour of those refusals is served, and the private
    /// stack answers the same way as linear memory.
    #[test]
    fn atomic_alignment_follows_the_guest_address_not_the_host_base() {
        let stack = stack_base().expect("this host lends no stack");
        for residue in 1..ATOMIC_ALIGNMENT {
            let Err(error) =
                Memory::clearing(Skewed::at_residue(residue), 1, &[], &[])
            else {
                panic!("residue {residue} is accepted");
            };
            assert_eq!(error.kind(), ErrorKind::MemoryUnavailable);
        }

        let provider = Skewed::at_residue(0);
        let base = provider.as_slice().as_ptr().addr();
        assert!(base.is_multiple_of(ATOMIC_ALIGNMENT));
        let mut memory = Memory::clearing(provider, 1, &[], &[]).unwrap();

        for len in [2, 4, 8] {
            let width = u64::from_usize(len);
            for address in 1..width {
                assert_eq!(
                    memory
                        .atomic_load_big(
                            address,
                            len,
                            Some(Site { function: 1, pc: 2 })
                        )
                        .unwrap_err()
                        .kind(),
                    ErrorKind::MemoryOutOfBounds
                );
                assert_eq!(
                    memory
                        .atomic_store_little(
                            address,
                            len,
                            1,
                            Some(Site { function: 1, pc: 3 })
                        )
                        .unwrap_err()
                        .kind(),
                    ErrorKind::MemoryOutOfBounds
                );
                assert_eq!(
                    memory
                        .atomic_update_little(
                            address,
                            len,
                            AtomicOperation::Add,
                            0,
                            1,
                            Some(Site { function: 1, pc: 4 }),
                        )
                        .unwrap_err()
                        .kind(),
                    ErrorKind::MemoryOutOfBounds
                );
            }

            memory
                .atomic_store_little(
                    0,
                    len,
                    3,
                    Some(Site { function: 1, pc: 5 }),
                )
                .unwrap();
            assert_eq!(
                memory
                    .atomic_load_little(
                        0,
                        len,
                        Some(Site { function: 1, pc: 6 })
                    )
                    .unwrap(),
                3
            );
            assert_eq!(
                memory
                    .atomic_update_big(
                        width,
                        len,
                        AtomicOperation::Add,
                        0,
                        5,
                        Some(Site { function: 1, pc: 7 }),
                    )
                    .unwrap(),
                0
            );
            assert_eq!(
                memory
                    .atomic_load_big(
                        width,
                        len,
                        Some(Site { function: 1, pc: 8 })
                    )
                    .unwrap(),
                5
            );
            assert_eq!(
                memory
                    .atomic_load_little(
                        stack + 1,
                        len,
                        Some(Site { function: 1, pc: 9 })
                    )
                    .unwrap_err()
                    .kind(),
                ErrorKind::MemoryOutOfBounds
            );
            memory
                .atomic_store_big(
                    stack + width,
                    len,
                    9,
                    Some(Site {
                        function: 1,
                        pc: 10,
                    }),
                )
                .unwrap();
            assert_eq!(
                memory
                    .atomic_load_big(
                        stack + width,
                        len,
                        Some(Site {
                            function: 1,
                            pc: 11
                        })
                    )
                    .unwrap(),
                9
            );
        }
    }

    /// The relocation is caught by the identity check and not by the access:
    /// an access reads a range the layout captures, so it cannot
    /// notice that the provider moved underneath it. The machine asks once per
    /// instruction instead, which is what this asserts.
    #[test]
    fn rejects_out_of_bounds_read_only_and_relocated_memory() {
        let provider = Relocating {
            active: 0,
            allocations: [vec![0; PAGE_SIZE], vec![0; PAGE_SIZE]],
        };
        let read_only = 1..3;
        let mut memory = Memory::clearing(
            provider,
            1,
            &[1, 2, 3, 4],
            ::core::slice::from_ref(&read_only),
        )
        .unwrap();

        assert_eq!(
            memory
                .write(1, 1, Some(Site { function: 4, pc: 5 }))
                .unwrap_err()
                .kind(),
            ErrorKind::MemoryReadOnly
        );
        assert_eq!(
            memory
                .read(
                    u64::from_usize(PAGE_SIZE),
                    1,
                    Some(Site { function: 4, pc: 6 })
                )
                .unwrap_err()
                .kind(),
            ErrorKind::MemoryOutOfBounds
        );
        memory.linear.active = 1;
        assert_eq!(
            memory
                .check_linear_identity(Some(Site { function: 4, pc: 7 }))
                .unwrap_err()
                .kind(),
            ErrorKind::MemoryUnavailable
        );
    }

    /// A reader and a writer of the same relocated memory answer the same
    /// absence, because a caller holding both answers subtracts them.
    ///
    /// [`super::super::stepped`] discards the error `write` carries and
    /// `polytime-backend-interpret` rebuilds a reason by asking `read` for the
    /// same span afterwards: a span lent for reading and refused for writing
    /// is the one the image forbids. That subtraction is only sound where the
    /// two halves prove the same things about the memory. While `read`
    /// re-proved nothing, a provider that moved underneath both refused the
    /// write as `MemoryUnavailable` and served the read, and the reason the
    /// caller printed named a non-writable span the image never marked.
    #[test]
    fn a_relocated_memory_refuses_a_read_as_it_refuses_a_write() {
        let read_only = 1..3;
        let mut memory = Memory::clearing(
            Relocating {
                active: 0,
                allocations: [vec![0; PAGE_SIZE], vec![0; PAGE_SIZE]],
            },
            1,
            &[1, 2, 3, 4],
            ::core::slice::from_ref(&read_only),
        )
        .unwrap();

        assert_eq!(
            memory
                .read(8, 4, Some(Site { function: 5, pc: 1 }))
                .unwrap(),
            &[0, 0, 0, 0]
        );
        memory.linear.active = 1;
        assert_eq!(
            memory
                .write(8, 4, Some(Site { function: 5, pc: 2 }))
                .unwrap_err()
                .kind(),
            ErrorKind::MemoryUnavailable
        );
        assert_eq!(
            memory
                .read(8, 4, Some(Site { function: 5, pc: 3 }))
                .unwrap_err()
                .kind(),
            ErrorKind::MemoryUnavailable
        );
    }
}
