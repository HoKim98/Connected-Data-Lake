//! wasm-direct-core ABI provider backed by the currently linked runtime.

use alloc::vec::Vec;
#[cfg(feature = "epipe-runtime")]
use core::cell::UnsafeCell;
use core::{alloc::Layout, mem};
#[cfg(test)]
use core::{pin::Pin, task::Poll};

use polyasm_runtime::{
    PORTABLE_STACK_BASE, PortableGuestMemory,
    polyasm::polyasm_format::syscall::Id,
};
#[cfg(feature = "epipe-runtime")]
use wasm_direct_core::{
    builtins::epipe,
    epipe::{EPipeEntry, EPipeSize, RawLazyGraph},
    ring::RawGuestRing,
};
use wasm_direct_core::{
    builtins::{clock, fs, fs_stream, pipe, socket, socket_stream},
    dylib::abi::{CURRENT_GUEST, GuestLayout},
    edma::result::Return,
    error::{Error as CoreError, ErrorKind as CoreErrorKind},
    fs::{DirEntry, File, FileMetadata, FileOptions},
    runtime::{self, ChildLease, ChildLeaseError, WorkId},
    time::Duration,
};

use crate::CoreAbi;

struct GuestCallMemory<T> {
    base: *mut u8,
    layout: GuestLayout,
    ret: *mut Return<T>,
    ret_offset: usize,
    /// Whether the private PolyASM stack, not the fixed linear allocation,
    /// served the return slot.
    stack: bool,
}

impl<T> GuestCallMemory<T>
where
    T: Copy,
{
    /// Resolves and re-proves the exact physical return slot named by one
    /// guest address.
    ///
    /// A guest names its return slot in either of the two regions a
    /// [`PortableGuestMemory`] serves: the fixed linear allocation, or the
    /// private PolyASM stack the calling frame owns. Only the fixed
    /// allocation was accepted here, so an ordinary stack-resident local --
    /// what `pipe::close` passes on an early-error path -- failed with
    /// `MemoryUnavailable` before its call was even attempted. Both are
    /// resolved now, each re-proved against its own base, and which one served
    /// the slot is reported in [`Self::stack`] so a caller whose result may be
    /// stored after this dispatch returns can refuse the stack, which is
    /// reused the moment the frame naming it leaves.
    fn prepare(
        ret_offset: u64,
        guest_ranges: &[(usize, u64)],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> ::polyasm_runtime::Result<Self> {
        let ret_offset = offset(ret_offset, function, pc)?;
        let ret_len = mem::size_of::<Return<T>>();
        let ret_end = ret_offset.checked_add(ret_len).ok_or_else(|| {
            failure(::polyasm_runtime::ErrorKind::NumericOverflow, function, pc)
        })?;
        if guest_ranges.iter().any(|(guest_offset, guest_len)| {
            overlaps(ret_offset, ret_end, *guest_offset, *guest_len)
        }) {
            return Err(failure(
                ::polyasm_runtime::ErrorKind::InvalidArgument,
                function,
                pc,
            ));
        }

        let ret = {
            let bytes =
                memory.write(ret_offset as u64, ret_len, function, pc)?;
            let ret = bytes.as_mut_ptr().cast::<Return<T>>();
            if !ret.is_aligned() {
                return Err(failure(
                    ::polyasm_runtime::ErrorKind::InvalidArgument,
                    function,
                    pc,
                ));
            }
            ret
        };
        let memory_len = memory.len();
        let base = memory.linear_base_mut_ptr();
        let stack = ret.cast_const()
            != base.wrapping_add(ret_offset).cast_const().cast();
        if stack {
            // The address resolved outside the fixed allocation, so only the
            // private stack can have served it, and its own base re-proves the
            // slot exactly where the linear base cannot.
            let stack_offset = (ret_offset as u64)
                .checked_sub(PORTABLE_STACK_BASE)
                .ok_or_else(|| {
                    failure(
                        ::polyasm_runtime::ErrorKind::MemoryUnavailable,
                        function,
                        pc,
                    )
                })?;
            let stack_offset =
                usize::try_from(stack_offset).map_err(|_| {
                    failure(
                        ::polyasm_runtime::ErrorKind::NumericOverflow,
                        function,
                        pc,
                    )
                })?;
            let stack_base = memory
                .write(PORTABLE_STACK_BASE, 1, function, pc)?
                .as_mut_ptr();
            if ret.cast_const().cast::<u8>()
                != stack_base.wrapping_add(stack_offset).cast_const()
            {
                return Err(failure(
                    ::polyasm_runtime::ErrorKind::MemoryUnavailable,
                    function,
                    pc,
                ));
            }
        }
        let allocation =
            Layout::from_size_align(memory_len, 1).map_err(|_| {
                failure(
                    ::polyasm_runtime::ErrorKind::MemoryUnavailable,
                    function,
                    pc,
                )
            })?;
        Ok(Self {
            base,
            layout: GuestLayout::from(allocation),
            ret,
            ret_offset,
            stack,
        })
    }
}

/// A fail-closed bridge to builtin modules linked in the current core runtime.
///
/// Only generated entries that complete before returning NIL are exposed.
/// Every asynchronous entry remains unavailable until its guest-memory and
/// parent-work lifetime is independently proven.
#[derive(Copy, Clone, Debug)]
pub struct LinkedCoreAbi {
    blocking: bool,
}

impl Default for LinkedCoreAbi {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl LinkedCoreAbi {
    /// Creates a provider for entries that force completion on every eDMA.
    #[inline]
    pub const fn new() -> Self {
        Self { blocking: false }
    }

    /// Creates a provider with entries verified on the blocking eDMA.
    ///
    /// # Safety
    ///
    /// Every call must run on the same active wasm-direct runtime whose eDMA
    /// kind was checked to be `Blocking` before constructing this value.
    #[inline]
    pub const unsafe fn new_blocking() -> Self {
        Self { blocking: true }
    }

    #[inline]
    fn call_blocking<T, F>(
        ret_offset: u64,
        guest_range: Option<(usize, u64)>,
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
        call: F,
    ) -> ::polyasm_runtime::Result<u64>
    where
        T: Copy,
        F: FnOnce(*const Return<T>, *mut u8) -> WorkId,
    {
        let guest_ranges = guest_range.as_slice();
        let memory = GuestCallMemory::<T>::prepare(
            ret_offset,
            guest_ranges,
            memory,
            function,
            pc,
        )?;
        // SAFETY: `PortableGuestMemory` supplies one fixed allocation. The
        // exact physical return slot is writable and aligned, and no mapped
        // pointer is allowed to escape this closure. A non-NIL regression is
        // aborted and drained before the memory scope can close.
        let escaped = unsafe {
            CURRENT_GUEST.with_memory(
                memory.base.cast_const(),
                memory.layout,
                || {
                    // SAFETY: `Return<T>` owns no non-Copy resource and the
                    // exact destination slot was validated
                    // above.
                    memory.ret.write(Return::uninit());
                    let work_id = call(memory.ret.cast_const(), memory.base);
                    if work_id.is_nil() {
                        return false;
                    }
                    // SAFETY: this unexpected child was created synchronously
                    // in the current parent and has not been polled or exposed.
                    // Dropping the lease revokes it while the memory scope is
                    // still active, before reporting the regression.
                    let lease =
                        runtime::lease_child(work_id).unwrap_or_else(|_| {
                            ::wasm_direct_core::intrinsics::abort()
                        });
                    drop(lease);
                    true
                },
            )
        }
        .map_err(|error| scope_failure(error, function, pc))?;
        if escaped {
            return Err(failure(
                ::polyasm_runtime::ErrorKind::UnsupportedSyscall,
                function,
                pc,
            ));
        }
        Ok(0)
    }

    #[inline]
    fn close(
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> ::polyasm_runtime::Result<u64> {
        let [ret_offset, fd] = args else {
            return Err(failure(
                ::polyasm_runtime::ErrorKind::InvalidArgument,
                function,
                pc,
            ));
        };
        let fd = u32::try_from(*fd).map_err(|_| {
            failure(::polyasm_runtime::ErrorKind::InvalidArgument, function, pc)
        })? as i32;
        Self::call_blocking::<(), _>(
            *ret_offset,
            None,
            memory,
            function,
            pc,
            |ret, _base| pipe::__close(ret, fd),
        )
    }

    #[inline]
    fn fill_random(
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> ::polyasm_runtime::Result<u64> {
        let [ret_offset, dst_offset, dst_len] = args else {
            return Err(failure(
                ::polyasm_runtime::ErrorKind::InvalidArgument,
                function,
                pc,
            ));
        };
        let dst_offset = offset(*dst_offset, function, pc)?;
        Self::call_blocking::<(), _>(
            *ret_offset,
            Some((dst_offset, *dst_len)),
            memory,
            function,
            pc,
            // SAFETY: `call_blocking` validated the return slot and every
            // guest range against this one fixed allocation, so
            // both pointers stay inside it for the exact length
            // passed.
            |ret, base| unsafe {
                clock::__fill_random_raw(
                    ret,
                    base.wrapping_add(dst_offset),
                    *dst_len,
                )
            },
        )
    }

    #[inline]
    fn statx(
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> ::polyasm_runtime::Result<u64> {
        let [ret_offset, path_offset, path_len] = args else {
            return Err(failure(
                ::polyasm_runtime::ErrorKind::InvalidArgument,
                function,
                pc,
            ));
        };
        let path_offset = offset(*path_offset, function, pc)?;
        Self::call_blocking::<FileMetadata, _>(
            *ret_offset,
            Some((path_offset, *path_len)),
            memory,
            function,
            pc,
            // SAFETY: `call_blocking` validated the return slot and every
            // guest range against this one fixed allocation, so
            // both pointers stay inside it for the exact length
            // passed.
            |ret, base| unsafe {
                fs::__statx_raw(
                    ret,
                    base.wrapping_add(path_offset).cast::<i8>(),
                    *path_len,
                )
            },
        )
    }

    #[inline]
    fn wall_clock(
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> ::polyasm_runtime::Result<u64> {
        let [ret_offset] = args else {
            return Err(failure(
                ::polyasm_runtime::ErrorKind::InvalidArgument,
                function,
                pc,
            ));
        };
        Self::call_blocking::<Duration, _>(
            *ret_offset,
            None,
            memory,
            function,
            pc,
            // SAFETY: `call_blocking` validated the return slot against this
            // one fixed allocation, and this entry maps no guest range of its
            // own.
            |ret, _base| unsafe { clock::__wall_clock_now_raw(ret) },
        )
    }

    #[inline]
    const fn supports_id(&self, id: Id) -> bool {
        matches!(id, Id::ClockWallClockNowRaw | Id::ClockFillRandomRaw)
            || self.blocking
                && matches!(id, Id::PipeClose | Id::FilesystemStatxRaw)
    }

    #[inline]
    fn dispatch(
        &mut self,
        id: Id,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> ::polyasm_runtime::Result<u64> {
        match id {
            Id::PipeClose => Self::close(args, memory, function, pc),
            Id::FilesystemStatxRaw => Self::statx(args, memory, function, pc),
            Id::ClockWallClockNowRaw => {
                Self::wall_clock(args, memory, function, pc)
            }
            Id::ClockFillRandomRaw => {
                Self::fill_random(args, memory, function, pc)
            }
            _ => Err(failure(
                ::polyasm_runtime::ErrorKind::UnsupportedSyscall,
                function,
                pc,
            )),
        }
    }
}

impl CoreAbi for LinkedCoreAbi {
    #[inline]
    fn call(
        &mut self,
        id: Id,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> ::polyasm_runtime::Result<u64> {
        if !runtime::is_running() || !self.supports_id(id) {
            return Err(failure(
                ::polyasm_runtime::ErrorKind::UnsupportedSyscall,
                function,
                pc,
            ));
        }
        self.dispatch(id, args, memory, function, pc)
    }

    #[inline]
    unsafe fn call_supported(
        &mut self,
        id: Id,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> ::polyasm_runtime::Result<u64> {
        // SAFETY: the trait contract requires the caller to have observed the
        // runtime-active and per-ID checks in `supports` without leaving the
        // current synchronous execution context.
        self.dispatch(id, args, memory, function, pc)
    }

    #[inline]
    fn supports(&self, id: Id) -> bool {
        runtime::is_running() && self.supports_id(id)
    }
}

/// A linked provider owned by one fixed-memory PolyASM work instance.
///
/// Unlike [`LinkedCoreAbi`], this provider may return real asynchronous child
/// work IDs. It acquires exclusive cleanup authority before exposing each ID
/// and retains every lease until [`CoreAbi::finalize_work`] closes the complete
/// subtree while the parent allocation is still alive.
#[derive(Debug)]
pub struct LinkedWorkCoreAbi {
    children: Vec<LeasedChild>,
    inner: LinkedCoreAbi,
}

#[derive(Debug)]
struct LeasedChild {
    lease: ChildLease,
}

impl LinkedWorkCoreAbi {
    /// Creates a provider for one work on the active eDMA implementation.
    ///
    /// # Safety
    ///
    /// - Every call and finalization must run in the same active wasm-direct
    ///   parent work.
    /// - The owning host must call [`CoreAbi::finalize_work`] before its fixed
    ///   guest allocation is deallocated or moved.
    /// - Finalization must finish before that parent work leaves the runtime.
    #[inline]
    pub const unsafe fn new_for_work() -> Self {
        Self {
            children: Vec::new(),
            inner: LinkedCoreAbi::new(),
        }
    }

    /// Creates a provider for one work running on the blocking eDMA.
    ///
    /// # Safety
    ///
    /// - Every call and finalization must run in the same active wasm-direct
    ///   parent work whose eDMA kind is `Blocking`.
    /// - The owning host must call [`CoreAbi::finalize_work`] before its fixed
    ///   guest allocation is deallocated or moved.
    /// - Finalization must finish before that parent work leaves the runtime.
    #[inline]
    pub const unsafe fn new_blocking_for_work() -> Self {
        Self {
            children: Vec::new(),
            // SAFETY: inherited from this constructor's contract.
            inner: unsafe { LinkedCoreAbi::new_blocking() },
        }
    }

    #[inline]
    fn close(
        &mut self,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> ::polyasm_runtime::Result<u64> {
        let [ret_offset, fd] = args else {
            return Err(failure(
                ::polyasm_runtime::ErrorKind::InvalidArgument,
                function,
                pc,
            ));
        };
        let fd = raw_i32(*fd, function, pc)?;
        self.call_escaping::<(), _>(
            *ret_offset,
            &[],
            memory,
            function,
            pc,
            |ret, _base| pipe::__close(ret, fd),
        )
    }

    #[inline]
    fn get_max_pipe_size(
        &mut self,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> ::polyasm_runtime::Result<u64> {
        let [ret_offset] = args else {
            return Err(failure(
                ::polyasm_runtime::ErrorKind::InvalidArgument,
                function,
                pc,
            ));
        };
        self.call_escaping::<i32, _>(
            *ret_offset,
            &[],
            memory,
            function,
            pc,
            |ret, _base| pipe::__get_max_pipe_size(ret),
        )
    }

    #[inline]
    fn get_pipe_size(
        &mut self,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> ::polyasm_runtime::Result<u64> {
        let [ret_offset, fd] = args else {
            return Err(failure(
                ::polyasm_runtime::ErrorKind::InvalidArgument,
                function,
                pc,
            ));
        };
        let fd = raw_i32(*fd, function, pc)?;
        self.call_escaping::<i32, _>(
            *ret_offset,
            &[],
            memory,
            function,
            pc,
            |ret, _base| pipe::__get_pipe_size(ret, fd),
        )
    }

    #[inline]
    fn read(
        &mut self,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> ::polyasm_runtime::Result<u64> {
        let [ret_offset, src, dst_offset, count, nonblock] = args else {
            return Err(failure(
                ::polyasm_runtime::ErrorKind::InvalidArgument,
                function,
                pc,
            ));
        };
        let src = raw_i32(*src, function, pc)?;
        let dst_offset = offset(*dst_offset, function, pc)?;
        let nonblock = boolean(*nonblock, function, pc)?;
        self.call_escaping::<u64, _>(
            *ret_offset,
            &[(dst_offset, *count)],
            memory,
            function,
            pc,
            // SAFETY: `call_escaping` validated the return slot and every
            // guest range against this one fixed allocation. The
            // resulting child is leased and owned until
            // finalization, so no mapped pointer outlives the
            // memory it addresses.
            |ret, base| unsafe {
                pipe::__read_raw(
                    ret,
                    src,
                    base.wrapping_add(dst_offset).cast(),
                    *count,
                    nonblock,
                )
            },
        )
    }

    #[inline]
    fn write(
        &mut self,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> ::polyasm_runtime::Result<u64> {
        let [ret_offset, src_offset, dst, count, nonblock] = args else {
            return Err(failure(
                ::polyasm_runtime::ErrorKind::InvalidArgument,
                function,
                pc,
            ));
        };
        let src_offset = offset(*src_offset, function, pc)?;
        let dst = raw_i32(*dst, function, pc)?;
        let nonblock = boolean(*nonblock, function, pc)?;
        self.call_escaping::<u64, _>(
            *ret_offset,
            &[(src_offset, *count)],
            memory,
            function,
            pc,
            // SAFETY: `call_escaping` validated the return slot and every
            // guest range against this one fixed allocation. The
            // resulting child is leased and owned until
            // finalization, so no mapped pointer outlives the
            // memory it addresses.
            |ret, base| unsafe {
                pipe::__write_raw(
                    ret,
                    base.wrapping_add(src_offset).cast(),
                    dst,
                    *count,
                    nonblock,
                )
            },
        )
    }

    fn call_escaping<T, F>(
        &mut self,
        ret_offset: u64,
        guest_ranges: &[(usize, u64)],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
        call: F,
    ) -> ::polyasm_runtime::Result<u64>
    where
        T: Copy,
        F: FnOnce(*const Return<T>, *mut u8) -> WorkId,
    {
        self.call_escaping_inner(
            ret_offset,
            guest_ranges,
            memory,
            function,
            pc,
            false,
            call,
        )
    }

    fn call_exclusive_escaping<T, F>(
        &mut self,
        ret_offset: u64,
        guest_ranges: &[(usize, u64)],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
        call: F,
    ) -> ::polyasm_runtime::Result<u64>
    where
        T: Copy,
        F: FnOnce(*const Return<T>, *mut u8) -> WorkId,
    {
        self.call_escaping_inner(
            ret_offset,
            guest_ranges,
            memory,
            function,
            pc,
            true,
            call,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn call_escaping_inner<T, F>(
        &mut self,
        ret_offset: u64,
        guest_ranges: &[(usize, u64)],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
        exclusive: bool,
        call: F,
    ) -> ::polyasm_runtime::Result<u64>
    where
        T: Copy,
        F: FnOnce(*const Return<T>, *mut u8) -> WorkId,
    {
        self.children.try_reserve(1).map_err(|_| {
            failure(
                ::polyasm_runtime::ErrorKind::MemoryUnavailable,
                function,
                pc,
            )
        })?;
        let memory = GuestCallMemory::<T>::prepare(
            ret_offset,
            guest_ranges,
            memory,
            function,
            pc,
        )?;
        // The exclusive mapper names the return slot as one linear offset, so
        // it can only reject aliases with a slot the fixed allocation serves.
        if memory.stack && exclusive {
            return Err(failure(
                ::polyasm_runtime::ErrorKind::MemoryUnavailable,
                function,
                pc,
            ));
        }
        // SAFETY: this provider is owned by the same host as the fixed guest
        // allocation. Every non-NIL child is recorded below using capacity
        // reserved before the call, and finalization drains those children
        // before the PolyASM work deallocates that allocation.
        let work_id = if exclusive {
            // SAFETY: every nested pointer is obtained through CURRENT_GUEST;
            // the exclusive mapper rejects aliases with the return slot or a
            // previously retained range.
            unsafe {
                CURRENT_GUEST.with_exclusive_escaping_memory(
                    memory.base.cast_const(),
                    memory.layout,
                    memory.ret_offset,
                    mem::size_of::<Return<T>>(),
                    || {
                        memory.ret.write(Return::uninit());
                        call(memory.ret.cast_const(), memory.base)
                    },
                )
            }
        } else {
            // SAFETY: the fixed allocation is owned through finalization, and
            // every directly supplied guest range is disjoint from `ret`.
            unsafe {
                CURRENT_GUEST.with_escaping_memory(
                    memory.base.cast_const(),
                    memory.layout,
                    || {
                        memory.ret.write(Return::uninit());
                        call(memory.ret.cast_const(), memory.base)
                    },
                )
            }
        }
        .map_err(|error| scope_failure(error, function, pc))?;
        if work_id.is_nil() {
            return Ok(0);
        }
        // SAFETY: the generated wrapper has just created this direct child in
        // the current synchronous parent context. The runtime has not had an
        // opportunity to poll it or expose an ID/waker. This provider and its
        // fixed guest allocation own every resulting copy until finalization.
        let lease = unsafe { runtime::lease_child(work_id) }
            .unwrap_or_else(|_| ::wasm_direct_core::intrinsics::abort());
        // A slot the private stack served is valid exactly as long as the
        // frame naming it, so a child that would store into it after this
        // dispatch returns is revoked while the scope is still active, and the
        // call is reported unavailable rather than left to write into whatever
        // frame later occupies those bytes. This provider cannot serve that
        // call shape, which is the same regression `call_blocking` names.
        if memory.stack {
            drop(lease);
            return Err(failure(
                ::polyasm_runtime::ErrorKind::UnsupportedSyscall,
                function,
                pc,
            ));
        }
        let id = lease
            .id()
            .unwrap_or_else(|_| ::wasm_direct_core::intrinsics::abort());
        self.children.push(LeasedChild { lease });
        Ok(u64::from(id.into_inner() as u32))
    }

    #[inline]
    fn copy_piped(
        &mut self,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> ::polyasm_runtime::Result<u64> {
        let [ret_offset, src, src_offset, dst, dst_offset, count] = args else {
            return Err(failure(
                ::polyasm_runtime::ErrorKind::InvalidArgument,
                function,
                pc,
            ));
        };
        let src = raw_i32(*src, function, pc)?;
        let dst = raw_i32(*dst, function, pc)?;
        self.call_escaping::<u64, _>(
            *ret_offset,
            &[],
            memory,
            function,
            pc,
            |ret, _base| {
                pipe::__copy_piped(
                    ret,
                    src,
                    *src_offset as i64,
                    dst,
                    *dst_offset as i64,
                    *count,
                )
            },
        )
    }

    #[inline]
    fn fsync(
        &mut self,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> ::polyasm_runtime::Result<u64> {
        let [ret_offset, fd] = args else {
            return Err(failure(
                ::polyasm_runtime::ErrorKind::InvalidArgument,
                function,
                pc,
            ));
        };
        let fd = raw_i32(*fd, function, pc)?;
        self.call_escaping::<(), _>(
            *ret_offset,
            &[],
            memory,
            function,
            pc,
            |ret, _base| fs::__fsync(ret, fd),
        )
    }

    #[inline]
    fn listdir(
        &mut self,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> ::polyasm_runtime::Result<u64> {
        let [ret_offset, path_offset, path_len] = args else {
            return Err(failure(
                ::polyasm_runtime::ErrorKind::InvalidArgument,
                function,
                pc,
            ));
        };
        let path_offset = offset(*path_offset, function, pc)?;
        self.call_escaping::<DirEntry, _>(
            *ret_offset,
            &[(path_offset, *path_len)],
            memory,
            function,
            pc,
            // SAFETY: `call_escaping` validated the return slot and every
            // guest range against this one fixed allocation. The
            // resulting child is leased and owned until
            // finalization, so no mapped pointer outlives the
            // memory it addresses.
            |ret, base| unsafe {
                fs_stream::__listdir_raw(
                    ret,
                    base.wrapping_add(path_offset).cast(),
                    *path_len,
                )
            },
        )
    }

    #[inline]
    fn mkdir(
        &mut self,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> ::polyasm_runtime::Result<u64> {
        let [ret_offset, path_offset, path_len, mode, recursive] = args else {
            return Err(failure(
                ::polyasm_runtime::ErrorKind::InvalidArgument,
                function,
                pc,
            ));
        };
        let path_offset = offset(*path_offset, function, pc)?;
        let mode = u32::try_from(*mode).map_err(|_| {
            failure(::polyasm_runtime::ErrorKind::InvalidArgument, function, pc)
        })?;
        let recursive = boolean(*recursive, function, pc)?;
        self.call_escaping::<(), _>(
            *ret_offset,
            &[(path_offset, *path_len)],
            memory,
            function,
            pc,
            // SAFETY: `call_escaping` validated the return slot and every
            // guest range against this one fixed allocation. The
            // resulting child is leased and owned until
            // finalization, so no mapped pointer outlives the
            // memory it addresses.
            |ret, base| unsafe {
                fs::__mkdir_raw(
                    ret,
                    base.wrapping_add(path_offset).cast(),
                    *path_len,
                    mode,
                    recursive,
                )
            },
        )
    }

    #[inline]
    fn open_file(
        &mut self,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> ::polyasm_runtime::Result<u64> {
        let [ret_offset, path_offset, path_len, options] = args else {
            return Err(failure(
                ::polyasm_runtime::ErrorKind::InvalidArgument,
                function,
                pc,
            ));
        };
        let path_offset = offset(*path_offset, function, pc)?;
        let options = file_options(*options, function, pc)?;
        self.call_escaping::<i32, _>(
            *ret_offset,
            &[(path_offset, *path_len)],
            memory,
            function,
            pc,
            // SAFETY: `call_escaping` validated the return slot and every
            // guest range against this one fixed allocation. The
            // resulting child is leased and owned until
            // finalization, so no mapped pointer outlives the
            // memory it addresses.
            |ret, base| unsafe {
                fs::__open_file_raw(
                    ret,
                    base.wrapping_add(path_offset).cast(),
                    *path_len,
                    options,
                )
            },
        )
    }

    #[inline]
    fn open_file_with_statx(
        &mut self,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> ::polyasm_runtime::Result<u64> {
        let [ret_offset, path_offset, path_len, options] = args else {
            return Err(failure(
                ::polyasm_runtime::ErrorKind::InvalidArgument,
                function,
                pc,
            ));
        };
        let path_offset = offset(*path_offset, function, pc)?;
        let options = file_options(*options, function, pc)?;
        self.call_escaping::<File<i32>, _>(
            *ret_offset,
            &[(path_offset, *path_len)],
            memory,
            function,
            pc,
            // SAFETY: `call_escaping` validated the return slot and every
            // guest range against this one fixed allocation. The
            // resulting child is leased and owned until
            // finalization, so no mapped pointer outlives the
            // memory it addresses.
            |ret, base| unsafe {
                fs::__open_file_with_statx_raw(
                    ret,
                    base.wrapping_add(path_offset).cast(),
                    *path_len,
                    options,
                )
            },
        )
    }

    #[inline]
    fn pread(
        &mut self,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> ::polyasm_runtime::Result<u64> {
        let [ret_offset, src, src_offset, dst_offset, count, nonblock] = args
        else {
            return Err(failure(
                ::polyasm_runtime::ErrorKind::InvalidArgument,
                function,
                pc,
            ));
        };
        let src = raw_i32(*src, function, pc)?;
        let dst_offset = offset(*dst_offset, function, pc)?;
        let nonblock = boolean(*nonblock, function, pc)?;
        self.call_escaping::<u64, _>(
            *ret_offset,
            &[(dst_offset, *count)],
            memory,
            function,
            pc,
            // SAFETY: `call_escaping` validated the return slot and every
            // guest range against this one fixed allocation. The
            // resulting child is leased and owned until
            // finalization, so no mapped pointer outlives the
            // memory it addresses.
            |ret, base| unsafe {
                pipe::__pread_raw(
                    ret,
                    src,
                    *src_offset as i64,
                    base.wrapping_add(dst_offset).cast(),
                    *count,
                    nonblock,
                )
            },
        )
    }

    #[inline]
    fn pwrite(
        &mut self,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> ::polyasm_runtime::Result<u64> {
        let [ret_offset, src_offset, dst, dst_offset, count, nonblock] = args
        else {
            return Err(failure(
                ::polyasm_runtime::ErrorKind::InvalidArgument,
                function,
                pc,
            ));
        };
        let src_offset = offset(*src_offset, function, pc)?;
        let dst = raw_i32(*dst, function, pc)?;
        let nonblock = boolean(*nonblock, function, pc)?;
        self.call_escaping::<u64, _>(
            *ret_offset,
            &[(src_offset, *count)],
            memory,
            function,
            pc,
            // SAFETY: `call_escaping` validated the return slot and every
            // guest range against this one fixed allocation. The
            // resulting child is leased and owned until
            // finalization, so no mapped pointer outlives the
            // memory it addresses.
            |ret, base| unsafe {
                pipe::__pwrite_raw(
                    ret,
                    base.wrapping_add(src_offset).cast(),
                    dst,
                    *dst_offset as i64,
                    *count,
                    nonblock,
                )
            },
        )
    }

    #[inline]
    fn runtime(
        id: Id,
        args: &[u64],
        function: u32,
        pc: u32,
    ) -> ::polyasm_runtime::Result<u64> {
        match (id, args) {
            (Id::RuntimeAbort, [work_id]) => {
                runtime::abi::abort(raw_i32(*work_id, function, pc)?);
                Ok(0)
            }
            (Id::RuntimeWake, [work_id]) => {
                runtime::abi::wake(raw_i32(*work_id, function, pc)?);
                Ok(0)
            }
            (Id::RuntimeCurrentWake, []) => {
                runtime::abi::wake_current();
                Ok(0)
            }
            (Id::RuntimeCurrentId, []) => {
                Ok(u64::from(runtime::abi::id() as u32))
            }
            _ => Err(failure(
                ::polyasm_runtime::ErrorKind::InvalidArgument,
                function,
                pc,
            )),
        }
    }

    #[inline]
    fn send(
        &mut self,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> ::polyasm_runtime::Result<u64> {
        let [ret_offset, src_offset, dst, count, nonblock] = args else {
            return Err(failure(
                ::polyasm_runtime::ErrorKind::InvalidArgument,
                function,
                pc,
            ));
        };
        let src_offset = offset(*src_offset, function, pc)?;
        let dst = raw_i32(*dst, function, pc)?;
        let nonblock = boolean(*nonblock, function, pc)?;
        self.call_escaping::<u64, _>(
            *ret_offset,
            &[(src_offset, *count)],
            memory,
            function,
            pc,
            // SAFETY: `call_escaping` validated the return slot and every
            // guest range against this one fixed allocation. The
            // resulting child is leased and owned until
            // finalization, so no mapped pointer outlives the
            // memory it addresses.
            |ret, base| unsafe {
                socket::__send_raw(
                    ret,
                    base.wrapping_add(src_offset).cast(),
                    dst,
                    *count,
                    nonblock,
                )
            },
        )
    }

    #[cfg(feature = "epipe-runtime")]
    #[inline]
    fn epipe_run_host(
        &mut self,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> ::polyasm_runtime::Result<u64> {
        let [ret_offset, command_offset, command_len] = args else {
            return Err(failure(
                ::polyasm_runtime::ErrorKind::InvalidArgument,
                function,
                pc,
            ));
        };
        let command_offset = offset(*command_offset, function, pc)?;
        self.call_escaping::<(), _>(
            *ret_offset,
            &[(command_offset, *command_len)],
            memory,
            function,
            pc,
            // SAFETY: `call_escaping` validated the return slot and every
            // guest range against this one fixed allocation. The
            // resulting child is leased and owned until
            // finalization, so no mapped pointer outlives the
            // memory it addresses.
            |ret, base| unsafe {
                epipe::__run_host_raw(
                    ret,
                    base.wrapping_add(command_offset),
                    *command_len,
                )
            },
        )
    }

    #[cfg(feature = "epipe-runtime")]
    #[inline]
    fn epipe_spawn(
        &mut self,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> ::polyasm_runtime::Result<u64> {
        let [
            ret_offset,
            command_offset,
            command_len,
            bufs_offset,
            bufs_len,
            graph_offset,
            cq_offset,
            sq_offset,
        ] = args
        else {
            return Err(failure(
                ::polyasm_runtime::ErrorKind::InvalidArgument,
                function,
                pc,
            ));
        };
        let command_offset = offset(*command_offset, function, pc)?;
        let bufs_offset = offset(*bufs_offset, function, pc)?;
        let graph_offset = offset(*graph_offset, function, pc)?;
        let cq_offset = offset(*cq_offset, function, pc)?;
        let sq_offset = offset(*sq_offset, function, pc)?;
        let bufs_bytes = bufs_len
            .checked_mul(mem::size_of::<u64>() as u64)
            .ok_or_else(|| {
                failure(
                    ::polyasm_runtime::ErrorKind::NumericOverflow,
                    function,
                    pc,
                )
            })?;
        let ranges = [
            (command_offset, *command_len),
            (bufs_offset, bufs_bytes),
            (
                graph_offset,
                mem::size_of::<RawLazyGraph<EPipeSize>>() as u64,
            ),
            (
                cq_offset,
                mem::size_of::<RawGuestRing<EPipeEntry, EPipeSize>>() as u64,
            ),
            (
                sq_offset,
                mem::size_of::<RawGuestRing<EPipeEntry, EPipeSize>>() as u64,
            ),
        ];
        self.call_exclusive_escaping::<(), _>(
            *ret_offset,
            &ranges,
            memory,
            function,
            pc,
            // SAFETY: `call_exclusive_escaping` validated the return slot and
            // every guest range against this one fixed allocation and holds it
            // exclusively for the leased child, so no mapped pointer outlives
            // the memory it addresses.
            |ret, base| unsafe {
                epipe::__spawn_raw(
                    ret,
                    base.wrapping_add(command_offset),
                    *command_len,
                    base.wrapping_add(bufs_offset).cast::<u64>(),
                    *bufs_len,
                    base.wrapping_add(graph_offset).cast(),
                    base.wrapping_add(cq_offset)
                        .cast::<UnsafeCell<RawGuestRing<EPipeEntry, EPipeSize>>>(),
                    base.wrapping_add(sq_offset)
                        .cast::<UnsafeCell<RawGuestRing<EPipeEntry, EPipeSize>>>(),
                )
            },
        )
    }

    #[inline]
    fn statx(
        &mut self,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> ::polyasm_runtime::Result<u64> {
        let [ret_offset, path_offset, path_len] = args else {
            return Err(failure(
                ::polyasm_runtime::ErrorKind::InvalidArgument,
                function,
                pc,
            ));
        };
        let path_offset = offset(*path_offset, function, pc)?;
        self.call_escaping::<FileMetadata, _>(
            *ret_offset,
            &[(path_offset, *path_len)],
            memory,
            function,
            pc,
            // SAFETY: `call_escaping` validated the return slot and every
            // guest range against this one fixed allocation. The
            // resulting child is leased and owned until
            // finalization, so no mapped pointer outlives the
            // memory it addresses.
            |ret, base| unsafe {
                fs::__statx_raw(
                    ret,
                    base.wrapping_add(path_offset).cast(),
                    *path_len,
                )
            },
        )
    }

    #[inline]
    fn unlink(
        &mut self,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> ::polyasm_runtime::Result<u64> {
        let [ret_offset, path_offset, path_len] = args else {
            return Err(failure(
                ::polyasm_runtime::ErrorKind::InvalidArgument,
                function,
                pc,
            ));
        };
        let path_offset = offset(*path_offset, function, pc)?;
        self.call_escaping::<(), _>(
            *ret_offset,
            &[(path_offset, *path_len)],
            memory,
            function,
            pc,
            // SAFETY: `call_escaping` validated the return slot and every
            // guest range against this one fixed allocation. The
            // resulting child is leased and owned until
            // finalization, so no mapped pointer outlives the
            // memory it addresses.
            |ret, base| unsafe {
                fs::__unlink_raw(
                    ret,
                    base.wrapping_add(path_offset).cast(),
                    *path_len,
                )
            },
        )
    }

    #[inline]
    fn rmdir(
        &mut self,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> ::polyasm_runtime::Result<u64> {
        let [ret_offset, path_offset, path_len] = args else {
            return Err(failure(
                ::polyasm_runtime::ErrorKind::InvalidArgument,
                function,
                pc,
            ));
        };
        let path_offset = offset(*path_offset, function, pc)?;
        self.call_escaping::<(), _>(
            *ret_offset,
            &[(path_offset, *path_len)],
            memory,
            function,
            pc,
            // SAFETY: `call_escaping` validated the return slot and every
            // guest range against this one fixed allocation. The
            // resulting child is leased and owned until
            // finalization, so no mapped pointer outlives the
            // memory it addresses.
            |ret, base| unsafe {
                fs::__rmdir_raw(
                    ret,
                    base.wrapping_add(path_offset).cast(),
                    *path_len,
                )
            },
        )
    }

    #[inline]
    fn recv(
        &mut self,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> ::polyasm_runtime::Result<u64> {
        let [ret_offset, src, dst_offset, count, nonblock] = args else {
            return Err(failure(
                ::polyasm_runtime::ErrorKind::InvalidArgument,
                function,
                pc,
            ));
        };
        let src = raw_i32(*src, function, pc)?;
        let dst_offset = offset(*dst_offset, function, pc)?;
        let nonblock = boolean(*nonblock, function, pc)?;
        self.call_escaping::<u64, _>(
            *ret_offset,
            &[(dst_offset, *count)],
            memory,
            function,
            pc,
            // SAFETY: `call_escaping` validated the return slot and every
            // guest range against this one fixed allocation. The
            // resulting child is leased and owned until
            // finalization, so no mapped pointer outlives the
            // memory it addresses.
            |ret, base| unsafe {
                socket::__recv_raw(
                    ret,
                    src,
                    base.wrapping_add(dst_offset).cast(),
                    *count,
                    nonblock,
                )
            },
        )
    }

    #[inline]
    fn accept_multishot_raw(
        &mut self,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> ::polyasm_runtime::Result<u64> {
        let [ret_offset, fd] = args else {
            return Err(failure(
                ::polyasm_runtime::ErrorKind::InvalidArgument,
                function,
                pc,
            ));
        };
        let fd = raw_i32(*fd, function, pc)?;
        self.call_escaping::<i32, _>(
            *ret_offset,
            &[],
            memory,
            function,
            pc,
            |ret, _base| socket_stream::__accept_multishot_raw(ret, fd),
        )
    }

    #[inline]
    fn bind_tcp_raw(
        &mut self,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> ::polyasm_runtime::Result<u64> {
        let [ret_offset, address] = args else {
            return Err(failure(
                ::polyasm_runtime::ErrorKind::InvalidArgument,
                function,
                pc,
            ));
        };
        let address = raw_socket_addr(*address, function, pc)?;
        self.call_escaping::<i32, _>(
            *ret_offset,
            &[],
            memory,
            function,
            pc,
            |ret, _base| socket::__bind_tcp_raw(ret, address),
        )
    }

    #[inline]
    fn connect_tcp_raw(
        &mut self,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> ::polyasm_runtime::Result<u64> {
        let [ret_offset, address] = args else {
            return Err(failure(
                ::polyasm_runtime::ErrorKind::InvalidArgument,
                function,
                pc,
            ));
        };
        let address = raw_socket_addr(*address, function, pc)?;
        self.call_escaping::<i32, _>(
            *ret_offset,
            &[],
            memory,
            function,
            pc,
            |ret, _base| socket::__connect_tcp_raw(ret, address),
        )
    }

    #[inline]
    fn listen(
        &mut self,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> ::polyasm_runtime::Result<u64> {
        let [ret_offset, fd, backlog] = args else {
            return Err(failure(
                ::polyasm_runtime::ErrorKind::InvalidArgument,
                function,
                pc,
            ));
        };
        let fd = raw_i32(*fd, function, pc)?;
        let backlog = raw_i32(*backlog, function, pc)?;
        self.call_escaping::<(), _>(
            *ret_offset,
            &[],
            memory,
            function,
            pc,
            |ret, _base| socket::__listen(ret, fd, backlog),
        )
    }

    #[inline]
    fn supports_id(&self, id: Id) -> bool {
        self.inner.supports_id(id)
            || matches!(
                id,
                Id::RuntimeAbort
                    | Id::RuntimeWake
                    | Id::RuntimeCurrentWake
                    | Id::RuntimeCurrentId
                    | Id::PipePreadRaw
                    | Id::PipePwriteRaw
                    | Id::PipeCopyPiped
                    | Id::PipeClose
                    | Id::PipeGetMaxPipeSize
                    | Id::PipeGetPipeSize
                    | Id::PipeReadRaw
                    | Id::PipeWriteRaw
                    | Id::SocketRecvRaw
                    | Id::SocketSendRaw
                    | Id::SocketAcceptMultishotRaw
                    | Id::SocketBindTcpRaw
                    | Id::SocketConnectTcpRaw
                    | Id::SocketListen
                    | Id::FilesystemOpenFileRaw
                    | Id::FilesystemOpenFileWithStatxRaw
                    | Id::FilesystemStatxRaw
                    | Id::FilesystemMkdirRaw
                    | Id::FilesystemUnlinkRaw
                    | Id::FilesystemRmdirRaw
                    | Id::FilesystemFsync
                    | Id::FilesystemStreamListdirRaw
            )
            || cfg!(feature = "epipe-runtime")
                && matches!(id, Id::EpipeRunHostRaw | Id::EpipeSpawnRaw)
    }

    fn dispatch(
        &mut self,
        id: Id,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> ::polyasm_runtime::Result<u64> {
        match id {
            Id::RuntimeAbort
            | Id::RuntimeWake
            | Id::RuntimeCurrentWake
            | Id::RuntimeCurrentId => Self::runtime(id, args, function, pc),
            Id::PipePreadRaw => self.pread(args, memory, function, pc),
            Id::PipePwriteRaw => self.pwrite(args, memory, function, pc),
            Id::PipeCopyPiped => self.copy_piped(args, memory, function, pc),
            Id::PipeClose => self.close(args, memory, function, pc),
            Id::PipeGetMaxPipeSize => {
                self.get_max_pipe_size(args, memory, function, pc)
            }
            Id::PipeGetPipeSize => {
                self.get_pipe_size(args, memory, function, pc)
            }
            Id::PipeReadRaw => self.read(args, memory, function, pc),
            Id::PipeWriteRaw => self.write(args, memory, function, pc),
            Id::SocketRecvRaw => self.recv(args, memory, function, pc),
            Id::SocketSendRaw => self.send(args, memory, function, pc),
            Id::SocketAcceptMultishotRaw => {
                self.accept_multishot_raw(args, memory, function, pc)
            }
            Id::SocketBindTcpRaw => {
                self.bind_tcp_raw(args, memory, function, pc)
            }
            Id::SocketConnectTcpRaw => {
                self.connect_tcp_raw(args, memory, function, pc)
            }
            Id::SocketListen => self.listen(args, memory, function, pc),
            Id::FilesystemOpenFileRaw => {
                self.open_file(args, memory, function, pc)
            }
            Id::FilesystemOpenFileWithStatxRaw => {
                self.open_file_with_statx(args, memory, function, pc)
            }
            Id::FilesystemStatxRaw => self.statx(args, memory, function, pc),
            Id::FilesystemMkdirRaw => self.mkdir(args, memory, function, pc),
            Id::FilesystemUnlinkRaw => self.unlink(args, memory, function, pc),
            Id::FilesystemRmdirRaw => self.rmdir(args, memory, function, pc),
            Id::FilesystemFsync => self.fsync(args, memory, function, pc),
            Id::FilesystemStreamListdirRaw => {
                self.listdir(args, memory, function, pc)
            }
            #[cfg(feature = "epipe-runtime")]
            Id::EpipeRunHostRaw => {
                self.epipe_run_host(args, memory, function, pc)
            }
            #[cfg(feature = "epipe-runtime")]
            Id::EpipeSpawnRaw => self.epipe_spawn(args, memory, function, pc),
            _ => self.inner.dispatch(id, args, memory, function, pc),
        }
    }

    fn finish_children(
        &mut self,
        cancelled: bool,
    ) -> ::polyasm_runtime::Result<()> {
        let mut pending = false;
        let mut index = 0;
        while index < self.children.len() {
            match self.children[index].lease.finish(cancelled) {
                Ok(()) => {
                    self.children.remove(index);
                }
                Err(
                    ChildLeaseError::NotTerminated
                    | ChildLeaseError::TerminationPending,
                ) if !cancelled => {
                    pending = true;
                    index += 1;
                }
                Err(_) => {
                    // Dropping every remaining lease synchronously cancels
                    // its subtree. The generic error is therefore reported
                    // only after all guest-memory authority is revoked.
                    drop(mem::take(&mut self.children));
                    return Err(failure(
                        ::polyasm_runtime::ErrorKind::Trap,
                        u32::MAX,
                        u32::MAX,
                    ));
                }
            }
        }
        if pending {
            return Err(failure(
                ::polyasm_runtime::ErrorKind::TerminationPending,
                u32::MAX,
                u32::MAX,
            ));
        }
        Ok(())
    }

    #[cfg(test)]
    #[inline]
    fn children(&self) -> Vec<WorkId> {
        self.children
            .iter()
            .map(|child| child.lease.id().unwrap())
            .collect()
    }
}

impl Clone for LinkedWorkCoreAbi {
    #[inline]
    fn clone(&self) -> Self {
        // A template clone is a provider factory for another fixed-memory
        // work. A child belongs exclusively to the provider and guest memory
        // that created it, so no live child may be copied or shared here.
        Self {
            children: Vec::new(),
            inner: self.inner,
        }
    }
}

impl CoreAbi for LinkedWorkCoreAbi {
    #[inline]
    fn call(
        &mut self,
        id: Id,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> ::polyasm_runtime::Result<u64> {
        if !runtime::is_running() || !self.supports_id(id) {
            return Err(failure(
                ::polyasm_runtime::ErrorKind::UnsupportedSyscall,
                function,
                pc,
            ));
        }
        self.dispatch(id, args, memory, function, pc)
    }

    #[inline]
    unsafe fn call_supported(
        &mut self,
        id: Id,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> ::polyasm_runtime::Result<u64> {
        // SAFETY: the trait contract requires the caller to have observed the
        // runtime-active and per-ID checks in `supports` without leaving the
        // current synchronous execution context.
        self.dispatch(id, args, memory, function, pc)
    }

    #[inline]
    fn finalize_work(
        &mut self,
        cancelled: bool,
    ) -> ::polyasm_runtime::Result<()> {
        self.finish_children(cancelled)
    }

    #[inline]
    fn supports(&self, id: Id) -> bool {
        runtime::is_running() && self.supports_id(id)
    }
}

#[inline]
fn offset(
    value: u64,
    function: u32,
    pc: u32,
) -> ::polyasm_runtime::Result<usize> {
    let value = u32::try_from(value).map_err(|_| {
        failure(::polyasm_runtime::ErrorKind::InvalidArgument, function, pc)
    })?;
    usize::try_from(value).map_err(|_| {
        failure(::polyasm_runtime::ErrorKind::NumericOverflow, function, pc)
    })
}

#[inline]
fn raw_i32(
    value: u64,
    function: u32,
    pc: u32,
) -> ::polyasm_runtime::Result<i32> {
    u32::try_from(value).map(|value| value as i32).map_err(|_| {
        failure(::polyasm_runtime::ErrorKind::InvalidArgument, function, pc)
    })
}

#[inline]
fn raw_socket_addr(
    value: u64,
    function: u32,
    pc: u32,
) -> ::polyasm_runtime::Result<u64> {
    // `RawSocketAddr` is the bitwise ABI form of a repr(u8) address family
    // followed by its address payload. IPv4 is currently the sole admitted
    // family; rejecting every other discriminant before the linked builtin
    // converts the bits back to its enum prevents an invalid-value boundary.
    if value.to_ne_bytes()[0] == 0 {
        Ok(value)
    } else {
        Err(failure(
            ::polyasm_runtime::ErrorKind::InvalidArgument,
            function,
            pc,
        ))
    }
}

#[inline]
fn boolean(
    value: u64,
    function: u32,
    pc: u32,
) -> ::polyasm_runtime::Result<bool> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(failure(
            ::polyasm_runtime::ErrorKind::InvalidArgument,
            function,
            pc,
        )),
    }
}

#[inline]
fn file_options(
    value: u64,
    function: u32,
    pc: u32,
) -> ::polyasm_runtime::Result<FileOptions> {
    let flags = raw_i32(value, function, pc)?;
    // SAFETY: `FileOptions` is a transparent one-field ABI wrapper whose own
    // compile-time checks require exactly the size and alignment of `i32`.
    Ok(unsafe { mem::transmute::<i32, FileOptions>(flags) })
}

#[inline]
fn overlaps(
    ret_offset: usize,
    ret_end: usize,
    guest_offset: usize,
    guest_len: u64,
) -> bool {
    if guest_len == 0 {
        return false;
    }
    let guest_end = usize::try_from(guest_len)
        .ok()
        .and_then(|guest_len| guest_offset.checked_add(guest_len))
        .unwrap_or(usize::MAX);
    guest_offset < ret_end && ret_offset < guest_end
}

#[inline]
fn failure(
    kind: ::polyasm_runtime::ErrorKind,
    function: u32,
    pc: u32,
) -> ::polyasm_runtime::Error {
    ::polyasm_runtime::Error::new(kind, function, pc)
}

#[inline]
fn scope_failure(
    error: CoreError,
    function: u32,
    pc: u32,
) -> ::polyasm_runtime::Error {
    let kind = match error.kind() {
        CoreErrorKind::InvalidInput => {
            ::polyasm_runtime::ErrorKind::InvalidArgument
        }
        CoreErrorKind::OutOfMemory => {
            ::polyasm_runtime::ErrorKind::MemoryOutOfBounds
        }
        CoreErrorKind::AlreadyExists => {
            ::polyasm_runtime::ErrorKind::MemoryUnavailable
        }
        _ => ::polyasm_runtime::ErrorKind::MemoryUnavailable,
    };
    failure(kind, function, pc)
}

#[cfg(test)]
mod tests {
    extern crate std;

    use alloc::{rc::Rc, vec, vec::Vec};
    use core::{
        alloc::Layout,
        cell::RefCell,
        mem::{MaybeUninit, transmute},
        ptr, slice,
    };
    use std::{
        fs::{self as std_fs, File as StdFile, OpenOptions},
        io::{Read, Seek, SeekFrom, Write},
        os::{
            fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd},
            unix::net::UnixStream,
        },
        panic::{AssertUnwindSafe, catch_unwind},
        string::String,
    };

    use polyasm_runtime::{
        PolyasmWorkModule, PortableHost,
        polyasm::polyasm_format::{
            Header, encode_container,
            executable::{
                self, AbiParam, CallingConvention, Extension as AbiExtension,
                Function, Image, InstructionRecord, InstructionStream, Linkage,
                Opcode as ExecutableOpcode, Purpose as AbiPurpose,
                ScalarType as AbiType,
            },
            syscall::{self, Id},
            work::{self, Table, Work},
        },
    };
    use wasm_direct_core::{
        RuntimeBuilder,
        default::TryDefault,
        dylib::{
            abi::{CURRENT_GUEST, GuestLayout, GuestPoll},
            handle::GuestWorkHandle,
        },
        edma::{EDMABuilder, EDMAKind, result::Return},
        error::ErrorKind as CoreErrorKind,
        result::Result as CoreResult,
    };

    #[cfg(feature = "epipe-runtime")]
    use wasm_direct_core::{
        dylib::abi::AssertHost,
        epipe::{
            EPipeEntry, EPipeInterpreter, EPipeSize, LazyGraph, RawLazyGraph,
            builtins::NoopBuilder,
        },
        ring::RawGuestRing,
    };

    use super::*;
    use crate::CorePortableHost;

    const DST_OFFSET: usize = 32;
    const GUEST_DROP_EVENT: u8 = 22;
    const GUEST_DEALLOC_EVENT: u8 = 23;
    const HOST_FINALIZE_EVENT: u8 = 24;
    const LARGE_DATA_OFFSET: usize = 512;
    const LARGE_PATH_OFFSET: usize = 1024;
    const PATH_OFFSET: usize = 96;
    const RET_OFFSET: usize = 8;
    const WORK_ID: u32 = 7;

    #[derive(Debug)]
    struct LifecycleCoreAbi {
        events: Rc<RefCell<Vec<u8>>>,
        inner: LinkedWorkCoreAbi,
    }

    impl Clone for LifecycleCoreAbi {
        fn clone(&self) -> Self {
            Self {
                events: self.events.clone(),
                inner: self.inner.clone(),
            }
        }
    }

    impl LifecycleCoreAbi {
        fn record(
            &mut self,
            args: &[u64],
            function: u32,
            pc: u32,
        ) -> ::polyasm_runtime::Result<u64> {
            let [event] = args else {
                return Err(failure(
                    ::polyasm_runtime::ErrorKind::InvalidArgument,
                    function,
                    pc,
                ));
            };
            let event = u8::try_from(*event).map_err(|_| {
                failure(
                    ::polyasm_runtime::ErrorKind::InvalidArgument,
                    function,
                    pc,
                )
            })?;
            self.events.borrow_mut().push(event);
            Ok(0)
        }
    }

    impl CoreAbi for LifecycleCoreAbi {
        fn call(
            &mut self,
            id: Id,
            args: &[u64],
            memory: &mut dyn PortableGuestMemory,
            function: u32,
            pc: u32,
        ) -> ::polyasm_runtime::Result<u64> {
            if id == Id::RuntimeAbort {
                if !runtime::is_running() {
                    return Err(failure(
                        ::polyasm_runtime::ErrorKind::UnsupportedSyscall,
                        function,
                        pc,
                    ));
                }
                return self.record(args, function, pc);
            }
            CoreAbi::call(&mut self.inner, id, args, memory, function, pc)
        }

        unsafe fn call_supported(
            &mut self,
            id: Id,
            args: &[u64],
            memory: &mut dyn PortableGuestMemory,
            function: u32,
            pc: u32,
        ) -> ::polyasm_runtime::Result<u64> {
            if id == Id::RuntimeAbort {
                return self.record(args, function, pc);
            }
            // SAFETY: inherited from the outer `CoreAbi` dispatch contract.
            unsafe {
                CoreAbi::call_supported(
                    &mut self.inner,
                    id,
                    args,
                    memory,
                    function,
                    pc,
                )
            }
        }

        fn finalize_work(
            &mut self,
            cancelled: bool,
        ) -> ::polyasm_runtime::Result<()> {
            let result = CoreAbi::finalize_work(&mut self.inner, cancelled);
            self.events.borrow_mut().push(HOST_FINALIZE_EVENT);
            result
        }

        fn supports(&self, id: Id) -> bool {
            runtime::is_running()
                && (id == Id::RuntimeAbort || self.inner.supports_id(id))
        }
    }

    fn defined(
        name: &str,
        params: usize,
        returns: usize,
        code: Vec<u8>,
    ) -> Function {
        let i32 = AbiParam::normal(AbiType::I32);
        Function::defined(
            name,
            Linkage::Local,
            CallingConvention::Fast,
            vec![i32; params],
            vec![i32; returns],
            1,
            InstructionStream::new(&executable_records(&code)).unwrap(),
            Vec::new(),
        )
    }

    fn defined_poll(name: &str, code: Vec<u8>) -> Function {
        let i32 = AbiParam::normal(AbiType::I32);
        let guest_poll = AbiParam::new(
            AbiType::I8,
            AbiExtension::Unsigned,
            AbiPurpose::Normal,
            0,
        );
        Function::defined(
            name,
            Linkage::Local,
            CallingConvention::Fast,
            vec![i32],
            vec![guest_poll],
            1,
            InstructionStream::new(&executable_records(&code)).unwrap(),
            Vec::new(),
        )
    }

    fn executable_records(code: &[u8]) -> Vec<InstructionRecord> {
        let mut cursor = 0;
        let mut records = Vec::new();
        while cursor < code.len() {
            let byte = code[cursor];
            let (opcode, prefix) = if byte == 220 {
                let encoded = u16::from_le_bytes(
                    code[cursor + 1..cursor + 3].try_into().unwrap(),
                );
                let tag = if encoded < 310 {
                    ExecutableOpcode::Trap.tag() + encoded
                } else {
                    ExecutableOpcode::AtomicLoadI8.tag() + (encoded - 323)
                };
                (ExecutableOpcode::from_tag(tag).unwrap(), 3)
            } else {
                (
                    ExecutableOpcode::from_tag(
                        ExecutableOpcode::Nop.tag() + u16::from(byte),
                    )
                    .unwrap(),
                    1,
                )
            };
            let tail = &code[cursor + prefix..];
            let (record, operands) = (0..=tail.len())
                .find_map(|len| {
                    InstructionRecord::new(
                        opcode,
                        u16::try_from(prefix + len).ok()?,
                        prefix as u16,
                        tail[..len].to_vec(),
                    )
                    .ok()
                    .map(|record| (record, len))
                })
                .unwrap();
            records.push(record);
            cursor += prefix + operands;
        }
        records
    }

    fn constant(register: u8, value: u32) -> Vec<u8> {
        let mut code = vec![70, register];
        code.extend_from_slice(&value.to_le_bytes());
        code
    }

    fn event(event: u8) -> Vec<u8> {
        vec![68, 0, event, 220, 1, 0, Id::RuntimeAbort as u8]
    }

    fn async_recv_artifact(fd: i32) -> Vec<u8> {
        const CHILD_DST: u32 = 4096 + 64;
        const CHILD_RET: u32 = 4096;

        let future = Layout::from_size_align(128, 8).unwrap();
        let params = Layout::new::<()>();
        let ret = Layout::new::<Return<()>>();
        let fields = [
            future.size(),
            future.align(),
            params.size(),
            params.align(),
            ret.size(),
            ret.align(),
        ];
        let mut alloc = Vec::new();
        for (index, field) in fields.into_iter().enumerate() {
            alloc
                .extend_from_slice(&constant(1, u32::try_from(field).unwrap()));
            alloc.extend_from_slice(&[136, 0]);
            alloc.extend_from_slice(
                &u32::try_from(index * size_of::<u32>())
                    .unwrap()
                    .to_le_bytes(),
            );
            alloc.push(1);
        }
        alloc.extend_from_slice(&constant(0, CHILD_RET));
        alloc.push(1);

        let mut start = constant(0, CHILD_RET);
        start.extend_from_slice(&constant(1, fd as u32));
        start.extend_from_slice(&constant(2, CHILD_DST));
        start.extend_from_slice(&[71, 3]);
        start.extend_from_slice(&1_u64.to_le_bytes());
        start.extend_from_slice(&[68, 4, 0]);
        start.extend_from_slice(&[220, 1, 0, Id::SocketRecvRaw as u8]);
        start.extend_from_slice(&[68, 0, 0, 1]);

        let mut image = Image::new(0);
        let mut heap_alloc = constant(0, 64);
        heap_alloc.push(1);
        image.push_function(defined("a-heap-alloc", 2, 1, heap_alloc));
        image.push_function(defined("b-heap-dealloc", 3, 0, vec![1]));
        image.push_function(defined("c-work-alloc", 1, 1, alloc));
        image.push_function(defined_poll("d-work-start", start));
        image.push_function(defined_poll("e-work-poll", vec![67, 0, 1]));
        let mut drop_code = event(GUEST_DROP_EVENT);
        drop_code.push(1);
        image.push_function(defined("f-work-drop", 1, 0, drop_code));
        let mut dealloc_code = event(GUEST_DEALLOC_EVENT);
        dealloc_code.push(1);
        image.push_function(defined("g-work-dealloc", 1, 0, dealloc_code));
        for id in [Id::SocketRecvRaw, Id::RuntimeAbort] {
            let descriptor = syscall::by_id(id as u8).unwrap();
            image.push_function(Function::syscall(
                descriptor.name(),
                CallingConvention::Fast,
                descriptor.params().to_vec(),
                descriptor.returns().to_vec(),
                id as u8,
            ));
        }

        let mut lifecycle = Table::new(0, 1);
        lifecycle.push(Work::new(WORK_ID, 2, 3, 4, 5, 6, Vec::new()));
        let function_count = u32::try_from(image.functions().len()).unwrap();
        let sections = [
            executable::encode(&image).unwrap(),
            work::encode(&lifecycle).unwrap(),
        ];
        encode_container(
            Header::new(1, image.entry(), function_count, 0),
            &[],
            &sections,
        )
        .unwrap()
    }

    #[test]
    fn blocking_random_fill_completes_the_real_return_before_nil() {
        let mut edma = EDMABuilder::try_default().unwrap();
        edma.edma_kind = EDMAKind::Blocking;
        let runtime = RuntimeBuilder { edma };

        runtime
            .try_block_on(async {
                let mut host =
                    CorePortableHost::with_abi(LinkedCoreAbi::new()).unwrap();
                let mut memory = TestMemory([0; 128]);

                memory.0[RET_OFFSET..RET_OFFSET + mem::size_of::<Return<()>>()]
                    .fill(u8::MAX);
                let work_id = PortableHost::call(
                    &mut host,
                    Id::ClockFillRandomRaw,
                    &[RET_OFFSET as u64, u64::from(u32::MAX), 0],
                    &mut memory,
                    1,
                    2,
                )
                .unwrap();
                assert_eq!(work_id, 0);
                unsafe { memory.ret().take() }.unwrap();

                memory.0[DST_OFFSET..DST_OFFSET + 32].fill(0xaa);
                memory.reset_return();
                let work_id = PortableHost::call(
                    &mut host,
                    Id::ClockFillRandomRaw,
                    &[RET_OFFSET as u64, DST_OFFSET as u64, 32],
                    &mut memory,
                    1,
                    3,
                )
                .unwrap();
                assert_eq!(work_id, 0);
                unsafe { memory.ret().take() }.unwrap();
                assert!(
                    memory.0[DST_OFFSET..DST_OFFSET + 32]
                        .iter()
                        .any(|byte| *byte != 0xaa)
                );

                memory.reset_return();
                let work_id = PortableHost::call(
                    &mut host,
                    Id::ClockFillRandomRaw,
                    &[RET_OFFSET as u64, u64::from(u32::MAX), 1],
                    &mut memory,
                    1,
                    4,
                )
                .unwrap();
                assert_eq!(work_id, 0);
                let error = unsafe { memory.ret().take() }.unwrap_err();
                assert_eq!(error.kind(), &CoreErrorKind::OutOfMemory);

                assert!(host.supports(Id::ClockFillRandomRaw));
                assert!(!host.supports(Id::EpipeRunHostRaw));
                CoreResult::Ok(())
            })
            .unwrap();
    }

    #[test]
    fn invalid_or_overlapping_return_memory_fails_before_the_builtin() {
        let mut edma = EDMABuilder::try_default().unwrap();
        edma.edma_kind = EDMAKind::Blocking;
        let runtime = RuntimeBuilder { edma };

        runtime
            .try_block_on(async {
                let mut host =
                    CorePortableHost::with_abi(LinkedCoreAbi::new()).unwrap();
                let mut memory = TestMemory([0; 128]);

                let error = PortableHost::call(
                    &mut host,
                    Id::ClockFillRandomRaw,
                    &[(memory.0.len() - 1) as u64, DST_OFFSET as u64, 1],
                    &mut memory,
                    5,
                    6,
                )
                .unwrap_err();
                assert_eq!(
                    error.kind(),
                    ::polyasm_runtime::ErrorKind::MemoryOutOfBounds
                );

                memory.reset_return();
                let error = PortableHost::call(
                    &mut host,
                    Id::ClockFillRandomRaw,
                    &[RET_OFFSET as u64, RET_OFFSET as u64, 1],
                    &mut memory,
                    5,
                    7,
                )
                .unwrap_err();
                assert_eq!(
                    error.kind(),
                    ::polyasm_runtime::ErrorKind::InvalidArgument
                );
                assert!(!memory.ret().is_ready());
                CoreResult::Ok(())
            })
            .unwrap();
    }

    #[test]
    fn blocking_s3_entries_complete_real_returns_before_nil() {
        let mut edma = EDMABuilder::try_default().unwrap();
        edma.edma_kind = EDMAKind::Blocking;
        let runtime = RuntimeBuilder { edma };

        runtime
            .try_block_on(async {
                // SAFETY: this test selected and is running the blocking eDMA.
                let abi = unsafe { LinkedCoreAbi::new_blocking() };
                let mut host = CorePortableHost::with_abi(abi).unwrap();
                let mut memory = TestMemory([0; 128]);

                memory.reset_return();
                let fd =
                    std::fs::File::open("/dev/null").unwrap().into_raw_fd();
                let work_id = PortableHost::call(
                    &mut host,
                    Id::PipeClose,
                    &[RET_OFFSET as u64, u64::from(fd as u32)],
                    &mut memory,
                    8,
                    1,
                )
                .unwrap();
                assert_eq!(work_id, 0);
                unsafe { memory.ret().take() }.unwrap();

                memory.0[PATH_OFFSET..PATH_OFFSET + 2].copy_from_slice(b"/\0");
                memory.reset_typed_return::<FileMetadata>();
                let work_id = PortableHost::call(
                    &mut host,
                    Id::FilesystemStatxRaw,
                    &[RET_OFFSET as u64, PATH_OFFSET as u64, 2],
                    &mut memory,
                    8,
                    2,
                )
                .unwrap();
                assert_eq!(work_id, 0);
                unsafe { memory.typed_return::<FileMetadata>().take() }
                    .unwrap();

                memory.reset_typed_return::<Duration>();
                let work_id = PortableHost::call(
                    &mut host,
                    Id::ClockWallClockNowRaw,
                    &[RET_OFFSET as u64],
                    &mut memory,
                    8,
                    3,
                )
                .unwrap();
                assert_eq!(work_id, 0);
                unsafe { memory.typed_return::<Duration>().take() }.unwrap();

                for id in [
                    Id::RuntimeAbort,
                    Id::RuntimeWake,
                    Id::RuntimeCurrentWake,
                    Id::RuntimeCurrentId,
                    Id::PipePreadRaw,
                    Id::PipePwriteRaw,
                    Id::PipeCopyPiped,
                    Id::SocketRecvRaw,
                    Id::SocketSendRaw,
                    Id::SocketAcceptMultishotRaw,
                    Id::SocketBindTcpRaw,
                    Id::SocketConnectTcpRaw,
                    Id::SocketListen,
                    Id::FilesystemOpenFileRaw,
                    Id::FilesystemOpenFileWithStatxRaw,
                    Id::FilesystemMkdirRaw,
                    Id::FilesystemUnlinkRaw,
                    Id::FilesystemFsync,
                    Id::FilesystemStreamListdirRaw,
                ] {
                    assert!(!host.supports(id), "unexpected support: {id:?}");
                }
                for id in [
                    Id::PipeClose,
                    Id::FilesystemStatxRaw,
                    Id::ClockWallClockNowRaw,
                    Id::ClockFillRandomRaw,
                ] {
                    assert!(host.supports(id), "missing support: {id:?}");
                }
                CoreResult::Ok(())
            })
            .unwrap();
    }

    #[test]
    fn work_owned_provider_executes_sequential_pipe_entries() {
        let mut edma = EDMABuilder::try_default().unwrap();
        edma.edma_kind = EDMAKind::Blocking;
        let runtime = RuntimeBuilder { edma };

        runtime
            .try_block_on(async {
                let pair =
                    ::wasm_direct_core::builtins::pipe::pipe2_raw(4096).await?;
                // SAFETY: the generated wrapper returned ownership of these
                // descriptors; this test closes both through the same ABI.
                let rx = unsafe { OwnedFd::from_raw_fd(pair.rx) };
                let tx = unsafe { OwnedFd::from_raw_fd(pair.tx) };
                // SAFETY: the provider and fixed memory remain alive through
                // finalization in this active runtime parent.
                let mut abi = unsafe { LinkedWorkCoreAbi::new_for_work() };
                let mut memory = TestMemory([0; 2048]);

                macro_rules! complete {
                    ($id:expr, $ty:ty, [$($arg:expr),* $(,)?]) => {{
                        memory.reset_typed_return::<$ty>();
                        let raw = CoreAbi::call(
                            &mut abi,
                            $id,
                            &[$($arg),*],
                            &mut memory,
                            18,
                            $id as u32,
                        )
                        .unwrap();
                        assert_eq!(raw, 0, "unexpected pending: {:?}", $id);
                        unsafe { memory.typed_return::<$ty>().take() }
                    }};
                }

                assert!(
                    complete!(
                        Id::SocketAcceptMultishotRaw,
                        i32,
                        [RET_OFFSET as u64, u64::from(u32::MAX),]
                    )
                    .is_err()
                );
                assert!(abi.children().is_empty());

                for id in [Id::SocketBindTcpRaw, Id::SocketConnectTcpRaw] {
                    let error = CoreAbi::call(
                        &mut abi,
                        id,
                        &[RET_OFFSET as u64, 1],
                        &mut memory,
                        18,
                        id as u32,
                    )
                    .unwrap_err();
                    assert_eq!(
                        error.kind(),
                        ::polyasm_runtime::ErrorKind::InvalidArgument,
                    );
                }
                assert!(abi.children().is_empty());

                assert!(
                    complete!(
                        Id::PipeGetMaxPipeSize,
                        i32,
                        [RET_OFFSET as u64,]
                    )? > 0
                );
                assert!(
                    complete!(
                        Id::PipeGetPipeSize,
                        i32,
                        [RET_OFFSET as u64, u64::from(rx.as_raw_fd() as u32),]
                    )? >= 4096
                );

                memory.0[LARGE_DATA_OFFSET..LARGE_DATA_OFFSET + 3]
                    .copy_from_slice(b"abc");
                assert_eq!(
                    complete!(
                        Id::PipeWriteRaw,
                        u64,
                        [
                            RET_OFFSET as u64,
                            LARGE_DATA_OFFSET as u64,
                            u64::from(tx.as_raw_fd() as u32),
                            3,
                            0,
                        ]
                    )?,
                    3
                );
                memory.0[LARGE_DATA_OFFSET..LARGE_DATA_OFFSET + 3].fill(0);
                assert_eq!(
                    complete!(
                        Id::PipeReadRaw,
                        u64,
                        [
                            RET_OFFSET as u64,
                            u64::from(rx.as_raw_fd() as u32),
                            LARGE_DATA_OFFSET as u64,
                            3,
                            0,
                        ]
                    )?,
                    3
                );
                assert_eq!(
                    &memory.0[LARGE_DATA_OFFSET..LARGE_DATA_OFFSET + 3],
                    b"abc"
                );

                let rx = rx.into_raw_fd();
                let tx = tx.into_raw_fd();
                complete!(
                    Id::PipeClose,
                    (),
                    [RET_OFFSET as u64, u64::from(rx as u32),]
                )?;
                complete!(
                    Id::PipeClose,
                    (),
                    [RET_OFFSET as u64, u64::from(tx as u32),]
                )?;
                CoreAbi::finalize_work(&mut abi, false).unwrap();
                assert!(abi.children().is_empty());
                CoreResult::Ok(())
            })
            .unwrap();
    }

    #[cfg(feature = "epipe-runtime")]
    #[test]
    fn work_owned_provider_runs_host_epipe_with_scoped_memory() {
        let mut interpreter =
            EPipeInterpreter::<EPipeSize>::try_empty().unwrap();
        interpreter.register(NoopBuilder::default());
        let runtime = RuntimeBuilder::try_default()
            .unwrap()
            .build_local_with_epipe(interpreter)
            .unwrap();

        runtime
            .block_on(async {
                // SAFETY: the provider and fixed memory remain alive through
                // finalization in this active runtime parent.
                let mut abi = unsafe { LinkedWorkCoreAbi::new_for_work() };
                let mut memory = TestMemory([0; 2048]);
                let command = b"noop";
                memory.0[LARGE_DATA_OFFSET..LARGE_DATA_OFFSET + command.len()]
                    .copy_from_slice(command);
                memory.reset_typed_return::<()>();
                let raw = CoreAbi::call(
                    &mut abi,
                    Id::EpipeRunHostRaw,
                    &[
                        RET_OFFSET as u64,
                        LARGE_DATA_OFFSET as u64,
                        command.len() as u64,
                    ],
                    &mut memory,
                    19,
                    1,
                )
                .unwrap();
                assert_ne!(raw, 0);
                assert!((raw as u32 as i32) < 0);
                assert_eq!(abi.children().len(), 1);
                let mut child = abi.children()[0];
                while !memory.typed_return::<()>().is_ready() {
                    child.wake();
                    ::wasm_direct_core::future::yield_now().await;
                }
                unsafe { memory.typed_return::<()>().take() }?;
                while !matches!(
                    ::wasm_direct_core::future::poll_once(Pin::new(&mut child)),
                    Poll::Ready(())
                ) {
                    child.wake();
                    ::wasm_direct_core::future::yield_now().await;
                }
                CoreAbi::finalize_work(&mut abi, false).unwrap();
                assert!(abi.children().is_empty());
                assert!(CoreAbi::supports(&abi, Id::EpipeRunHostRaw));
                assert!(CoreAbi::supports(&abi, Id::EpipeSpawnRaw));
                CoreResult::Ok(())
            })
            .unwrap();
    }

    #[cfg(feature = "epipe-runtime")]
    #[test]
    fn work_owned_provider_spawns_guest_epipe_with_exclusive_memory() {
        const BUFS_OFFSET: usize = 640;
        const COMMAND_OFFSET: usize = 512;
        const CQ_DATA_OFFSET: usize = 2048;
        const CQ_OFFSET: usize = 1024;
        const GRAPH_DATA_OFFSET: usize = 832;
        const GRAPH_NODES_OFFSET: usize = 840;
        const GRAPH_OFFSET: usize = 768;
        const QUEUE_CAPACITY: usize = 8;
        const SQ_DATA_OFFSET: usize = 4096;
        const SQ_OFFSET: usize = 1088;

        unsafe fn install_ring<const N: usize>(
            memory: &mut TestMemory<N>,
            header_offset: usize,
            data_offset: usize,
        ) {
            let data = unsafe {
                slice::from_raw_parts_mut(
                    memory
                        .0
                        .as_mut_ptr()
                        .add(data_offset)
                        .cast::<MaybeUninit<EPipeEntry>>(),
                    QUEUE_CAPACITY,
                )
            };
            let mut data = data;
            let mut raw = unsafe {
                RawGuestRing::<EPipeEntry, AssertHost<EPipeSize>>::from_raw_slice(
                    &mut data,
                )
                .unwrap()
            };
            // `RawGuestRing` and `GuestSlice` are both `repr(C)`. The public
            // host constructor records this allocation's host pointer; the
            // portable guest representation stores the corresponding linear
            // memory offset in the same field.
            unsafe {
                ptr::from_mut(&mut raw)
                    .cast::<EPipeSize>()
                    .write(data_offset as EPipeSize);
            }
            let raw = unsafe {
                transmute::<
                    RawGuestRing<EPipeEntry, AssertHost<EPipeSize>>,
                    RawGuestRing<EPipeEntry, EPipeSize>,
                >(raw)
            };
            unsafe {
                memory
                    .0
                    .as_mut_ptr()
                    .add(header_offset)
                    .cast::<RawGuestRing<EPipeEntry, EPipeSize>>()
                    .write(raw);
            }
        }

        let mut interpreter =
            EPipeInterpreter::<EPipeSize>::try_empty().unwrap();
        interpreter.register(NoopBuilder::default());
        let runtime = RuntimeBuilder::try_default()
            .unwrap()
            .build_local_with_epipe(interpreter)
            .unwrap();

        runtime
            .block_on(async {
                // SAFETY: the provider and fixed memory remain alive through
                // finalization in this active runtime parent.
                let mut abi = unsafe { LinkedWorkCoreAbi::new_for_work() };
                let mut memory = TestMemory([0; 8192]);
                let command = b"noop";
                memory.0[COMMAND_OFFSET..COMMAND_OFFSET + command.len()]
                    .copy_from_slice(command);
                memory.reset_typed_return::<()>();

                let graph_host = LazyGraph::<EPipeSize>::default();
                let mut graph_guest: RawLazyGraph<EPipeSize> =
                    unsafe { graph_host.to_guest() };
                // Empty graph slices still carry validated guest pointers.
                // Rebase the two public `repr(C)` GuestSlice pointer fields
                // into this fixed allocation while preserving zero lengths.
                unsafe {
                    let words =
                        ptr::from_mut(&mut graph_guest).cast::<EPipeSize>();
                    words.write(GRAPH_DATA_OFFSET as EPipeSize);
                    words.add(2).write(GRAPH_NODES_OFFSET as EPipeSize);
                    memory
                        .0
                        .as_mut_ptr()
                        .add(GRAPH_OFFSET)
                        .cast::<RawLazyGraph<EPipeSize>>()
                        .write(graph_guest);
                    install_ring(&mut memory, CQ_OFFSET, CQ_DATA_OFFSET);
                    install_ring(&mut memory, SQ_OFFSET, SQ_DATA_OFFSET);
                }

                let raw = CoreAbi::call(
                    &mut abi,
                    Id::EpipeSpawnRaw,
                    &[
                        RET_OFFSET as u64,
                        COMMAND_OFFSET as u64,
                        command.len() as u64,
                        BUFS_OFFSET as u64,
                        0,
                        GRAPH_OFFSET as u64,
                        CQ_OFFSET as u64,
                        SQ_OFFSET as u64,
                    ],
                    &mut memory,
                    20,
                    1,
                )
                .unwrap();
                assert_ne!(raw, 0);
                assert!((raw as u32 as i32) < 0);
                assert_eq!(abi.children().len(), 1);
                let mut child = abi.children()[0];
                while !memory.typed_return::<()>().is_ready() {
                    child.wake();
                    ::wasm_direct_core::future::yield_now().await;
                }
                unsafe { memory.typed_return::<()>().take() }?;
                while !matches!(
                    ::wasm_direct_core::future::poll_once(Pin::new(&mut child)),
                    Poll::Ready(())
                ) {
                    child.wake();
                    ::wasm_direct_core::future::yield_now().await;
                }
                CoreAbi::finalize_work(&mut abi, false).unwrap();
                assert!(abi.children().is_empty());
                CoreResult::Ok(())
            })
            .unwrap();
    }

    #[test]
    fn work_owned_provider_executes_every_nonstream_s3_import() {
        struct Cleanup(String);

        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std_fs::remove_dir_all(&self.0);
            }
        }

        let mut edma = EDMABuilder::try_default().unwrap();
        edma.edma_kind = EDMAKind::Blocking;
        let runtime = RuntimeBuilder { edma };

        runtime
            .try_block_on(async {
                let root = std::format!(
                    "/dev/shm/polyasm-host-s3-{}",
                    std::process::id()
                );
                std_fs::create_dir(&root).unwrap();
                let _cleanup = Cleanup(root.clone());
                let source_path = std::format!("{root}/source");
                let destination_path = std::format!("{root}/destination");
                let doomed_path = std::format!("{root}/doomed");
                let directory_path = std::format!("{root}/directory");
                std_fs::write(&source_path, b"abc").unwrap();
                std_fs::write(&doomed_path, b"remove").unwrap();
                let source = StdFile::open(&source_path).unwrap();
                let mut destination = OpenOptions::new()
                    .create(true)
                    .truncate(true)
                    .read(true)
                    .write(true)
                    .open(&destination_path)
                    .unwrap();

                // SAFETY: the provider and its fixed memory are finalized
                // before this runtime future releases either value.
                let abi = unsafe { LinkedWorkCoreAbi::new_blocking_for_work() };
                let mut host = CorePortableHost::with_abi(abi).unwrap();
                let mut memory = TestMemory([0; 2048]);

                macro_rules! complete {
                    ($id:expr, $ty:ty, [$($arg:expr),* $(,)?]) => {{
                        memory.reset_typed_return::<$ty>();
                        let raw = PortableHost::call(
                            &mut host,
                            $id,
                            &[$($arg),*],
                            &mut memory,
                            11,
                            $id as u32,
                        )
                        .unwrap();
                        assert_eq!(
                            raw, 0,
                            "unexpected pending success: {:?}",
                            $id
                        );
                        unsafe { memory.typed_return::<$ty>().take() }
                    }};
                }

                let current = PortableHost::call(
                    &mut host,
                    Id::RuntimeCurrentId,
                    &[],
                    &mut memory,
                    11,
                    1,
                )
                .unwrap();
                assert_eq!(
                    current,
                    u64::from(WorkId::current().into_inner() as u32)
                );
                for (id, args) in [
                    (Id::RuntimeWake, [current]),
                    (Id::RuntimeAbort, [u64::from(i32::MAX as u32)]),
                ] {
                    assert_eq!(
                        PortableHost::call(
                            &mut host,
                            id,
                            &args,
                            &mut memory,
                            11,
                            id as u32,
                        )
                        .unwrap(),
                        0
                    );
                }
                assert_eq!(
                    PortableHost::call(
                        &mut host,
                        Id::RuntimeCurrentWake,
                        &[],
                        &mut memory,
                        11,
                        2,
                    )
                    .unwrap(),
                    0
                );

                memory.0[LARGE_DATA_OFFSET..LARGE_DATA_OFFSET + 3].fill(0xaa);
                assert_eq!(
                    complete!(
                        Id::PipePreadRaw,
                        u64,
                        [
                            RET_OFFSET as u64,
                            u64::from(source.as_raw_fd() as u32),
                            0,
                            LARGE_DATA_OFFSET as u64,
                            3,
                            1,
                        ]
                    )
                    .unwrap(),
                    3
                );
                assert_eq!(
                    &memory.0[LARGE_DATA_OFFSET..LARGE_DATA_OFFSET + 3],
                    b"abc"
                );

                memory.0[LARGE_DATA_OFFSET..LARGE_DATA_OFFSET + 3]
                    .copy_from_slice(b"xyz");
                assert_eq!(
                    complete!(
                        Id::PipePwriteRaw,
                        u64,
                        [
                            RET_OFFSET as u64,
                            LARGE_DATA_OFFSET as u64,
                            u64::from(destination.as_raw_fd() as u32),
                            0,
                            3,
                            1,
                        ]
                    )
                    .unwrap(),
                    3
                );
                destination.seek(SeekFrom::Start(0)).unwrap();
                let mut bytes = [0; 3];
                destination.read_exact(&mut bytes).unwrap();
                assert_eq!(&bytes, b"xyz");

                destination.set_len(0).unwrap();
                assert_eq!(
                    complete!(
                        Id::PipeCopyPiped,
                        u64,
                        [
                            RET_OFFSET as u64,
                            u64::from(source.as_raw_fd() as u32),
                            0,
                            u64::from(destination.as_raw_fd() as u32),
                            0,
                            3,
                        ]
                    )
                    .unwrap(),
                    3
                );
                destination.seek(SeekFrom::Start(0)).unwrap();
                destination.read_exact(&mut bytes).unwrap();
                assert_eq!(&bytes, b"abc");

                let (mut receiver, sender) = UnixStream::pair().unwrap();
                memory.0[LARGE_DATA_OFFSET] = b's';
                assert_eq!(
                    complete!(
                        Id::SocketSendRaw,
                        u64,
                        [
                            RET_OFFSET as u64,
                            LARGE_DATA_OFFSET as u64,
                            u64::from(sender.as_raw_fd() as u32),
                            1,
                            1,
                        ]
                    )
                    .unwrap(),
                    1
                );
                receiver.read_exact(&mut bytes[..1]).unwrap();
                assert_eq!(bytes[0], b's');

                let path_len = memory.write_c_path(&source_path);
                let options = u64::from(
                    FileOptions::default().read_only().flags() as u32,
                );
                let fd = complete!(
                    Id::FilesystemOpenFileRaw,
                    i32,
                    [
                        RET_OFFSET as u64,
                        LARGE_PATH_OFFSET as u64,
                        path_len,
                        options,
                    ]
                )
                .unwrap();
                // SAFETY: the generated wrapper returned ownership of this
                // newly opened descriptor.
                drop(unsafe { OwnedFd::from_raw_fd(fd) });

                let file = complete!(
                    Id::FilesystemOpenFileWithStatxRaw,
                    File<i32>,
                    [
                        RET_OFFSET as u64,
                        LARGE_PATH_OFFSET as u64,
                        path_len,
                        options,
                    ]
                )
                .unwrap();
                assert_eq!(file.metadata.size, 3);
                // SAFETY: the generated wrapper returned ownership of this
                // newly opened descriptor.
                drop(unsafe { OwnedFd::from_raw_fd(file.fd) });

                assert!(
                    complete!(
                        Id::FilesystemFsync,
                        (),
                        [
                            RET_OFFSET as u64,
                            u64::from(source.as_raw_fd() as u32),
                        ]
                    )
                    .is_ok()
                );

                let path_len = memory.write_c_path(&directory_path);
                assert!(
                    complete!(
                        Id::FilesystemMkdirRaw,
                        (),
                        [
                            RET_OFFSET as u64,
                            LARGE_PATH_OFFSET as u64,
                            path_len,
                            0o750,
                            0,
                        ]
                    )
                    .is_ok()
                );
                assert!(std_fs::metadata(&directory_path).unwrap().is_dir());

                let path_len = memory.write_c_path(&doomed_path);
                assert!(
                    complete!(
                        Id::FilesystemUnlinkRaw,
                        (),
                        [RET_OFFSET as u64, LARGE_PATH_OFFSET as u64, path_len,]
                    )
                    .is_ok()
                );
                assert!(!std::path::Path::new(&doomed_path).exists());

                for id in [
                    Id::RuntimeAbort,
                    Id::RuntimeWake,
                    Id::RuntimeCurrentWake,
                    Id::RuntimeCurrentId,
                    Id::PipePreadRaw,
                    Id::PipePwriteRaw,
                    Id::PipeCopyPiped,
                    Id::PipeClose,
                    Id::SocketRecvRaw,
                    Id::SocketSendRaw,
                    Id::SocketAcceptMultishotRaw,
                    Id::SocketBindTcpRaw,
                    Id::SocketConnectTcpRaw,
                    Id::SocketListen,
                    Id::FilesystemOpenFileRaw,
                    Id::FilesystemOpenFileWithStatxRaw,
                    Id::FilesystemStatxRaw,
                    Id::FilesystemMkdirRaw,
                    Id::FilesystemUnlinkRaw,
                    Id::FilesystemFsync,
                    Id::FilesystemStreamListdirRaw,
                    Id::ClockWallClockNowRaw,
                    Id::ClockFillRandomRaw,
                ] {
                    assert!(host.supports(id), "missing support: {id:?}");
                }
                for id in [Id::EpipeRunHostRaw, Id::EpipeSpawnRaw] {
                    assert_eq!(
                        host.supports(id),
                        cfg!(feature = "epipe-runtime"),
                        "feature-mismatched support: {id:?}",
                    );
                }

                CoreAbi::finalize_work(host.abi_mut(), false).unwrap();
                assert!(host.abi().children().is_empty());
                CoreResult::Ok(())
            })
            .unwrap();
    }

    #[test]
    fn work_owned_nonstream_entries_preserve_first_poll_errors() {
        struct Cleanup(String);

        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std_fs::remove_dir_all(&self.0);
            }
        }

        let mut edma = EDMABuilder::try_default().unwrap();
        edma.edma_kind = EDMAKind::Blocking;
        let runtime = RuntimeBuilder { edma };

        runtime
            .try_block_on(async {
                let root = std::format!(
                    "/dev/shm/polyasm-host-errors-{}",
                    std::process::id()
                );
                std_fs::create_dir(&root).unwrap();
                let _cleanup = Cleanup(root.clone());
                let destination_path = std::format!("{root}/destination");
                let missing_path = std::format!("{root}/missing");
                let directory = StdFile::open(&root).unwrap();
                let destination = OpenOptions::new()
                    .create(true)
                    .truncate(true)
                    .read(true)
                    .write(true)
                    .open(&destination_path)
                    .unwrap();
                let full = OpenOptions::new().write(true).open("/dev/full")
                    .unwrap();
                let null = StdFile::open("/dev/null").unwrap();

                // SAFETY: every generated wrapper below completes on its
                // first poll, and the provider is finalized before memory is
                // released.
                let mut abi = unsafe {
                    LinkedWorkCoreAbi::new_blocking_for_work()
                };
                let mut memory = TestMemory([0; 2048]);
                memory.0[LARGE_DATA_OFFSET] = b'x';

                macro_rules! fails {
                    ($id:expr, $ty:ty, $kind:expr, [$($arg:expr),* $(,)?]) => {{
                        memory.reset_typed_return::<$ty>();
                        let raw = CoreAbi::call(
                            &mut abi,
                            $id,
                            &[$($arg),*],
                            &mut memory,
                            14,
                            $id as u32,
                        ).unwrap();
                        assert_eq!(raw, 0, "unexpected pending error: {:?}", $id);
                        let error = unsafe {
                            memory.typed_return::<$ty>().take()
                        }.unwrap_err();
                        assert_eq!(error.kind(), &$kind, "wrong error: {:?}", $id);
                        assert!(abi.children().is_empty());
                    }};
                }

                fails!(
                    Id::PipePreadRaw,
                    u64,
                    CoreErrorKind::IsADirectory,
                    [
                        RET_OFFSET as u64,
                        u64::from(directory.as_raw_fd() as u32),
                        0,
                        LARGE_DATA_OFFSET as u64,
                        1,
                        1,
                    ]
                );
                fails!(
                    Id::PipePwriteRaw,
                    u64,
                    CoreErrorKind::StorageFull,
                    [
                        RET_OFFSET as u64,
                        LARGE_DATA_OFFSET as u64,
                        u64::from(full.as_raw_fd() as u32),
                        0,
                        1,
                        1,
                    ]
                );
                fails!(
                    Id::PipeCopyPiped,
                    u64,
                    CoreErrorKind::InvalidInput,
                    [
                        RET_OFFSET as u64,
                        u64::from(directory.as_raw_fd() as u32),
                        0,
                        u64::from(destination.as_raw_fd() as u32),
                        0,
                        1,
                    ]
                );

                let (receiver, sender) = UnixStream::pair().unwrap();
                drop(receiver);
                fails!(
                    Id::SocketSendRaw,
                    u64,
                    CoreErrorKind::BrokenPipe,
                    [
                        RET_OFFSET as u64,
                        LARGE_DATA_OFFSET as u64,
                        u64::from(sender.as_raw_fd() as u32),
                        1,
                        1,
                    ]
                );

                let path_len = memory.write_c_path(&missing_path);
                let options = u64::from(
                    FileOptions::default().read_only().flags() as u32
                );
                fails!(
                    Id::FilesystemOpenFileRaw,
                    i32,
                    CoreErrorKind::NotFound,
                    [
                        RET_OFFSET as u64,
                        LARGE_PATH_OFFSET as u64,
                        path_len,
                        options,
                    ]
                );
                fails!(
                    Id::FilesystemOpenFileWithStatxRaw,
                    File<i32>,
                    CoreErrorKind::NotFound,
                    [
                        RET_OFFSET as u64,
                        LARGE_PATH_OFFSET as u64,
                        path_len,
                        options,
                    ]
                );

                let path_len = memory.write_c_path(&root);
                fails!(
                    Id::FilesystemMkdirRaw,
                    (),
                    CoreErrorKind::AlreadyExists,
                    [
                        RET_OFFSET as u64,
                        LARGE_PATH_OFFSET as u64,
                        path_len,
                        0o750,
                        0,
                    ]
                );
                let path_len = memory.write_c_path(&missing_path);
                fails!(
                    Id::FilesystemUnlinkRaw,
                    (),
                    CoreErrorKind::NotFound,
                    [
                        RET_OFFSET as u64,
                        LARGE_PATH_OFFSET as u64,
                        path_len,
                    ]
                );
                fails!(
                    Id::FilesystemFsync,
                    (),
                    CoreErrorKind::InvalidInput,
                    [
                        RET_OFFSET as u64,
                        u64::from(null.as_raw_fd() as u32),
                    ]
                );

                for id in [
                    Id::PipePreadRaw,
                    Id::PipePwriteRaw,
                    Id::PipeCopyPiped,
                    Id::SocketSendRaw,
                    Id::FilesystemOpenFileRaw,
                    Id::FilesystemOpenFileWithStatxRaw,
                    Id::FilesystemMkdirRaw,
                    Id::FilesystemUnlinkRaw,
                    Id::FilesystemFsync,
                ] {
                    assert!(CoreAbi::supports(&abi, id));
                }
                CoreAbi::finalize_work(&mut abi, false).unwrap();
                CoreResult::Ok(())
            })
            .unwrap();
    }

    #[test]
    fn work_owned_copy_and_send_abort_pending_children_before_memory_release() {
        let mut edma = EDMABuilder::try_default().unwrap();
        edma.edma_kind = EDMAKind::Blocking;
        let runtime = RuntimeBuilder { edma };

        runtime
            .try_block_on(async {
                let destination =
                    OpenOptions::new().write(true).open("/dev/null").unwrap();
                let pair = ::wasm_direct_core::builtins::pipe::pipe2_raw(4096)
                    .await
                    .unwrap();
                // SAFETY: the generated wrapper returned ownership of both
                // newly created descriptors.
                let source = unsafe { OwnedFd::from_raw_fd(pair.rx) };
                // Keep the writer open without supplying data, so splice must
                // remain pending rather than report EOF.
                let _source_writer = unsafe { OwnedFd::from_raw_fd(pair.tx) };

                // SAFETY: both pending children are finalized before this
                // fixed memory is released.
                let mut abi =
                    unsafe { LinkedWorkCoreAbi::new_blocking_for_work() };
                let mut memory = TestMemory([0; 2048]);
                memory.reset_typed_return::<u64>();
                let raw = CoreAbi::call(
                    &mut abi,
                    Id::PipeCopyPiped,
                    &[
                        RET_OFFSET as u64,
                        u64::from(source.as_raw_fd() as u32),
                        u64::MAX,
                        u64::from(destination.as_raw_fd() as u32),
                        0,
                        1,
                    ],
                    &mut memory,
                    15,
                    1,
                )
                .unwrap();
                assert_ne!(raw, 0);
                assert!((raw as u32 as i32) < 0);
                assert!(!memory.typed_return::<u64>().is_ready());
                assert_eq!(
                    raw,
                    u64::from(abi.children()[0].into_inner() as u32)
                );
                CoreAbi::finalize_work(&mut abi, true).unwrap();
                assert!(abi.children().is_empty());

                let (receiver, mut sender) = UnixStream::pair().unwrap();
                sender.set_nonblocking(true).unwrap();
                let fill = [0_u8; 65_536];
                loop {
                    match sender.write(&fill) {
                        Ok(0) => {
                            panic!("socket send buffer accepted zero bytes")
                        }
                        Ok(_) => {}
                        Err(error)
                            if error.kind()
                                == std::io::ErrorKind::WouldBlock =>
                        {
                            break;
                        }
                        Err(error) => panic!("cannot fill socket: {error}"),
                    }
                }
                let _receiver = receiver;
                memory.0[LARGE_DATA_OFFSET] = b'x';
                memory.reset_typed_return::<u64>();
                let raw = CoreAbi::call(
                    &mut abi,
                    Id::SocketSendRaw,
                    &[
                        RET_OFFSET as u64,
                        LARGE_DATA_OFFSET as u64,
                        u64::from(sender.as_raw_fd() as u32),
                        1,
                        0,
                    ],
                    &mut memory,
                    15,
                    2,
                )
                .unwrap();
                assert_ne!(raw, 0);
                assert!((raw as u32 as i32) < 0);
                assert!(!memory.typed_return::<u64>().is_ready());
                let error =
                    CoreAbi::finalize_work(&mut abi, false).unwrap_err();
                assert_eq!(
                    error.kind(),
                    ::polyasm_runtime::ErrorKind::TerminationPending
                );
                assert_eq!(abi.children().len(), 1);
                assert!(!memory.typed_return::<u64>().is_ready());
                CoreAbi::finalize_work(&mut abi, true).unwrap();
                assert!(abi.children().is_empty());
                assert!(CoreAbi::supports(&abi, Id::PipeCopyPiped));
                assert!(CoreAbi::supports(&abi, Id::SocketSendRaw));
                CoreResult::Ok(())
            })
            .unwrap();
    }

    #[test]
    fn work_owned_listdir_preserves_stream_items_eos_errors_and_cancellation() {
        struct Cleanup(String);

        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std_fs::remove_dir_all(&self.0);
            }
        }

        let mut edma = EDMABuilder::try_default().unwrap();
        edma.edma_kind = EDMAKind::Blocking;
        let runtime = RuntimeBuilder { edma };

        runtime
            .try_block_on(async {
                let root = std::format!(
                    "/dev/shm/polyasm-host-listdir-{}",
                    std::process::id()
                );
                std_fs::create_dir(&root).unwrap();
                let _cleanup = Cleanup(root.clone());
                std_fs::write(std::format!("{root}/alpha"), b"a").unwrap();
                std_fs::write(std::format!("{root}/beta"), b"b").unwrap();

                // SAFETY: the provider and fixed memory remain alive until
                // every stream child is explicitly finalized below.
                let abi = unsafe { LinkedWorkCoreAbi::new_blocking_for_work() };
                let mut host = CorePortableHost::with_abi(abi).unwrap();
                let mut memory = TestMemory([0; 2048]);
                let path_len = memory.write_c_path(&root);
                memory.reset_typed_return::<DirEntry>();
                let raw = PortableHost::call(
                    &mut host,
                    Id::FilesystemStreamListdirRaw,
                    &[RET_OFFSET as u64, LARGE_PATH_OFFSET as u64, path_len],
                    &mut memory,
                    12,
                    1,
                )
                .unwrap();
                assert_ne!(raw, 0);
                assert!(!memory.typed_return::<DirEntry>().is_ready());
                assert_eq!(host.abi().children().len(), 1);
                let mut child = host.abi().children()[0];
                let mut names = Vec::<String>::new();

                loop {
                    child.wake();
                    ::wasm_direct_core::future::yield_now().await;
                    if memory.typed_return::<DirEntry>().is_ready() {
                        let entry =
                            unsafe { memory.typed_return::<DirEntry>().take() }
                                .unwrap();
                        names.push(
                            entry.name().unwrap().to_str().unwrap().into(),
                        );
                        memory.reset_typed_return::<DirEntry>();
                        continue;
                    }
                    if matches!(
                        ::wasm_direct_core::future::poll_once(Pin::new(
                            &mut child
                        )),
                        Poll::Ready(())
                    ) {
                        break;
                    }
                }

                names.sort();
                assert_eq!(names, [".", "..", "alpha", "beta"]);
                let error = unsafe { memory.typed_return::<DirEntry>().take() }
                    .unwrap_err();
                assert_eq!(error.kind(), &CoreErrorKind::BrokenPipe);
                CoreAbi::finalize_work(host.abi_mut(), false).unwrap();
                assert!(host.abi().children().is_empty());

                let missing = std::format!("{root}/missing");
                let path_len = memory.write_c_path(&missing);
                memory.reset_typed_return::<DirEntry>();
                let raw = PortableHost::call(
                    &mut host,
                    Id::FilesystemStreamListdirRaw,
                    &[RET_OFFSET as u64, LARGE_PATH_OFFSET as u64, path_len],
                    &mut memory,
                    12,
                    2,
                )
                .unwrap();
                assert_eq!(raw, 0);
                let error = unsafe { memory.typed_return::<DirEntry>().take() }
                    .unwrap_err();
                assert_eq!(error.kind(), &CoreErrorKind::NotFound);

                let path_len = memory.write_c_path(&root);
                memory.reset_typed_return::<DirEntry>();
                let raw = PortableHost::call(
                    &mut host,
                    Id::FilesystemStreamListdirRaw,
                    &[RET_OFFSET as u64, LARGE_PATH_OFFSET as u64, path_len],
                    &mut memory,
                    12,
                    3,
                )
                .unwrap();
                assert_ne!(raw, 0);
                assert!((raw as u32 as i32) < 0);
                CoreAbi::finalize_work(host.abi_mut(), true).unwrap();
                assert!(host.abi().children().is_empty());
                assert!(host.supports(Id::FilesystemStreamListdirRaw));
                CoreResult::Ok(())
            })
            .unwrap();
    }

    #[test]
    fn work_owned_runtime_entries_validate_exact_arity_and_raw_ids() {
        let mut edma = EDMABuilder::try_default().unwrap();
        edma.edma_kind = EDMAKind::Blocking;
        let runtime = RuntimeBuilder { edma };

        runtime
            .try_block_on(async {
                // SAFETY: this provider is finalized before the active
                // runtime future releases it.
                let mut abi =
                    unsafe { LinkedWorkCoreAbi::new_blocking_for_work() };
                let mut memory = TestMemory([0; 128]);

                for (id, args) in [
                    (Id::RuntimeAbort, &[][..]),
                    (Id::RuntimeWake, &[][..]),
                    (Id::RuntimeCurrentWake, &[1][..]),
                    (Id::RuntimeCurrentId, &[1][..]),
                ] {
                    let error = abi
                        .dispatch(id, args, &mut memory, 13, id as u32)
                        .unwrap_err();
                    assert_eq!(
                        error.kind(),
                        ::polyasm_runtime::ErrorKind::InvalidArgument
                    );
                    assert!(CoreAbi::supports(&abi, id));
                }
                for id in [Id::RuntimeAbort, Id::RuntimeWake] {
                    let error = abi
                        .dispatch(
                            id,
                            &[u64::from(u32::MAX) + 1],
                            &mut memory,
                            13,
                            id as u32,
                        )
                        .unwrap_err();
                    assert_eq!(
                        error.kind(),
                        ::polyasm_runtime::ErrorKind::InvalidArgument
                    );
                }
                CoreAbi::finalize_work(&mut abi, false).unwrap();
                CoreResult::Ok(())
            })
            .unwrap();
    }

    #[test]
    fn work_owned_recv_preserves_pending_memory_until_child_completion() {
        let mut edma = EDMABuilder::try_default().unwrap();
        edma.edma_kind = EDMAKind::Blocking;
        let runtime = RuntimeBuilder { edma };

        runtime
            .try_block_on(async {
                let (source, mut peer) = UnixStream::pair().unwrap();
                // SAFETY: this provider and its memory remain owned by this
                // runtime work until explicit finalization below.
                let abi = unsafe { LinkedWorkCoreAbi::new_blocking_for_work() };
                let mut host = CorePortableHost::with_abi(abi).unwrap();
                let mut memory = TestMemory([0; 128]);

                memory.reset_typed_return::<u64>();
                let work_id = PortableHost::call(
                    &mut host,
                    Id::SocketRecvRaw,
                    &[
                        RET_OFFSET as u64,
                        u64::from(source.as_raw_fd() as u32),
                        DST_OFFSET as u64,
                        1,
                        0,
                    ],
                    &mut memory,
                    10,
                    1,
                )
                .unwrap();
                assert_ne!(work_id, 0);
                assert!(!memory.typed_return::<u64>().is_ready());
                assert_eq!(host.abi().children().len(), 1);

                peer.write_all(b"x").unwrap();
                let child = host.abi().children()[0];
                child.busy_join().await;
                assert_eq!(
                    unsafe { memory.typed_return::<u64>().take() }.unwrap(),
                    1
                );
                assert_eq!(memory.0[DST_OFFSET], b'x');

                CoreAbi::finalize_work(host.abi_mut(), false).unwrap();
                assert!(host.abi().children().is_empty());
                CoreResult::Ok(())
            })
            .unwrap();
    }

    #[test]
    fn work_owned_recv_aborts_and_drains_before_guest_memory_is_released() {
        let mut edma = EDMABuilder::try_default().unwrap();
        edma.edma_kind = EDMAKind::Blocking;
        let runtime = RuntimeBuilder { edma };

        runtime
            .try_block_on(async {
                let (source, _peer) = UnixStream::pair().unwrap();
                // SAFETY: this provider and its memory remain owned by this
                // runtime work until explicit finalization below.
                let abi = unsafe { LinkedWorkCoreAbi::new_blocking_for_work() };
                let mut host = CorePortableHost::with_abi(abi).unwrap();
                let mut memory = TestMemory([0; 128]);

                memory.reset_typed_return::<u64>();
                let work_id = PortableHost::call(
                    &mut host,
                    Id::SocketRecvRaw,
                    &[
                        RET_OFFSET as u64,
                        u64::from(source.as_raw_fd() as u32),
                        DST_OFFSET as u64,
                        1,
                        0,
                    ],
                    &mut memory,
                    10,
                    2,
                )
                .unwrap();
                assert_ne!(work_id, 0);
                assert!((work_id as u32 as i32) < 0);
                assert!(!memory.typed_return::<u64>().is_ready());

                CoreAbi::finalize_work(host.abi_mut(), true).unwrap();
                assert!(host.abi().children().is_empty());
                CoreResult::Ok(())
            })
            .unwrap();
    }

    #[test]
    fn work_provider_clone_owns_a_fresh_independent_child_set() {
        let mut edma = EDMABuilder::try_default().unwrap();
        edma.edma_kind = EDMAKind::Blocking;
        let runtime = RuntimeBuilder { edma };

        runtime
            .try_block_on(async {
                let (source, _peer) = UnixStream::pair().unwrap();
                let (cloned_source, _cloned_peer) = UnixStream::pair().unwrap();
                // SAFETY: each provider below remains paired with its own
                // fixed memory until its exclusive child has been finalized.
                let mut abi =
                    unsafe { LinkedWorkCoreAbi::new_blocking_for_work() };
                let mut memory = TestMemory([0; 128]);
                memory.reset_typed_return::<u64>();
                CoreAbi::call(
                    &mut abi,
                    Id::SocketRecvRaw,
                    &[
                        RET_OFFSET as u64,
                        u64::from(source.as_raw_fd() as u32),
                        DST_OFFSET as u64,
                        1,
                        0,
                    ],
                    &mut memory,
                    10,
                    3,
                )
                .unwrap();
                let mut child = abi.children()[0];

                let mut cloned = abi.clone();
                assert_eq!(abi.children().len(), 1);
                assert!(cloned.children().is_empty());
                let mut cloned_memory = TestMemory([0; 128]);
                cloned_memory.reset_typed_return::<u64>();
                CoreAbi::call(
                    &mut cloned,
                    Id::SocketRecvRaw,
                    &[
                        RET_OFFSET as u64,
                        u64::from(cloned_source.as_raw_fd() as u32),
                        DST_OFFSET as u64,
                        1,
                        0,
                    ],
                    &mut cloned_memory,
                    10,
                    4,
                )
                .unwrap();
                let mut cloned_child = cloned.children()[0];

                assert_eq!(
                    ::wasm_direct_core::future::poll_once(Pin::new(
                        &mut cloned_child,
                    )),
                    Poll::Pending
                );
                assert_eq!(
                    ::wasm_direct_core::future::poll_once(Pin::new(&mut child)),
                    Poll::Pending
                );

                CoreAbi::finalize_work(&mut cloned, true).unwrap();
                assert!(cloned.children().is_empty());
                assert_eq!(abi.children(), [child]);
                assert_eq!(
                    ::wasm_direct_core::future::poll_once(Pin::new(&mut child)),
                    Poll::Pending
                );

                CoreAbi::finalize_work(&mut abi, true).unwrap();
                assert!(abi.children().is_empty());
                CoreResult::Ok(())
            })
            .unwrap();
    }

    #[test]
    fn polyasm_work_owns_async_child_through_ready_and_cancelled_lifecycles() {
        let mut edma = EDMABuilder::try_default().unwrap();
        edma.edma_kind = EDMAKind::Blocking;
        let runtime = RuntimeBuilder { edma };

        runtime
            .try_block_on(async {
                let (source, mut peer) = UnixStream::pair().unwrap();
                let events = Rc::new(RefCell::new(Vec::new()));
                // SAFETY: the provider is moved into one PolyASM work, and
                // that work is dropped before this runtime future completes.
                let inner =
                    unsafe { LinkedWorkCoreAbi::new_blocking_for_work() };
                let host = CorePortableHost::with_abi(LifecycleCoreAbi {
                    events: events.clone(),
                    inner,
                })
                .unwrap();
                let module = PolyasmWorkModule::decode(&async_recv_artifact(
                    source.as_raw_fd(),
                ))
                .unwrap()
                .with_host(host)
                .unwrap();
                let template = module.get(WORK_ID).unwrap();
                let mut work = template.instantiate().unwrap();

                events.borrow_mut().clear();
                assert_eq!(work.start(), GuestPoll::Pending);
                assert!(events.borrow().is_empty());
                assert_eq!(work.host_mut().abi().inner.children().len(), 1);
                let child = work.host_mut().abi().inner.children()[0];

                peer.write_all(b"x").unwrap();
                child.busy_join().await;
                let params = GuestWorkHandle::params(&mut work).cast::<u8>();
                // SAFETY: the artifact declares a 128-byte future prefix,
                // and the work still owns the complete fixed allocation.
                let state = unsafe { params.sub(128) };
                let child_ret =
                    unsafe { state.cast::<Return<u64>>().as_ref_unchecked() };
                assert_eq!(unsafe { child_ret.take() }.unwrap(), 1);
                assert_eq!(unsafe { state.add(64).read() }, b'x');

                assert_eq!(work.poll(), GuestPoll::Ready);
                drop(work);
                assert_eq!(
                    *events.borrow(),
                    [HOST_FINALIZE_EVENT, GUEST_DEALLOC_EVENT]
                );

                let (source, _peer) = UnixStream::pair().unwrap();
                events.borrow_mut().clear();
                // SAFETY: the provider is moved into one PolyASM work, and
                // that work is dropped before this runtime future completes.
                let inner =
                    unsafe { LinkedWorkCoreAbi::new_blocking_for_work() };
                let host = CorePortableHost::with_abi(LifecycleCoreAbi {
                    events: events.clone(),
                    inner,
                })
                .unwrap();
                let module = PolyasmWorkModule::decode(&async_recv_artifact(
                    source.as_raw_fd(),
                ))
                .unwrap()
                .with_host(host)
                .unwrap();
                let mut work =
                    module.get(WORK_ID).unwrap().instantiate().unwrap();

                assert_eq!(work.start(), GuestPoll::Pending);
                assert_eq!(work.host_mut().abi().inner.children().len(), 1);
                drop(work);
                assert_eq!(
                    *events.borrow(),
                    [
                        GUEST_DROP_EVENT,
                        HOST_FINALIZE_EVENT,
                        GUEST_DEALLOC_EVENT,
                    ]
                );
                CoreResult::Ok(())
            })
            .unwrap();
    }

    #[test]
    fn linked_entries_are_unavailable_outside_a_runtime() {
        let mut memory = TestMemory([0; 128]);
        let mut abi = LinkedCoreAbi::new();

        assert!(!abi.supports(Id::ClockFillRandomRaw));
        let error = CoreAbi::call(
            &mut abi,
            Id::ClockFillRandomRaw,
            &[RET_OFFSET as u64, u64::from(u32::MAX), 0],
            &mut memory,
            9,
            1,
        )
        .unwrap_err();
        assert_eq!(
            error.kind(),
            ::polyasm_runtime::ErrorKind::UnsupportedSyscall
        );

        let mut host = CorePortableHost::with_abi(abi).unwrap();

        assert!(!host.supports(Id::ClockFillRandomRaw));
        let error = PortableHost::call(
            &mut host,
            Id::ClockFillRandomRaw,
            &[RET_OFFSET as u64, u64::from(u32::MAX), 0],
            &mut memory,
            9,
            2,
        )
        .unwrap_err();
        assert_eq!(
            error.kind(),
            ::polyasm_runtime::ErrorKind::UnsupportedSyscall
        );
    }

    #[test]
    fn guest_memory_scope_rejects_nesting_and_recovers_after_unwind() {
        let mut memory = [0_u8; 32];
        let layout = GuestLayout::from(Layout::new::<[u8; 32]>());

        unsafe {
            CURRENT_GUEST
                .with_memory(memory.as_mut_ptr(), layout, || {
                    let error = CURRENT_GUEST
                        .with_memory(memory.as_mut_ptr(), layout, || ())
                        .unwrap_err();
                    assert_eq!(error.kind(), &CoreErrorKind::AlreadyExists);
                })
                .unwrap();
        }

        let unwind = catch_unwind(AssertUnwindSafe(|| unsafe {
            let _ =
                CURRENT_GUEST.with_memory(memory.as_mut_ptr(), layout, || {
                    panic!("scope probe")
                });
        }));
        assert!(unwind.is_err());

        unsafe {
            CURRENT_GUEST
                .with_memory(memory.as_mut_ptr(), layout, || ())
                .unwrap();
        }
    }

    #[test]
    fn exclusive_guest_memory_scope_rejects_reserved_and_nested_aliases() {
        let mut memory = [0_u8; 64];
        let layout = GuestLayout::from(Layout::new::<[u8; 64]>());

        unsafe {
            CURRENT_GUEST
                .with_exclusive_escaping_memory(
                    memory.as_mut_ptr(),
                    layout,
                    8,
                    8,
                    || {
                        assert_eq!(
                            CURRENT_GUEST
                                .map_slice::<u8, u64>(24, 8)
                                .unwrap()
                                .len(),
                            8
                        );
                        for (offset, len) in [(8, 1), (28, 2), (24, 8)] {
                            let error = CURRENT_GUEST
                                .map_slice::<u8, u64>(offset, len)
                                .unwrap_err();
                            assert_eq!(
                                error.kind(),
                                &CoreErrorKind::InvalidInput
                            );
                        }
                        assert_eq!(
                            CURRENT_GUEST
                                .map_slice::<u8, u64>(40, 8)
                                .unwrap()
                                .len(),
                            8
                        );
                    },
                )
                .unwrap();
        }
    }

    #[repr(align(8))]
    struct TestMemory<const N: usize>([u8; N]);

    impl<const N: usize> TestMemory<N> {
        fn reset_return(&mut self) {
            unsafe {
                self.0
                    .as_mut_ptr()
                    .add(RET_OFFSET)
                    .cast::<Return<()>>()
                    .write(Return::uninit())
            }
        }

        fn ret(&self) -> &Return<()> {
            self.typed_return()
        }

        fn reset_typed_return<T>(&mut self) {
            unsafe {
                self.0
                    .as_mut_ptr()
                    .add(RET_OFFSET)
                    .cast::<Return<T>>()
                    .write(Return::uninit())
            }
        }

        fn typed_return<T>(&self) -> &Return<T> {
            unsafe {
                self.0
                    .as_ptr()
                    .add(RET_OFFSET)
                    .cast::<Return<T>>()
                    .as_ref_unchecked()
            }
        }

        fn write_c_path(&mut self, path: &str) -> u64 {
            let bytes = path.as_bytes();
            let end = LARGE_PATH_OFFSET + bytes.len();
            self.0[LARGE_PATH_OFFSET..end].copy_from_slice(bytes);
            self.0[end] = 0;
            u64::try_from(bytes.len() + 1).unwrap()
        }
    }

    impl<const N: usize> PortableGuestMemory for TestMemory<N> {
        #[inline]
        fn linear_base_ptr(&self) -> *const u8 {
            self.0.as_ptr()
        }

        #[inline]
        fn linear_base_mut_ptr(&mut self) -> *mut u8 {
            self.0.as_mut_ptr()
        }

        #[inline]
        fn len(&self) -> usize {
            self.0.len()
        }

        fn read(
            &self,
            address: u64,
            len: usize,
            function: u32,
            pc: u32,
        ) -> ::polyasm_runtime::Result<&[u8]> {
            let range = range(address, len, function, pc)?;
            self.0.get(range).ok_or_else(|| {
                failure(
                    ::polyasm_runtime::ErrorKind::MemoryOutOfBounds,
                    function,
                    pc,
                )
            })
        }

        fn write(
            &mut self,
            address: u64,
            len: usize,
            function: u32,
            pc: u32,
        ) -> ::polyasm_runtime::Result<&mut [u8]> {
            let range = range(address, len, function, pc)?;
            self.0.get_mut(range).ok_or_else(|| {
                failure(
                    ::polyasm_runtime::ErrorKind::MemoryOutOfBounds,
                    function,
                    pc,
                )
            })
        }
    }

    fn range(
        address: u64,
        len: usize,
        function: u32,
        pc: u32,
    ) -> ::polyasm_runtime::Result<::core::ops::Range<usize>> {
        let start = usize::try_from(address).map_err(|_| {
            failure(
                ::polyasm_runtime::ErrorKind::MemoryOutOfBounds,
                function,
                pc,
            )
        })?;
        let end = start.checked_add(len).ok_or_else(|| {
            failure(
                ::polyasm_runtime::ErrorKind::MemoryOutOfBounds,
                function,
                pc,
            )
        })?;
        Ok(start..end)
    }
}
