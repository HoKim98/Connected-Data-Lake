extern crate std;

use core::{fmt, marker::PhantomData, mem, ptr};
use std::{
    fs,
    io::{Read, Seek, SeekFrom},
    os::{
        fd::{AsRawFd, IntoRawFd, RawFd},
        raw::c_void,
        unix::fs::OpenOptionsExt,
    },
};

use bitflags::bitflags;

use crate::{
    buf::{Buf, BufMut},
    builtins, consts,
    error::{Error, bail},
    fd,
    page::{PAGE_EXP, PAGE_SIZE},
    path::PathBuf,
    primitive::{ShortPrimitive, U64Primitive},
    result::Result,
};

bitflags! {
    #[derive(Copy, Clone, Debug)]
    struct MmapFlags: i32 {
        /// Whether to create a mmap without fd.
        ///
        /// NOTE: `MAP_ANONYMOUS` flag will wipes the whole bytes with `0`.
        /// `Uninitialized` flag can disable this behavior, but it may
        /// causes the critical security flaw. It is only useful for the
        /// mission-critical provisioned devices such as embedded devices.
        const Anonymous = consts::MAP_ANONYMOUS;

        /// Whether to pin the virtual memory address.
        const Fixed = consts::MAP_FIXED;

        /// Like `Fixed`, but FAIL (EEXIST) instead of silently clobbering an
        /// existing mapping at the requested address.
        #[cfg(not(target_os = "macos"))]
        const FixedNoreplace = consts::MAP_FIXED_NOREPLACE;

        /// Whether to lock the memory region to prevent page-swap.
        #[cfg(not(target_os = "macos"))]
        const Lock = consts::MAP_LOCKED;

        /// Whether to populate (prefault) page tables for a mapping.
        #[cfg(not(target_os = "macos"))]
        const Populate = consts::MAP_POPULATE;

        /// Whether to protect the process memory boundary.
        const Private = consts::MAP_PRIVATE;

        /// Whether to share the memory pool across the processes.
        const Shared = consts::MAP_SHARED;

        // /// Whether to create anonymous pages without clearing.
        // ///
        // /// NOTE: `MAP_ANONYMOUS` flag will wipes the whole bytes with `0`.
        // /// `Uninitialized` flag can disable this behavior, but it may
        // /// causes the critical security flaw. It is only useful for the
        // /// mission-critical provisioned devices such as embedded devices.
        // const Uninitialized = Self::Anonymous.bits() | ::libc::MAP_UNINITIALIZED;
    }

    #[derive(Copy, Clone, Debug)]
    struct MmapProtocol: i32 {
        /// Whether to grant READ permission.
        const Read = consts::PROT_READ;

        /// Whether to grant WRITE permission.
        const Write = consts::PROT_WRITE;

        const ReadWrite = Self::Read.bits() | Self::Write.bits();
    }
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MmapPaging {
    #[default]
    Default = 0,
    Huge64KB,
    Huge512KB,
    Huge1MB,
    Huge2MB,
    Huge8MB,
    Huge16MB,
    Huge32MB,
    Huge256MB,
    Huge512MB,
    Huge1GB,
    Huge2GB,
    Huge16GB,
    HugeTLB,
}

impl MmapPaging {
    /// Answers the `mmap` flag bits this paging asks the kernel for.
    ///
    /// Each arm names the `::libc` constant its variant carries, so the bits
    /// leave here through the same name they enter by. Reading the
    /// discriminant answers whatever the layout puts there, and keeps
    /// answering it once a variant carries a value the kernel refuses.
    /// Darwin maps base pages, so every paging asks for zero bits there.
    #[inline]
    const fn bits(self) -> i32 {
        cfg_select! {
            target_os = "macos" => 0,
            _ => match self {
                Self::Default => 0,
                Self::Huge64KB => consts::MAP_HUGE_64KB,
                Self::Huge512KB => consts::MAP_HUGE_512KB,
                Self::Huge1MB => consts::MAP_HUGE_1MB,
                Self::Huge2MB => consts::MAP_HUGE_2MB,
                Self::Huge8MB => consts::MAP_HUGE_8MB,
                Self::Huge16MB => consts::MAP_HUGE_16MB,
                Self::Huge32MB => consts::MAP_HUGE_32MB,
                Self::Huge256MB => consts::MAP_HUGE_256MB,
                Self::Huge512MB => consts::MAP_HUGE_512MB,
                Self::Huge1GB => consts::MAP_HUGE_1GB,
                Self::Huge2GB => consts::MAP_HUGE_2GB,
                Self::Huge16GB => consts::MAP_HUGE_16GB,
                Self::HugeTLB => consts::MAP_HUGETLB,
            },
        }
    }
}

/// Maps the region through Darwin `mmap`, whose `off_t` holds 64 bits.
#[cfg(target_os = "macos")]
#[inline]
unsafe fn mmap64(
    addr: *mut c_void,
    len: usize,
    prot: i32,
    flags: i32,
    fd: RawFd,
    offset: i64,
) -> *mut c_void {
    // SAFETY: the caller hands the parameters `mmap` takes
    unsafe { ::libc::mmap(addr, len, prot, flags, fd, offset) }
}

#[derive(Debug)]
enum MmapFile {
    Fd(fd::RawFd),
    Path(PathBuf),
}

#[derive(Debug)]
pub struct MmapBuilder {
    addr: *mut c_void,
    capacity: usize,
    exact_capacity: bool,
    file: Option<MmapFile>,
    flags: MmapFlags,
    /// Whether Darwin, which names no `MAP_LOCKED`, locks the region.
    #[cfg(target_os = "macos")]
    lock: bool,
    paging: MmapPaging,
    /// Whether Darwin, which names no `MAP_POPULATE`, prefaults the region.
    #[cfg(target_os = "macos")]
    populate: bool,
    prot: MmapProtocol,
    offset: i64,
}

impl MmapBuilder {
    /// Creates a new anonymous [MmapBuilder].
    #[inline]
    const fn anonymous() -> Self {
        Self {
            addr: ptr::null_mut(),
            capacity: 0,
            exact_capacity: false,
            file: None,
            flags: MmapFlags::Anonymous,
            #[cfg(target_os = "macos")]
            lock: false,
            paging: MmapPaging::Default,
            #[cfg(target_os = "macos")]
            populate: false,
            prot: MmapProtocol::ReadWrite,
            offset: 0,
        }
    }

    /// Creates a new [MmapBuilder] with given file path.
    #[inline]
    const fn open(path: PathBuf) -> Self {
        Self {
            addr: ptr::null_mut(),
            capacity: 0,
            exact_capacity: false,
            file: Some(MmapFile::Path(path)),
            flags: MmapFlags::empty(),
            #[cfg(target_os = "macos")]
            lock: false,
            paging: MmapPaging::Default,
            #[cfg(target_os = "macos")]
            populate: false,
            prot: MmapProtocol::ReadWrite,
            offset: 0,
        }
    }

    /// Creates a new [MmapBuilder] with given capacity.
    #[inline]
    const fn with_capacity(capacity: usize) -> Self {
        Self {
            addr: ptr::null_mut(),
            capacity,
            exact_capacity: false,
            file: None,
            flags: MmapFlags::empty(),
            #[cfg(target_os = "macos")]
            lock: false,
            paging: MmapPaging::Default,
            #[cfg(target_os = "macos")]
            populate: false,
            prot: MmapProtocol::ReadWrite,
            offset: 0,
        }
    }

    /// Pins the virtual memory address.
    #[inline]
    pub const fn addr(mut self, addr: *mut c_void) -> Self {
        self.addr = addr;
        self.flags = MmapFlags::from_bits_retain(
            self.flags.bits() | MmapFlags::Fixed.bits(),
        );
        self
    }

    /// Pins the virtual memory address, but FAILS (EEXIST) instead of
    /// clobbering any pre-existing mapping at `addr`
    /// (`MAP_FIXED_NOREPLACE`).
    #[cfg(not(target_os = "macos"))]
    #[inline]
    pub const fn addr_noreplace(mut self, addr: *mut c_void) -> Self {
        self.addr = addr;
        self.flags = MmapFlags::from_bits_retain(
            self.flags.bits() | MmapFlags::FixedNoreplace.bits(),
        );
        self
    }

    /// Sets the memory pool size.
    #[inline]
    pub const fn capacity(mut self, capacity: usize) -> Self {
        self.capacity = capacity;
        self
    }

    /// Maps the requested capacity without rounding up to a power of two.
    /// Device drivers may reject a mapping that extends past a BAR region.
    /// The kernel still rounds the allocation to its page boundary.
    #[inline]
    pub const fn exact_capacity(mut self) -> Self {
        self.exact_capacity = true;
        self
    }

    /// Sets the file [fd::RawFd].
    #[inline]
    pub fn fd(mut self, fd: fd::RawFd) -> Self {
        self.file = Some(MmapFile::Fd(fd));
        self
    }

    /// Sets the file [PathBuf].
    #[inline]
    pub fn file(mut self, path: PathBuf) -> Self {
        self.file = Some(MmapFile::Path(path));
        self
    }

    /// Locks the memory region to prevent page-swap.
    #[inline]
    pub const fn lock(mut self) -> Self {
        cfg_select! {
            target_os = "macos" => {
                self.lock = true;
            }
            _ => {
                self.flags = MmapFlags::from_bits_retain(
                    self.flags.bits() | MmapFlags::Lock.bits(),
                );
            }
        }
        self
    }

    /// Sets the offset.
    #[inline]
    pub const fn offset(mut self, offset: i64) -> Self {
        self.offset = offset;
        self
    }

    /// Sets the [MmapPaging].
    #[inline]
    pub const fn page(mut self, mode: MmapPaging) -> Self {
        self.paging = mode;
        self
    }

    /// Populates (prefault) page tables for a mapping.
    #[inline]
    pub const fn populate(mut self) -> Self {
        cfg_select! {
            target_os = "macos" => {
                self.populate = true;
            }
            _ => {
                self.flags = MmapFlags::from_bits_retain(
                    self.flags.bits() | MmapFlags::Populate.bits(),
                );
            }
        }
        self
    }

    /// Protects the process memory boundary.
    #[inline]
    pub const fn private(mut self) -> Self {
        self.flags = MmapFlags::from_bits_retain(
            self.flags.bits() & !MmapFlags::Shared.bits()
                | MmapFlags::Anonymous.bits()
                | MmapFlags::Private.bits(),
        );
        self
    }

    /// Does not grant WRITE permission.
    #[inline]
    pub const fn read_only(mut self) -> Self {
        self.prot = MmapProtocol::from_bits_retain(
            self.prot.bits() & !MmapProtocol::Write.bits()
                | MmapProtocol::Read.bits(),
        );
        self
    }

    /// Shares the memory pool across the processes.
    #[inline]
    pub const fn shared(mut self) -> Self {
        self.flags = MmapFlags::from_bits_retain(
            self.flags.bits() & !MmapFlags::Private.bits()
                | MmapFlags::Shared.bits(),
        );
        self
    }

    /// Does not grant READ permission.
    #[inline]
    pub const fn write_only(mut self) -> Self {
        self.prot = MmapProtocol::from_bits_retain(
            self.prot.bits() & !MmapProtocol::Read.bits()
                | MmapProtocol::Write.bits(),
        );
        self
    }

    /// Creates a new [Mmap].
    #[inline]
    pub fn build(self) -> Result<Mmap> {
        let Self {
            addr,
            mut capacity,
            exact_capacity,
            file,
            flags,
            #[cfg(target_os = "macos")]
            lock,
            paging,
            #[cfg(target_os = "macos")]
            populate,
            prot,
            offset,
        } = self;
        let lock = cfg_select! {
            target_os = "macos" => lock,
            _ => flags.contains(MmapFlags::Lock),
        };

        // Open the file
        let (fd, path) = match file {
            None => (None, None),
            Some(MmapFile::Fd(fd)) => (Some(fd), None),
            Some(MmapFile::Path(path)) => {
                {
                    let mut options = fs::OpenOptions::new();

                    if lock {
                        // Mutual-exclusive
                        if !prot.contains(MmapProtocol::Write) {
                            bail!(
                                InvalidInput,
                                "Locked mmap should be writable"
                            )
                        }
                        options.create_new(true).custom_flags(consts::O_SYNC);
                    } else if prot.contains(MmapProtocol::Write) {
                        options.create(true);
                    }

                    let file = options
                        .read(prot.contains(MmapProtocol::Read))
                        .write(prot.contains(MmapProtocol::Write))
                        .open(path.to_std())?;

                    // Use the whole file if possible
                    if capacity == 0 {
                        capacity = (file.metadata()?.len()).to_usize();
                    }

                    let fd = file.into_raw_fd();
                    (Some(fd), Some(path))
                }
            }
        };

        // Apply the paging
        let page_size = match paging {
            MmapPaging::Default => PAGE_SIZE,
            MmapPaging::Huge64KB => 0x10000,
            MmapPaging::Huge512KB => 0x80000,
            MmapPaging::Huge1MB => 0x100000,
            MmapPaging::Huge2MB => 0x200000,
            MmapPaging::Huge8MB => 0x800000,
            MmapPaging::Huge16MB => 0x1000000,
            MmapPaging::Huge32MB => 0x2000000,
            MmapPaging::Huge256MB => 0x10000000,
            MmapPaging::Huge512MB => 0x20000000,
            MmapPaging::Huge1GB => 0x40000000,
            MmapPaging::Huge2GB => 0x80000000,
            MmapPaging::Huge16GB => 0x400000000,
            MmapPaging::HugeTLB => 0x200000,
        };

        // Validate the length
        if capacity == 0 {
            bail!(InvalidInput, "Mmap capacity should be positive")
        }
        let mut len = if exact_capacity {
            capacity
        } else {
            capacity.next_power_of_two().max(page_size)
        };

        // Validate the flags
        if flags.contains(MmapFlags::Anonymous) && offset != 0 {
            bail!(InvalidInput, "Anonymous mmap should start with zero")
        }
        if flags.contains(MmapFlags::Shared) && fd.is_none() {
            bail!(InvalidInput, "Shared mmap should be bound into a file")
        }

        // Use the raw fd
        let fd = fd.map(|fd| fd.as_raw_fd()).unwrap_or(-1);

        // SAFETY: Valid `[u8; len]`
        let mut ptr = unsafe {
            let paging = paging.bits();
            let prot = prot.bits();
            let flags = flags.bits() | paging;
            cfg_select! {
                target_os = "macos" => {
                    self::mmap64(addr, len, prot, flags, fd, offset)
                }
                _ => ::libc::mmap64(addr, len, prot, flags, fd, offset),
            }
        };

        if ptr == consts::MAP_FAILED && paging != MmapPaging::Default {
            len = if exact_capacity {
                capacity
            } else {
                capacity.next_power_of_two().max(PAGE_SIZE)
            };
            ptr = unsafe {
                let prot = prot.bits();
                let flags = flags.bits();
                cfg_select! {
                    target_os = "macos" => {
                        self::mmap64(addr, len, prot, flags, fd, offset)
                    }
                    _ => ::libc::mmap64(addr, len, prot, flags, fd, offset),
                }
            };
        }
        if ptr == consts::MAP_FAILED {
            return Err(Error::last_os_error());
        }

        // From the step after this onwards, if an error occurs,
        // the memory space must be freed.
        let unmap = || {
            // SAFETY: Valid address and length
            unsafe { ::libc::munmap(ptr, len) };
        };

        // Populate
        #[cfg(target_os = "macos")]
        if populate {
            let advice = consts::MADV_WILLNEED;
            // SAFETY: Valid address and length
            let ret = unsafe { ::libc::madvise(ptr, len, advice) };
            if ret != 0 {
                let error = Error::last_os_error();
                crate::tracing::warn!("failed to prefault a mmap: {error}");
            }
        }

        // Lock
        if lock {
            // SAFETY: Valid address and length
            let addr = ptr;
            let ret = unsafe { ::libc::mlock(addr, len) };
            if ret != 0 {
                unmap();
                return Err(Error::last_os_error());
            }

            // Lock the file
            if fd != -1 {
                // SAFETY: Valid address and length
                let fd = fd.as_raw_fd();
                let operation = consts::LOCK_EX | consts::LOCK_NB;
                let future = builtins::fs::flock(fd, operation);
                crate::future::block_on(future)?
            }
        }

        let phys = if fd != -1 && lock && flags.contains(MmapFlags::Shared) {
            const ALIGNMENT_WORD: usize = mem::size_of::<usize>();
            const ALIGNMENT_WORD_EXP: usize =
                ALIGNMENT_WORD.lowest_one().unwrap().to_usize();

            const ALIGNMENT: usize = PAGE_EXP - ALIGNMENT_WORD_EXP;
            const MASK: usize = 0x007F_FFFF_FFFF_FFFF;

            let mut file = fs::OpenOptions::new()
                .read(true)
                .open("/proc/self/pagemap")?;

            let addr = ptr.expose_provenance();
            file.seek(SeekFrom::Start((addr >> ALIGNMENT).to_u64()))?;

            let mut bytes = [0; ALIGNMENT_WORD];
            file.read_exact(&mut bytes)?;

            let phys = usize::from_ne_bytes(bytes);
            let phys = (phys & MASK) * PAGE_SIZE + addr % PAGE_SIZE;
            crate::mem::PhyAddr::new(ptr::with_exposed_provenance_mut(phys))
        } else {
            crate::mem::PhyAddr::null()
        };

        Ok(Mmap {
            allocated: len,
            capacity,
            fd,
            flags,
            #[cfg(target_os = "macos")]
            lock,
            path,
            phys,
            ptr: ptr.cast(),
        })
    }
}

pub struct Mmap {
    allocated: usize,
    capacity: usize,
    fd: RawFd,
    flags: MmapFlags,
    /// Whether Darwin, which names no `MAP_LOCKED`, locked the region.
    #[cfg(target_os = "macos")]
    lock: bool,
    path: Option<PathBuf>,
    phys: crate::mem::PhyAddr,
    ptr: *mut mem::MaybeUninit<u8>,
}

impl fmt::Debug for Mmap {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Mmap")
            .field("ptr", &self.as_ptr())
            .field("capacity", &self.capacity())
            .finish()
    }
}

impl Mmap {
    /// Creates a new anonymous [MmapBuilder].
    #[inline]
    pub const fn anonymous() -> MmapBuilder {
        MmapBuilder::anonymous()
    }

    /// Creates a new [MmapBuilder] with given file path.
    #[inline]
    pub const fn open(path: PathBuf) -> MmapBuilder {
        MmapBuilder::open(path)
    }

    /// Creates a new [MmapBuilder] with given size.
    #[inline]
    pub const fn with_capacity(capacity: usize) -> MmapBuilder {
        MmapBuilder::with_capacity(capacity)
    }
}

const impl Buf for Mmap {
    type Item = mem::MaybeUninit<u8>;

    #[inline]
    fn as_ptr(&self) -> *const Self::Item {
        self.ptr.cast_const().cast()
    }

    #[inline]
    fn len(&self) -> usize {
        self.capacity()
    }
}

const impl BufMut for Mmap {
    #[inline]
    fn as_mut_ptr(&mut self) -> *mut Self::Item {
        self.ptr
    }
}

impl Mmap {
    /// Returns the total capacity.
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Returns the physical memory address.
    #[inline]
    pub fn phy_addr(&self) -> crate::mem::PhyAddr {
        self.phys
    }
}

impl Drop for Mmap {
    fn drop(&mut self) {
        let &mut Self {
            allocated: len,
            capacity: _,
            fd,
            #[cfg_attr(target_os = "macos", allow(unused_variables))]
            flags,
            #[cfg(target_os = "macos")]
            lock,
            ref path,
            phys: _,
            ptr,
        } = self;
        let lock = cfg_select! {
            target_os = "macos" => lock,
            _ => flags.contains(MmapFlags::Lock),
        };

        // Unlock
        if lock {
            // Unlock the file
            if fd != -1 {
                // SAFETY: Valid address and length
                let operation = consts::LOCK_UN;
                let ret = unsafe { ::libc::flock(fd, operation) };
                if ret != 0 {
                    let error = Error::last_os_error();
                    panic!("Failed to unlock a mmap: {error}")
                }
            }

            // SAFETY: Valid address and length
            let addr = ptr.cast();
            let ret = unsafe { ::libc::munlock(addr, len) };
            if ret != 0 {
                let error = Error::last_os_error();
                panic!("Failed to unlock a mmap: {error}")
            }
        }

        // File-backed mappings outlive their file descriptors, so closing a
        // file does not release its mapping. Borrowed-fd mappings need this
        // too. SAFETY: this is the address and length returned by
        // mmap64 above.
        let ret = unsafe { ::libc::munmap(ptr.cast(), len) };
        if ret < 0 {
            let error = Error::last_os_error();
            panic!("Failed to free a mmap: {error}")
        }
        if fd != -1
            && let Some(path) = path.as_ref()
        {
            // Close the file
            if unsafe { ::libc::close(fd) } != 0 {
                crate::tracing::warn!("failed to close the descriptor {fd}");
            }

            // Remove the file
            if let Err(error) = fs::remove_file(path.to_std()) {
                crate::tracing::warn!(
                    "failed to remove a mapped file: {error}"
                );
            }
        }
    }
}

#[derive(Debug)]
pub struct TypedMmapBuilder<T, U = usize> {
    capacity: PhantomData<U>,
    data: PhantomData<T>,
    inner: MmapBuilder,
}

impl<T, U> TypedMmapBuilder<T, U> {
    /// Creates a new anonymous [TypedMmapBuilder].
    ///
    /// # Panics
    ///
    /// - Panics if the chunk size is bigger than `U::MAX`.
    #[inline]
    const fn anonymous() -> Self
    where
        U: [const] ShortPrimitive,
    {
        let chunk_size = size_of::<T>();
        debug_assert!(chunk_size <= U::MAX.to_usize());

        Self {
            capacity: PhantomData,
            data: PhantomData,
            inner: MmapBuilder::anonymous(),
        }
    }

    /// Creates a new [TypedMmapBuilder] with given file path.
    ///
    /// # Panics
    ///
    /// - Panics if the chunk size is bigger than `U::MAX`.
    #[inline]
    const fn open(path: PathBuf) -> Self
    where
        U: [const] ShortPrimitive,
    {
        let chunk_size = size_of::<T>();
        debug_assert!(chunk_size <= U::MAX.to_usize());

        Self {
            capacity: PhantomData,
            data: PhantomData,
            inner: MmapBuilder::open(path),
        }
    }

    /// Creates a new [TypedMmapBuilder] with given capacity.
    ///
    /// # Panics
    ///
    /// - Panics if the chunk size is bigger than `U::MAX`.
    /// - Panics if the total capacity is bigger than `usize::MAX`.
    #[inline]
    const fn with_capacity(capacity: U) -> Self
    where
        U: [const] ShortPrimitive,
    {
        let chunk_size = size_of::<T>();
        debug_assert!(chunk_size <= U::MAX.to_usize());

        let total_bytes = capacity.to_usize().strict_mul(chunk_size);

        Self {
            capacity: PhantomData,
            data: PhantomData,
            inner: MmapBuilder::with_capacity(total_bytes),
        }
    }

    /// Pins the virtual memory address.
    #[inline]
    pub fn addr(mut self, addr: *mut c_void) -> Self {
        self.inner = self.inner.addr(addr);
        self
    }

    /// Sets the memory pool size.
    ///
    /// # Panics
    ///
    /// Panics if the total capacity is bigger than `usize::MAX`.
    #[inline]
    pub fn capacity(mut self, capacity: U) -> Self
    where
        U: ShortPrimitive,
    {
        let total_bytes = capacity.to_usize().strict_mul(self.chunk_size());

        self.inner = self.inner.capacity(total_bytes);
        self
    }

    /// Returns the chunk size.
    #[inline]
    const fn chunk_size(&self) -> usize {
        size_of::<T>()
    }

    /// Locks the memory region to prevent page-swap.
    #[inline]
    pub fn lock(mut self) -> Self {
        self.inner = self.inner.lock();
        self
    }

    /// Sets the [MmapPaging].
    #[inline]
    pub fn page(mut self, mode: MmapPaging) -> Self {
        self.inner = self.inner.page(mode);
        self
    }

    /// Populates (prefault) page tables for a mapping.
    #[inline]
    pub fn populate(mut self) -> Self {
        self.inner = self.inner.populate();
        self
    }

    /// Protects the process memory boundary.
    #[inline]
    pub fn private(mut self) -> Self {
        self.inner = self.inner.private();
        self
    }

    /// Does not grant WRITE permission.
    #[inline]
    pub fn read_only(mut self) -> Self {
        self.inner = self.inner.read_only();
        self
    }

    /// Shares the memory pool across the processes.
    #[inline]
    pub fn shared(mut self) -> Self {
        self.inner = self.inner.shared();
        self
    }

    /// Does not grant READ permission.
    #[inline]
    pub fn write_only(mut self) -> Self {
        self.inner = self.inner.write_only();
        self
    }

    /// Creates a new [TypedMmap].
    #[inline]
    pub fn build(self) -> Result<TypedMmap<T, U>>
    where
        U: ShortPrimitive,
    {
        let chunk_size = self.chunk_size();
        let Self {
            capacity: _,
            data: _,
            inner,
        } = self;

        // Create a new mmap
        let inner = inner.build()?;

        // Parse the capacity
        let capacity =
            U::from_usize_or_max(inner.capacity().to_usize() / chunk_size);

        Ok(TypedMmap {
            capacity,
            data: PhantomData,
            inner,
        })
    }
}

pub struct TypedMmap<T, U = usize> {
    capacity: U,
    data: PhantomData<T>,
    inner: Mmap,
}

impl<T, U> fmt::Debug for TypedMmap<T, U>
where
    U: ShortPrimitive,
{
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TypedMmap")
            .field("ptr", &self.as_ptr())
            .field("capacity", &self.capacity())
            .field("total_bytes", &self.inner.capacity())
            .finish()
    }
}

impl<T, U> TypedMmap<T, U> {
    /// Creates a new anonymous [TypedMmapBuilder].
    ///
    /// # Panics
    ///
    /// - Panics if the chunk size is bigger than `U::MAX`.
    #[inline]
    pub const fn anonymous() -> TypedMmapBuilder<T, U>
    where
        U: [const] ShortPrimitive,
    {
        TypedMmapBuilder::anonymous()
    }

    /// Creates a new [TypedMmapBuilder] with given file path.
    ///
    /// # Panics
    ///
    /// - Panics if the chunk size is bigger than `U::MAX`.
    #[inline]
    pub const fn open(path: PathBuf) -> TypedMmapBuilder<T, U>
    where
        U: [const] ShortPrimitive,
    {
        TypedMmapBuilder::open(path)
    }

    /// Creates a new [TypedMmapBuilder] with given capacity.
    ///
    /// # Panics
    ///
    /// - Panics if the chunk size is bigger than `U::MAX`.
    /// - Panics if the total capacity is bigger than `usize::MAX`.
    #[inline]
    pub const fn with_capacity(capacity: U) -> TypedMmapBuilder<T, U>
    where
        U: [const] ShortPrimitive,
    {
        TypedMmapBuilder::with_capacity(capacity)
    }

    /// Returns the chunk capacity.
    #[inline]
    pub const fn capacity(&self) -> U
    where
        U: [const] ShortPrimitive,
    {
        self.capacity
    }

    /// Returns the physical memory address.
    #[inline]
    pub fn phy_addr(&self) -> crate::mem::PhyAddr {
        self.inner.phy_addr()
    }
}

const impl<T, U> Buf for TypedMmap<T, U>
where
    U: [const] ShortPrimitive,
{
    type Item = mem::MaybeUninit<T>;

    #[inline]
    fn as_ptr(&self) -> *const Self::Item {
        self.inner.as_ptr().cast()
    }

    #[inline]
    fn len(&self) -> usize {
        self.capacity().to_usize()
    }
}

const impl<T, U> BufMut for TypedMmap<T, U>
where
    U: [const] ShortPrimitive,
{
    #[inline]
    fn as_mut_ptr(&mut self) -> *mut Self::Item {
        self.inner.as_mut_ptr().cast()
    }
}
