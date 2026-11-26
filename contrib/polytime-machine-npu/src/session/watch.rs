//! The write watch of the session over linear memory, the page-walk watch of
//! the official runtime: a userfaultfd registers the pages of linear memory
//! for the asynchronous write protection of the Linux kernel, so a write to a
//! protected page lifts its protection with zero faults delivered, and the
//! scan of the page map node answers the pages written since their last scan
//! and protects them again.

use ::alloc::{vec, vec::Vec};
use ::core::ffi::{c_int, c_ulong, c_void};
use ::std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use ::polytime_core::Result;
use ::wasm_direct_core::error::{Error, bail};

use crate::consts::{
    MADV_COLLAPSE, O_CLOEXEC, O_RDONLY, PAGE_IS_WRITTEN, PAGEMAP, PAGEMAP_SCAN,
    PM_SCAN_CHECK_WPASYNC, PM_SCAN_WP_MATCHING, SC_PAGESIZE, SYS_USERFAULTFD,
    UFFD_API, UFFD_FEATURE_WP_ASYNC, UFFD_FEATURE_WP_HUGETLBFS_SHMEM,
    UFFD_USER_MODE_ONLY, UFFDIO_API, UFFDIO_REGISTER, UFFDIO_REGISTER_MODE_WP,
    WATCH_RUNS,
};

/// The watch of the pages of one linear memory: the userfaultfd that holds
/// their registration, the page map node of the process, the node address
/// and the bytes of the memory, and the page size of the host.
pub(super) struct Watch {
    _faults: OwnedFd,
    pagemap: OwnedFd,
    memory: (u64, u64),
    page: u64,
}

impl Watch {
    /// Opens the watch over the pages of `memory`: a userfaultfd with the
    /// asynchronous write protection, the pages of `memory` gathered into
    /// transparent huge pages and registered for it, and the page map node of
    /// the process.
    pub(super) fn open(memory: &[u8]) -> Result<Self> {
        // SAFETY: the call takes a name and answers a value.
        let page = unsafe { ::libc::sysconf(SC_PAGESIZE) };
        let Ok(page) = u64::try_from(page) else {
            bail!(Unsupported, "the host answers zero page sizes")
        };
        let flags = O_CLOEXEC | UFFD_USER_MODE_ONLY;
        // SAFETY: the system call takes its flags alone.
        let fd = unsafe { ::libc::syscall(SYS_USERFAULTFD, flags) };
        if fd < 0 {
            return Err(Error::last_os_error());
        }
        // SAFETY: the call above answers a fresh descriptor the watch owns.
        let faults = unsafe { OwnedFd::from_raw_fd(fd as c_int) };
        let features = UFFD_FEATURE_WP_ASYNC | UFFD_FEATURE_WP_HUGETLBFS_SHMEM;
        let mut api = [UFFD_API, features, 0];
        self::control(&faults, UFFDIO_API, api.as_mut_ptr().cast())?;
        let at = memory.as_ptr() as u64;
        let (start, end) = (at / page * page, at + memory.len() as u64);
        let span = end.next_multiple_of(page) - start;
        // the pages of linear memory gather into transparent huge pages ahead
        // of the registration, so a scan walks one entry a huge page the node
        // leaves unwritten, the rows of the weights among them
        let pages =
            ::core::ptr::with_exposed_provenance_mut::<c_void>(start as usize);
        // SAFETY: the span lies inside the mapping of `memory`, and the
        // collapse keeps every byte of it in place.
        if unsafe { ::libc::madvise(pages, span as usize, MADV_COLLAPSE) } != 0
        {
            ::wasm_direct_core::tracing::warn!(
                error = %Error::last_os_error(),
                "the pages of linear memory keep the base page size",
            );
        }
        let mut register = [start, span, UFFDIO_REGISTER_MODE_WP, 0];
        self::control(&faults, UFFDIO_REGISTER, register.as_mut_ptr().cast())?;
        // SAFETY: the path ends in a zero byte and lives across the call.
        let fd =
            unsafe { ::libc::open(PAGEMAP.as_ptr(), O_RDONLY | O_CLOEXEC) };
        if fd < 0 {
            return Err(Error::last_os_error());
        }
        // SAFETY: the call above answers a fresh descriptor the watch owns.
        let pagemap = unsafe { OwnedFd::from_raw_fd(fd) };
        Ok(Self {
            _faults: faults,
            pagemap,
            memory: (at, memory.len() as u64),
            page,
        })
    }

    /// Answers whether the watch holds the pages of `memory`.
    pub(super) fn covers(&self, memory: &[u8]) -> bool {
        self.memory == (memory.as_ptr() as u64, memory.len() as u64)
    }

    /// Answers whether `memory` grows the memory of the watch in place: the
    /// same first byte and more bytes.
    pub(super) fn grows(&self, memory: &[u8]) -> bool {
        let (at, bytes) = self.memory;
        memory.as_ptr() as u64 == at && memory.len() as u64 > bytes
    }

    /// Registers the pages `memory` holds past the pages of the watch, the
    /// memory of the watch grown in place: the pages before keep their
    /// protection and their scans, and the new pages answer written at
    /// their first scan.
    pub(super) fn grow(&mut self, memory: &[u8]) -> Result<()> {
        let (at, bytes) = self.memory;
        let start = (at + bytes).next_multiple_of(self.page);
        let end = (at + memory.len() as u64).next_multiple_of(self.page);
        if end > start {
            let mut register = [start, end - start, UFFDIO_REGISTER_MODE_WP, 0];
            let data = register.as_mut_ptr().cast();
            self::control(&self._faults, UFFDIO_REGISTER, data)?;
        }
        self.memory.1 = memory.len() as u64;
        Ok(())
    }

    /// Answers the spans of linear memory, each its first and its end byte,
    /// on the pages written since their last scan among the pages of the
    /// spans `spans` (each its first byte and its bytes), and protects those
    /// pages again. Each page scans once a call: the spans merge in whole
    /// pages first.
    pub(super) fn written(
        &self,
        spans: impl Iterator<Item = (u64, u64)>,
    ) -> Result<Vec<(u64, u64)>> {
        let (base, bytes) = self.memory;
        let page = self.page;
        let mut pages: Vec<(u64, u64)> = spans
            .filter(|&(_, length)| length > 0)
            .map(|(at, length)| {
                let end = (at + length).min(bytes);
                let start = (base + at) / page * page;
                (start, (base + end).next_multiple_of(page))
            })
            .collect();
        pages.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(pages.len());
        for (start, end) in pages {
            match merged.last_mut() {
                Some(last) if start <= last.1 => last.1 = last.1.max(end),
                _ => merged.push((start, end)),
            }
        }
        let mut runs = vec![[0_u64; 3]; WATCH_RUNS];
        let mut written = Vec::new();
        for (start, end) in merged {
            let mut from = start;
            while from < end {
                let mut scan = [0_u64; 12];
                scan[0] = size_of_val(&scan) as u64;
                scan[1] = PM_SCAN_WP_MATCHING | PM_SCAN_CHECK_WPASYNC;
                (scan[2], scan[3]) = (from, end);
                (scan[5], scan[6]) =
                    (runs.as_mut_ptr() as u64, WATCH_RUNS as u64);
                (scan[9], scan[11]) = (PAGE_IS_WRITTEN, PAGE_IS_WRITTEN);
                let data = scan.as_mut_ptr().cast();
                let count = self::control(&self.pagemap, PAGEMAP_SCAN, data)?;
                let found = runs.iter().take(count as usize);
                written.extend(found.map(|&[first, last, _]| {
                    let first = first.max(base) - base;
                    (first, (last - base).min(bytes))
                }));
                if scan[4] <= from {
                    bail!(Interrupted, "the page map scan stops at {from:#x}")
                }
                from = scan[4];
            }
        }
        Ok(written)
    }
}

/// Sends the control request `request` with `data` to the node `fd` and
/// answers its result.
fn control(fd: &OwnedFd, request: c_ulong, data: *mut c_void) -> Result<c_int> {
    // SAFETY: `data` spans the argument structure the request names and
    // lives across the call.
    let result = unsafe { ::libc::ioctl(fd.as_raw_fd(), request, data) };
    if result < 0 {
        return Err(Error::last_os_error());
    }
    Ok(result)
}
