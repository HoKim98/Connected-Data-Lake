//! Guest RAM pages retained for direct host/guest sub-ring access.
//!
//! The guest owns a registered io_uring buffer for the entire handoff. The
//! host maps the corresponding backing-file pages in guest virtual order.
//! A control-channel detach acknowledgement ends the host's access before
//! the guest releases its registration. Each arena retains its mapping owner.

use alloc::{collections::BTreeSet, vec::Vec};
use core::{cell::Cell, mem, ptr};
use std::{
    fs::File,
    io,
    os::{fd::AsRawFd, unix::fs::FileExt},
    rc::Rc,
};

use wasm_direct_core::primitive::{U64Primitive, UnsignedPrimitive};

use crate::consts;

use super::Arena;

fn geometry() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "shared RAM page geometry")
}

fn page_size() -> io::Result<usize> {
    let size = unsafe { libc::sysconf(consts::_SC_PAGESIZE) };
    match usize::try_from(size) {
        Ok(size) if size.is_power_of_two() => Ok(size),
        _ => Err(geometry()),
    }
}

pub(super) fn offsets(
    pointer: *const u8,
    bytes: usize,
) -> io::Result<(usize, Vec<u64>)> {
    let page_bytes = page_size()?;
    if pointer.addr() % page_bytes != 0 || bytes == 0 || bytes % page_bytes != 0
    {
        return Err(geometry());
    }
    let pagemap = File::open("/proc/self/pagemap")?;
    let first = pointer.addr().to_u64() / page_bytes.to_u64();
    let mut offsets = Vec::with_capacity(bytes / page_bytes);
    for index in 0..bytes / page_bytes {
        let mut entry = [0; 8];
        let offset = first
            .checked_add(index.to_u64())
            .and_then(|page| page.checked_mul(8))
            .ok_or_else(geometry)?;
        pagemap.read_exact_at(&mut entry, offset)?;
        let entry = u64::from_ne_bytes(entry);
        let frame = entry & ((1_u64 << 55) - 1);
        if entry >> 62 != 2 || frame == 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "present pinned page with visible physical frame required",
            ));
        }
        offsets.push(
            frame
                .checked_mul(page_bytes.to_u64())
                .ok_or_else(geometry)?,
        );
    }
    Ok((page_bytes, offsets))
}

struct Region {
    pointer: *mut u8,
    bytes: usize,
}

impl Region {
    fn reserve(bytes: usize, protection: i32) -> io::Result<Self> {
        if bytes == 0 || bytes > isize::MAX.unsigned_abs() {
            return Err(geometry());
        }
        // SAFETY: The kernel chooses an unused virtual interval owned here.
        let pointer = unsafe {
            libc::mmap(
                ptr::null_mut(),
                bytes,
                protection,
                consts::MAP_SHARED | consts::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if pointer == consts::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let region = Self {
            pointer: pointer.cast(),
            bytes,
        };
        // Keep each registration and its virtual mapping in the same process.
        if unsafe { libc::madvise(pointer, bytes, consts::MADV_DONTFORK) } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(region)
    }
}

impl Drop for Region {
    fn drop(&mut self) {
        // SAFETY: This owner retains the whole interval through all remaps.
        unsafe {
            libc::munmap(self.pointer.cast(), self.bytes);
        }
    }
}

/// Guest allocation with long-term page pins and its guest-physical offsets.
///
/// Place this owner in an `Rc` retained by the arena. The guest must retain
/// that owner until every host peer has detached. Reading physical offsets
/// requires CAP_SYS_ADMIN inside the guest.
pub struct PinnedPages {
    ring: Option<io_uring::IoUring>,
    region: Option<Region>,
    offsets: Vec<u64>,
    page_bytes: usize,
    arena_id: Cell<Option<u64>>,
}

impl PinnedPages {
    pub fn allocate(bytes: usize) -> io::Result<Self> {
        let page_bytes = page_size()?;
        if bytes == 0 || !bytes.is_multiple_of(page_bytes) {
            return Err(geometry());
        }
        let region =
            Region::reserve(bytes, consts::PROT_READ | consts::PROT_WRITE)?;
        // SAFETY: The fresh writable interval has one owner. Populate pages
        // before pinning and obtain their physical offsets after registration.
        unsafe {
            ptr::write_bytes(region.pointer, 0, bytes);
        }
        let ring = io_uring::IoUring::new(1)?;
        let iov = libc::iovec {
            iov_base: region.pointer.cast(),
            iov_len: bytes,
        };
        unsafe {
            ring.submitter().register_buffers(&[iov])?;
        }
        let mut owner = Self {
            ring: Some(ring),
            region: Some(region),
            offsets: Vec::new(),
            page_bytes,
            arena_id: Cell::new(None),
        };
        owner.offsets = offsets(owner.pointer(), bytes)?.1;
        Ok(owner)
    }

    pub fn pointer(&self) -> *mut u8 {
        self.region.as_ref().unwrap().pointer
    }

    pub fn bytes(&self) -> usize {
        self.region.as_ref().unwrap().bytes
    }

    pub fn page_bytes(&self) -> usize {
        self.page_bytes
    }

    pub fn physical_offsets(&self) -> &[u64] {
        &self.offsets
    }

    /// Begin an arena generation in these retained guest pages. Reclaiming a
    /// terminated peer's generation clears all bytes, including allocations
    /// held only by that peer. Identifiers increase across reuse of this owner.
    /// Local arena, queue and frame owners must all have released their `Rc`s.
    ///
    /// # Safety
    /// The supervisor has joined all remote mappings of the preceding arena
    /// and drained every native operation that borrowed its payloads. The
    /// supervisor exclusively owns the complete region during this operation.
    /// Pages shared with unrelated peers belong to a separate arena owner.
    pub unsafe fn format_arena(
        self: &Rc<Self>,
        id: u64,
        capacity: usize,
        reservations: usize,
    ) -> io::Result<Arena> {
        if Rc::strong_count(self) != 1 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        if self.arena_id.get().is_some_and(|previous| id <= previous) {
            return Err(geometry());
        }
        // SAFETY: The supervisor's exclusive region lease covers both the
        // allocator reset and payload clearing before publishing the new id.
        unsafe {
            ptr::write_bytes(self.pointer(), 0, self.bytes());
        }
        let arena = unsafe {
            Arena::format_region(
                id,
                self.pointer().cast(),
                self.bytes(),
                capacity,
                reservations,
                self.clone(),
            )
        }
        .map_err(|_| geometry())?;
        self.arena_id.set(Some(id));
        Ok(arena)
    }
}

impl Drop for PinnedPages {
    fn drop(&mut self) {
        if let Some(ring) = self.ring.take()
            && ring.submitter().unregister_buffers().is_err()
        {
            // Preserve both owners if the kernel still retains a pin.
            mem::forget(ring);
            mem::forget(self.region.take());
        }
    }
}

/// Host view of the guest's page sequence in one virtual interval.
pub struct MappedPages {
    region: Region,
    _file: File,
}

impl MappedPages {
    /// Map guest pages from the VM's shared RAM backing file.
    ///
    /// # Safety
    /// The caller supplies offsets in this backing file, translating guest
    /// physical addresses through the VM's memory layout where necessary.
    /// The guest retains every page pin and allocation through host detach.
    /// The backing file retains its extent. Peers follow exclusive payload
    /// ownership and the arena's atomic metadata protocol. The file and page
    /// list come from the trusted VM owner, which authorizes this RAM access.
    pub unsafe fn attach(
        file: File,
        offsets: &[u64],
        page_bytes: usize,
    ) -> io::Result<Self> {
        if page_bytes != page_size()? || offsets.is_empty() {
            return Err(geometry());
        }
        let bytes =
            offsets.len().checked_mul(page_bytes).ok_or_else(geometry)?;
        let extent = file.metadata()?.len();
        let mut unique = BTreeSet::new();
        for &offset in offsets {
            if offset % page_bytes.to_u64() != 0
                || offset > i64::MAX.unsigned_abs()
                || offset
                    .checked_add(page_bytes.to_u64())
                    .is_none_or(|end| end > extent)
                || !unique.insert(offset)
            {
                return Err(geometry());
            }
        }
        let region = Region::reserve(bytes, consts::PROT_NONE)?;
        for (index, &offset) in offsets.iter().enumerate() {
            // SAFETY: Replace one page of our own reserved interval. Region's
            // destructor also releases partially installed mappings on error.
            let target = unsafe { region.pointer.add(index * page_bytes) };
            let mapped = unsafe {
                libc::mmap(
                    target.cast(),
                    page_bytes,
                    consts::PROT_READ | consts::PROT_WRITE,
                    consts::MAP_SHARED | consts::MAP_FIXED,
                    file.as_raw_fd(),
                    offset.to_signed(),
                )
            };
            if mapped == consts::MAP_FAILED {
                return Err(io::Error::last_os_error());
            }
        }
        // MAP_FIXED creates VMAs with fresh flags; cover every installed page.
        if unsafe {
            libc::madvise(region.pointer.cast(), bytes, consts::MADV_DONTFORK)
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            region,
            _file: file,
        })
    }

    pub fn pointer(&self) -> *mut u8 {
        self.region.pointer
    }

    pub fn bytes(&self) -> usize {
        self.region.bytes
    }
}
