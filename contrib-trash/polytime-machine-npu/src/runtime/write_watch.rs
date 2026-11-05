//! Host write tracking for resident input tensors.
//!
//! A resident input keeps its device copy while the host bytes it came from
//! stay unwritten. userfaultfd write protection in asynchronous mode lets the
//! kernel resolve every write itself and clear the page's protection, and the
//! pagemap scan reports and re-protects exactly those pages. Each scan stamps
//! the written pages with a fresh epoch, so ranges that share a page each
//! observe a write that another range's scan collected first.
//!
//! A notified watch protects its pages in synchronous mode instead: every
//! write fault reaches the watch's own thread, which records the page and
//! resumes the writer with the page writable. The next take stamps those
//! pages and protects them again, so a call that met no write walks no page.

use crate::consts::runtime::write_watch::{
    HOT_FAULTS, HUGE, MADV_COLLAPSE, MESSAGES, PAGE, PAGE_IS_WRITTEN,
    PAGEMAP_SCAN, PM_SCAN_CHECK_WPASYNC, PM_SCAN_WP_MATCHING, REGIONS, STAMPS,
    UFFD_API, UFFD_EVENT_PAGEFAULT, UFFD_EVENT_REMAP, UFFD_EVENT_REMOVE,
    UFFD_EVENT_UNMAP, UFFD_FEATURE_EVENT_REMAP, UFFD_FEATURE_EVENT_REMOVE,
    UFFD_FEATURE_EVENT_UNMAP, UFFD_FEATURE_WP_ASYNC,
    UFFD_FEATURE_WP_UNPOPULATED, UFFD_USER_MODE_ONLY, UFFDIO_API,
    UFFDIO_REGISTER, UFFDIO_REGISTER_MODE_WP, UFFDIO_WAKE, UFFDIO_WRITEPROTECT,
    UFFDIO_WRITEPROTECT_MODE_WP,
};
use std::{
    collections::BTreeMap,
    fs::File,
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    sync::{Arc, Mutex, PoisonError},
    thread::JoinHandle,
};

#[repr(C)]
struct ApiArgument {
    api: u64,
    features: u64,
    ioctls: u64,
}

#[repr(C)]
struct RegisterArgument {
    start: u64,
    length: u64,
    mode: u64,
    ioctls: u64,
}

#[repr(C)]
struct ProtectArgument {
    start: u64,
    length: u64,
    mode: u64,
}

#[repr(C)]
struct RangeArgument {
    start: u64,
    length: u64,
}

/// One userfaultfd message.
#[repr(C)]
#[derive(Copy, Clone, Default)]
struct Message {
    event: u8,
    reserved: [u8; 7],
    /// A fault's flags, address and thread; a removal's or an unmapping's
    /// start and end; a move's source, destination and length.
    arguments: [u64; 3],
}

/// The thread a notified watch's faults reach.
struct Notifier {
    /// Page runs writes reached since the previous take, each with whether
    /// its mapping left.
    runs: Arc<Mutex<Vec<(u64, u64, bool)>>>,
    stop: OwnedFd,
    thread: Option<JoinHandle<()>>,
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
struct PageRegion {
    start: u64,
    end: u64,
    categories: u64,
}

#[repr(C)]
struct ScanArgument {
    size: u64,
    flags: u64,
    start: u64,
    end: u64,
    walk_end: u64,
    vec: u64,
    vec_len: u64,
    max_pages: u64,
    category_inverted: u64,
    category_mask: u64,
    category_anyof_mask: u64,
    return_mask: u64,
}

struct State {
    epoch: u64,
    /// Registered page ranges, start to end.
    registered: BTreeMap<u64, u64>,
    /// Disjoint page intervals, start to (end, epoch of the scan that last
    /// found them written).
    written: BTreeMap<u64, (u64, u64)>,
    /// The epoch at which each exact host range was last observed.
    observed: BTreeMap<(u64, u64), u64>,
    /// The page runs of a notified watch's takes, oldest first: start, end,
    /// epoch and whether the mapping left.
    stamps: Vec<(u64, u64, u64, bool)>,
    /// The oldest epoch whose runs all stand in `stamps`.
    stamps_from: u64,
    /// Disjoint page intervals the watch leaves writable, start to end.
    released: BTreeMap<u64, u64>,
    /// Per owner (a stage), the joined page intervals of the ranges its
    /// last call met unwritten.
    live: BTreeMap<usize, Vec<(u64, u64)>>,
    /// Takes that met each live page written.
    heat: BTreeMap<u64, u32>,
    /// Disjoint page intervals that left the watch for good, start to end:
    /// released pages no take protects again.
    hot: BTreeMap<u64, u64>,
    /// Counts the pages that joined `hot`.
    hot_epoch: u64,
}

pub(crate) struct WriteWatch {
    uffd: OwnedFd,
    pagemap: File,
    state: Mutex<State>,
    notifier: Option<Notifier>,
}

impl Drop for WriteWatch {
    fn drop(&mut self) {
        let Some(notifier) = &mut self.notifier else {
            return;
        };
        let one = 1u64;
        unsafe {
            polytime_core::linux_abi::write(
                notifier.stop.as_raw_fd(),
                (&raw const one).cast(),
                std::mem::size_of::<u64>(),
            );
        }
        if let Some(thread) = notifier.thread.take() {
            let _ = thread.join();
        }
    }
}

impl WriteWatch {
    pub(crate) fn open() -> io::Result<Self> {
        let descriptor = unsafe {
            polytime_core::linux_abi::syscall(
                polytime_core::linux_abi::SYS_userfaultfd,
                polytime_core::linux_abi::O_CLOEXEC | polytime_core::linux_abi::O_NONBLOCK | UFFD_USER_MODE_ONLY,
            )
        };
        if descriptor < 0 {
            return Err(io::Error::last_os_error());
        }
        let uffd = unsafe { OwnedFd::from_raw_fd(descriptor as i32) };
        let mut api = ApiArgument {
            api: UFFD_API,
            features: UFFD_FEATURE_WP_ASYNC | UFFD_FEATURE_WP_UNPOPULATED,
            ioctls: 0,
        };
        if unsafe { polytime_core::linux_abi::ioctl(uffd.as_raw_fd(), UFFDIO_API, &mut api) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let pagemap = File::open("/proc/self/pagemap")?;
        Ok(Self {
            uffd,
            pagemap,
            state: Mutex::new(State {
                epoch: 1,
                registered: BTreeMap::new(),
                written: BTreeMap::new(),
                observed: BTreeMap::new(),
                stamps: Vec::new(),
                stamps_from: 0,
                released: BTreeMap::new(),
                live: BTreeMap::new(),
                heat: BTreeMap::new(),
                hot: BTreeMap::new(),
                hot_epoch: 0,
            }),
            notifier: None,
        })
    }

    /// A watch whose write faults reach a thread of its own, for
    /// [`Self::take_written_many`] alone. Faults from kernel mode (a read
    /// into a watched buffer) reach the thread too, which takes the
    /// privilege of a full userfaultfd.
    pub(crate) fn open_notified() -> io::Result<Self> {
        let descriptor = unsafe {
            polytime_core::linux_abi::syscall(
                polytime_core::linux_abi::SYS_userfaultfd,
                polytime_core::linux_abi::O_CLOEXEC | polytime_core::linux_abi::O_NONBLOCK,
            )
        };
        if descriptor < 0 {
            return Err(io::Error::last_os_error());
        }
        let uffd = unsafe { OwnedFd::from_raw_fd(descriptor as i32) };
        let mut api = ApiArgument {
            api: UFFD_API,
            features: UFFD_FEATURE_WP_UNPOPULATED
                | UFFD_FEATURE_EVENT_REMAP
                | UFFD_FEATURE_EVENT_REMOVE
                | UFFD_FEATURE_EVENT_UNMAP,
            ioctls: 0,
        };
        if unsafe { polytime_core::linux_abi::ioctl(uffd.as_raw_fd(), UFFDIO_API, &mut api) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let stop =
            unsafe { polytime_core::linux_abi::eventfd(0, polytime_core::linux_abi::EFD_CLOEXEC | polytime_core::linux_abi::EFD_NONBLOCK) };
        if stop < 0 {
            return Err(io::Error::last_os_error());
        }
        let stop = unsafe { OwnedFd::from_raw_fd(stop) };
        let pagemap = File::open("/proc/self/pagemap")?;
        let runs = Arc::new(Mutex::new(Vec::new()));
        let (descriptor, stopping, resolved) =
            (uffd.as_raw_fd(), stop.as_raw_fd(), Arc::clone(&runs));
        let thread = std::thread::Builder::new()
            .name("polytime-npu-watch".into())
            .spawn(move || resolve(descriptor, stopping, &resolved))?;
        Ok(Self {
            uffd,
            pagemap,
            state: Mutex::new(State {
                epoch: 1,
                registered: BTreeMap::new(),
                written: BTreeMap::new(),
                observed: BTreeMap::new(),
                stamps: Vec::new(),
                stamps_from: 0,
                released: BTreeMap::new(),
                live: BTreeMap::new(),
                heat: BTreeMap::new(),
                hot: BTreeMap::new(),
                hot_epoch: 0,
            }),
            notifier: Some(Notifier {
                runs,
                stop,
                thread: Some(thread),
            }),
        })
    }

    /// The epoch of a notified watch: ranges a take at this epoch answered
    /// unwritten stay unwritten until a later run reaches their pages.
    pub(crate) fn epoch(&self) -> Option<u64> {
        self.notifier.as_ref()?;
        self.state.lock().ok().map(|state| state.epoch)
    }

    /// Whether a run of the disjoint sorted page runs `runs` reaches the
    /// pages of `range`.
    pub(crate) fn reaches(runs: &[(u64, u64)], range: (u64, u64)) -> bool {
        let (address, length) = range;
        let (start, end) = (
            address & !(PAGE - 1),
            (address + length).next_multiple_of(PAGE),
        );
        let at = runs.partition_point(|run| run.1 <= start);
        length != 0 && runs.get(at).is_some_and(|run| run.0 < end)
    }

    /// The page runs a notified watch stamped after `epoch`, with the epoch
    /// now; `None` where a mapping left since, more than `limit` runs
    /// arrived, or the runs since `epoch` stand outside `stamps`.
    pub(crate) fn runs_since(
        &self,
        epoch: u64,
        limit: usize,
    ) -> Option<(Vec<(u64, u64)>, u64)> {
        let notifier = self.notifier.as_ref()?;
        let mut state = self.state.lock().ok()?;
        self.take_notified(&mut state, notifier);
        if epoch.saturating_add(1) < state.stamps_from {
            return None;
        }
        let mut runs = Vec::new();
        for &(start, end, stamped, left) in state.stamps.iter().rev() {
            if stamped <= epoch {
                break;
            }
            if left || runs.len() == limit {
                return None;
            }
            runs.push((start, end));
        }
        // The runs joined into disjoint sorted intervals.
        runs.sort_unstable();
        let mut joined: Vec<(u64, u64)> = Vec::with_capacity(runs.len());
        for (start, end) in runs {
            match joined.last_mut() {
                Some(last) if start <= last.1 => last.1 = last.1.max(end),
                _ => joined.push((start, end)),
            }
        }
        Some((joined, state.epoch))
    }

    /// [`Self::take_written`] for every range of one call. Each registered
    /// interval under the ranges is scanned once, so adjacent tensors of one
    /// allocation cost one page walk.
    pub(crate) fn take_written_many(&self, ranges: &[(u64, u64)]) -> Vec<bool> {
        let Ok(mut state) = self.state.lock() else {
            return vec![true; ranges.len()];
        };
        let pages = ranges
            .iter()
            .map(|&(address, length)| {
                let end = address.checked_add(length)?.checked_add(PAGE - 1)?
                    & !(PAGE - 1);
                (length != 0).then_some((address & !(PAGE - 1), end))
            })
            .collect::<Vec<_>>();
        let mut failed = vec![false; ranges.len()];
        if let Some(notifier) = &self.notifier {
            self.take_notified(&mut state, notifier);
        }
        for (index, span) in pages.iter().enumerate() {
            let Some((start, end)) = *span else { continue };
            if covering(&state.registered, start, end).is_none() {
                state.observed.remove(&ranges[index]);
                failed[index] = self.register(&mut state, start, end).is_err();
            } else if self.protect_released(&mut state, start, end) {
                // Pages the watch left writable meet their protection
                // again; this call counts the range as written.
                state.observed.remove(&ranges[index]);
                failed[index] = true;
            }
        }
        if self.notifier.is_some() {
            return answer(&mut state, ranges, &pages, &failed);
        }
        // Requested page spans, joined where they touch: one walk per run of
        // adjacent tensors, within the registered pages of those tensors.
        let mut spans = pages
            .iter()
            .zip(&failed)
            .filter(|(_, failed)| !**failed)
            .filter_map(|(span, _)| *span)
            .collect::<Vec<_>>();
        spans.sort_unstable();
        let mut intervals: Vec<(u64, u64)> = Vec::new();
        for (start, end) in spans {
            match intervals.last_mut() {
                Some(last)
                    if start <= last.1
                        && covering(
                            &state.registered,
                            last.0,
                            end.max(last.1),
                        )
                        .is_some() =>
                {
                    last.1 = last.1.max(end)
                }
                _ => intervals.push((start, end)),
            }
        }
        for (start, end) in intervals {
            if self.collect(&mut state, start, end).is_err() {
                if let Some((begin, _)) =
                    covering(&state.registered, start, end)
                {
                    state.registered.remove(&begin);
                }
                for (index, span) in pages.iter().enumerate() {
                    if span.is_some_and(|(begin, stop)| {
                        begin < end && start < stop
                    }) {
                        failed[index] = true;
                    }
                }
            }
        }
        answer(&mut state, ranges, &pages, &failed)
    }

    /// Leave the pages of `range` writable from here on: the caller
    /// compares its bytes at every call instead. Pages another observed
    /// range reaches keep their protection.
    pub(crate) fn release(&self, range: (u64, u64)) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        let (address, length) = range;
        let (start, end) = (
            address & !(PAGE - 1),
            (address + length).next_multiple_of(PAGE),
        );
        state.observed.remove(&range);
        if length == 0
            || state.observed.keys().any(|&(other, bytes)| {
                other & !(PAGE - 1) < end
                    && start < (other + bytes).next_multiple_of(PAGE)
            })
        {
            return;
        }
        let mut open = ProtectArgument {
            start,
            length: end - start,
            mode: 0,
        };
        if unsafe {
            polytime_core::linux_abi::ioctl(self.uffd.as_raw_fd(), UFFDIO_WRITEPROTECT, &mut open)
        } != 0
        {
            return;
        }
        release_pages(&mut state.released, start, end);
    }

    /// The ranges `owner` met unwritten at its last call, of `ranges` by
    /// `written`. A written page no such range of any owner reaches stays
    /// writable until a range meets it.
    pub(crate) fn live(
        &self,
        owner: usize,
        ranges: &[(u64, u64)],
        written: &[bool],
    ) {
        if self.notifier.is_none() {
            return;
        }
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        let mut pages = ranges
            .iter()
            .zip(written)
            .filter(|&(range, &written)| range.1 != 0 && !written)
            .map(|(&(address, length), _)| {
                (
                    address & !(PAGE - 1),
                    (address + length).next_multiple_of(PAGE),
                )
            })
            .collect::<Vec<_>>();
        pages.sort_unstable();
        let mut joined: Vec<(u64, u64)> = Vec::with_capacity(pages.len());
        for (start, end) in pages {
            match joined.last_mut() {
                Some(last) if start <= last.1 => last.1 = last.1.max(end),
                _ => joined.push((start, end)),
            }
        }
        state.live.insert(owner, joined);
    }

    /// Protect the released pages inside `start..end` again; whether any
    /// lay there.
    fn protect_released(
        &self,
        state: &mut State,
        start: u64,
        end: u64,
    ) -> bool {
        let held = state
            .released
            .range(..end)
            .filter(|entry| *entry.1 > start)
            .map(|(&first, &last)| (first, last))
            .collect::<Vec<_>>();
        let mut protected = false;
        for &(first, last) in &held {
            state.released.remove(&first);
            if first < start {
                state.released.insert(first, start);
            }
            if last > end {
                state.released.insert(end, last);
            }
            let (from, to) = (first.max(start), last.min(end));
            // Hot pages stay released: the ranges on them compare there.
            let cold = unreleased(&state.hot, from, to);
            let mut cursor = from;
            for &(begin, stop) in &cold {
                if begin > cursor {
                    release_pages(&mut state.released, cursor, begin);
                }
                cursor = stop;
            }
            if cursor < to {
                release_pages(&mut state.released, cursor, to);
            }
            for (begin, stop) in cold {
                let mut protect = ProtectArgument {
                    start: begin,
                    length: stop - begin,
                    mode: UFFDIO_WRITEPROTECT_MODE_WP,
                };
                unsafe {
                    polytime_core::linux_abi::ioctl(
                        self.uffd.as_raw_fd(),
                        UFFDIO_WRITEPROTECT,
                        &mut protect,
                    );
                }
                protected = true;
            }
        }
        protected
    }

    /// The epoch of the hot pages: it moves when a page leaves the watch for
    /// good.
    pub(crate) fn hot_epoch(&self) -> u64 {
        self.state.lock().map_or(0, |state| state.hot_epoch)
    }

    /// Per range of `ranges` that holds hot pages: its index and the byte
    /// offsets of its bytes on them, from the range's start.
    pub(crate) fn hot_parts(
        &self,
        ranges: &[(u64, u64)],
    ) -> Vec<(usize, Vec<(u64, u64)>)> {
        let Ok(state) = self.state.lock() else {
            return Vec::new();
        };
        if state.hot.is_empty() {
            return Vec::new();
        }
        ranges
            .iter()
            .enumerate()
            .filter_map(|(index, &(address, length))| {
                let end = address.checked_add(length)?;
                let mut parts = state
                    .hot
                    .range(..end)
                    .rev()
                    .take_while(|entry| *entry.1 > address)
                    .map(|(&first, &last)| {
                        (first.max(address) - address, last.min(end) - address)
                    })
                    .collect::<Vec<_>>();
                parts.reverse();
                (!parts.is_empty()).then_some((index, parts))
            })
            .collect()
    }

    /// Watch the page range `start..end` whole, as it stands: the pages keep
    /// their size, and every page stays write-protected from here on.
    /// Unpopulated pages carry the protection too, so a first write to them
    /// reports.
    pub(crate) fn watch_range(&self, start: u64, end: u64) -> io::Result<()> {
        let Ok(mut state) = self.state.lock() else {
            return Err(io::Error::other("write watch lock"));
        };
        if covering(&state.registered, start, end).is_some() {
            return Ok(());
        }
        let mut register = RegisterArgument {
            start,
            length: end - start,
            mode: UFFDIO_REGISTER_MODE_WP,
            ioctls: 0,
        };
        if unsafe {
            polytime_core::linux_abi::ioctl(self.uffd.as_raw_fd(), UFFDIO_REGISTER, &mut register)
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut protect = ProtectArgument {
            start,
            length: end - start,
            mode: UFFDIO_WRITEPROTECT_MODE_WP,
        };
        if unsafe {
            polytime_core::linux_abi::ioctl(
                self.uffd.as_raw_fd(),
                UFFDIO_WRITEPROTECT,
                &mut protect,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        state.registered.insert(start, end);
        Ok(())
    }

    /// Register the page range `start..end` as it stands, with no page
    /// protected: a write reaches a page silently until
    /// [`Self::protect_range`] protects it.
    pub(crate) fn register_range(
        &self,
        start: u64,
        end: u64,
    ) -> io::Result<()> {
        let Ok(mut state) = self.state.lock() else {
            return Err(io::Error::other("write watch lock"));
        };
        if covering(&state.registered, start, end).is_some() {
            return Ok(());
        }
        let mut register = RegisterArgument {
            start,
            length: end - start,
            mode: UFFDIO_REGISTER_MODE_WP,
            ioctls: 0,
        };
        if unsafe {
            polytime_core::linux_abi::ioctl(self.uffd.as_raw_fd(), UFFDIO_REGISTER, &mut register)
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        state.registered.insert(start, end);
        Ok(())
    }

    /// Protect the pages of `start..end` inside a registered range: the next
    /// write to each reports.
    pub(crate) fn protect_range(&self, start: u64, end: u64) -> io::Result<()> {
        let _held = self
            .state
            .lock()
            .map_err(|_| io::Error::other("write watch lock"))?;
        let mut protect = ProtectArgument {
            start,
            length: end - start,
            mode: UFFDIO_WRITEPROTECT_MODE_WP,
        };
        if unsafe {
            polytime_core::linux_abi::ioctl(
                self.uffd.as_raw_fd(),
                UFFDIO_WRITEPROTECT,
                &mut protect,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Page runs of the watched range `start..end` that any write (the
    /// guest's, the host's, the kernel's) reached since the previous take
    /// over them, in address order; each run is protected again.
    pub(crate) fn take_written_runs(
        &self,
        start: u64,
        end: u64,
    ) -> io::Result<Vec<(u64, u64)>> {
        let _held = self
            .state
            .lock()
            .map_err(|_| io::Error::other("write watch lock"))?;
        let mut runs: Vec<(u64, u64)> = Vec::new();
        let mut regions = [PageRegion::default(); REGIONS];
        let mut cursor = start;
        while cursor < end {
            let mut scan = ScanArgument {
                size: std::mem::size_of::<ScanArgument>() as u64,
                flags: PM_SCAN_WP_MATCHING | PM_SCAN_CHECK_WPASYNC,
                start: cursor,
                end,
                walk_end: 0,
                vec: regions.as_mut_ptr() as u64,
                vec_len: REGIONS as u64,
                max_pages: 0,
                category_inverted: 0,
                category_mask: PAGE_IS_WRITTEN,
                category_anyof_mask: 0,
                return_mask: PAGE_IS_WRITTEN,
            };
            let count = unsafe {
                polytime_core::linux_abi::ioctl(self.pagemap.as_raw_fd(), PAGEMAP_SCAN, &mut scan)
            };
            if count < 0 {
                return Err(io::Error::last_os_error());
            }
            for region in &regions[..count as usize] {
                match runs.last_mut() {
                    Some(last) if last.1 == region.start => last.1 = region.end,
                    _ => runs.push((region.start, region.end)),
                }
            }
            if scan.walk_end <= cursor {
                break;
            }
            cursor = scan.walk_end;
        }
        Ok(runs)
    }

    /// Page runs of the watched range `start..end` that writes reached since
    /// the previous take over them; the pages keep their state, so the next
    /// [`Self::take_written_runs`] still answers them.
    pub(crate) fn written_runs(
        &self,
        start: u64,
        end: u64,
    ) -> io::Result<Vec<(u64, u64)>> {
        let _held = self
            .state
            .lock()
            .map_err(|_| io::Error::other("write watch lock"))?;
        let mut runs: Vec<(u64, u64)> = Vec::new();
        let mut regions = [PageRegion::default(); REGIONS];
        let mut cursor = start;
        while cursor < end {
            let mut scan = ScanArgument {
                size: std::mem::size_of::<ScanArgument>() as u64,
                flags: PM_SCAN_CHECK_WPASYNC,
                start: cursor,
                end,
                walk_end: 0,
                vec: regions.as_mut_ptr() as u64,
                vec_len: REGIONS as u64,
                max_pages: 0,
                category_inverted: 0,
                category_mask: PAGE_IS_WRITTEN,
                category_anyof_mask: 0,
                return_mask: PAGE_IS_WRITTEN,
            };
            let count = unsafe {
                polytime_core::linux_abi::ioctl(self.pagemap.as_raw_fd(), PAGEMAP_SCAN, &mut scan)
            };
            if count < 0 {
                return Err(io::Error::last_os_error());
            }
            for region in &regions[..count as usize] {
                match runs.last_mut() {
                    Some(last) if last.1 == region.start => last.1 = region.end,
                    _ => runs.push((region.start, region.end)),
                }
            }
            if scan.walk_end <= cursor {
                break;
            }
            cursor = scan.walk_end;
        }
        Ok(runs)
    }

    fn register(
        &self,
        state: &mut State,
        start: u64,
        end: u64,
    ) -> io::Result<()> {
        // Huge pages make each later walk over a large tensor one entry per
        // 2 MiB: 272 MiB scans in 5-8 us instead of 85-115 us. Collapse keeps
        // the bytes and precedes registration.
        let (inner_start, inner_end) =
            (start.next_multiple_of(HUGE), end & !(HUGE - 1));
        if inner_end >= inner_start + 2 * HUGE {
            let length = (inner_end - inner_start) as usize;
            unsafe {
                polytime_core::linux_abi::madvise(
                    inner_start as *mut polytime_core::linux_abi::c_void,
                    length,
                    polytime_core::linux_abi::MADV_HUGEPAGE,
                );
                polytime_core::linux_abi::madvise(
                    inner_start as *mut polytime_core::linux_abi::c_void,
                    length,
                    MADV_COLLAPSE,
                );
            }
        }
        let mut register = RegisterArgument {
            start,
            length: end - start,
            mode: UFFDIO_REGISTER_MODE_WP,
            ioctls: 0,
        };
        if unsafe {
            polytime_core::linux_abi::ioctl(self.uffd.as_raw_fd(), UFFDIO_REGISTER, &mut register)
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        // Released pages inside the range take its protection below.
        self.protect_released(state, start, end);
        // Pages written before registration carry no protection; the scan
        // stamps them before the whole range is protected. A notified watch
        // answers a range's first observation as written.
        if self.notifier.is_none() {
            self.collect(state, start, end)?;
        }
        // Hot pages stay writable.
        for (begin, stop) in unreleased(&state.hot, start, end) {
            let mut protect = ProtectArgument {
                start: begin,
                length: stop - begin,
                mode: UFFDIO_WRITEPROTECT_MODE_WP,
            };
            if unsafe {
                polytime_core::linux_abi::ioctl(
                    self.uffd.as_raw_fd(),
                    UFFDIO_WRITEPROTECT,
                    &mut protect,
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        let overlapping = state
            .registered
            .range(..end)
            .filter(|entry| *entry.1 >= start)
            .map(|(&begin, &stop)| (begin, stop))
            .collect::<Vec<_>>();
        let (mut begin, mut stop) = (start, end);
        for (other, other_stop) in overlapping {
            state.registered.remove(&other);
            begin = begin.min(other);
            stop = stop.max(other_stop);
        }
        state.registered.insert(begin, stop);
        Ok(())
    }

    /// Stamp the page runs the notified watch's thread met since the
    /// previous take and protect their pages again. A run whose mapping left
    /// ends the registration it lay in; a run that keeps its protection off
    /// returns to the thread's runs for the next take.
    fn take_notified(&self, state: &mut State, notifier: &Notifier) {
        let mut runs = std::mem::take(
            &mut *notifier.runs.lock().unwrap_or_else(PoisonError::into_inner),
        );
        if runs.is_empty() {
            return;
        }
        runs.sort_unstable();
        let mut joined: Vec<(u64, u64, bool)> = Vec::new();
        for (start, end, left) in runs {
            match joined.last_mut() {
                Some(last) if start <= last.1 && left == last.2 => {
                    last.1 = last.1.max(end)
                }
                _ => joined.push((start, end, left)),
            }
        }
        state.epoch += 1;
        let epoch = state.epoch;
        let mut open = Vec::new();
        for (start, end, left) in joined {
            stamp(&mut state.written, start, end, epoch);
            state.stamps.push((start, end, epoch, left));
            if left {
                let gone = state
                    .registered
                    .range(..end)
                    .filter(|entry| *entry.1 > start)
                    .map(|(&begin, _)| begin)
                    .collect::<Vec<_>>();
                for begin in gone {
                    state.registered.remove(&begin);
                }
                continue;
            }
            // Pages no live range reaches join the released pages; released
            // pages stay writable.
            let parts = live_parts(&state.live, start, end);
            let mut cursor = start;
            for &(first, last) in &parts {
                if first > cursor {
                    release_pages(&mut state.released, cursor, first);
                }
                cursor = last;
            }
            if cursor < end {
                release_pages(&mut state.released, cursor, end);
            }
            for (first, last) in parts {
                // A page this many takes met written leaves the watch for
                // good.
                let mut page = first;
                while page < last {
                    let heat = state.heat.entry(page).or_default();
                    *heat += 1;
                    if *heat >= HOT_FAULTS {
                        state.heat.remove(&page);
                        release_pages(&mut state.hot, page, page + PAGE);
                        release_pages(&mut state.released, page, page + PAGE);
                        state.hot_epoch += 1;
                    }
                    page += PAGE;
                }
                for (from, to) in unreleased(&state.released, first, last) {
                    let mut protect = ProtectArgument {
                        start: from,
                        length: to - from,
                        mode: UFFDIO_WRITEPROTECT_MODE_WP,
                    };
                    if unsafe {
                        polytime_core::linux_abi::ioctl(
                            self.uffd.as_raw_fd(),
                            UFFDIO_WRITEPROTECT,
                            &mut protect,
                        )
                    } != 0
                    {
                        open.push((from, to, left));
                    }
                }
            }
        }
        if state.stamps.len() > STAMPS {
            let from = state.stamps[state.stamps.len() - STAMPS / 2].2 + 1;
            state.stamps.retain(|stamp| stamp.2 >= from);
            state.stamps_from = from;
        }
        if !open.is_empty() {
            notifier
                .runs
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend(open);
        }
    }

    /// Stamp every page written since its last protection and protect it.
    fn collect(
        &self,
        state: &mut State,
        start: u64,
        end: u64,
    ) -> io::Result<()> {
        let mut regions = [PageRegion::default(); REGIONS];
        let mut cursor = start;
        let mut stamped = false;
        while cursor < end {
            let mut scan = ScanArgument {
                size: std::mem::size_of::<ScanArgument>() as u64,
                flags: PM_SCAN_WP_MATCHING | PM_SCAN_CHECK_WPASYNC,
                start: cursor,
                end,
                walk_end: 0,
                vec: regions.as_mut_ptr() as u64,
                vec_len: REGIONS as u64,
                max_pages: 0,
                category_inverted: 0,
                category_mask: PAGE_IS_WRITTEN,
                category_anyof_mask: 0,
                return_mask: PAGE_IS_WRITTEN,
            };
            let count = unsafe {
                polytime_core::linux_abi::ioctl(self.pagemap.as_raw_fd(), PAGEMAP_SCAN, &mut scan)
            };
            if count < 0 {
                return Err(io::Error::last_os_error());
            }
            if count > 0 && !stamped {
                state.epoch += 1;
                stamped = true;
            }
            for region in &regions[..count as usize] {
                let epoch = state.epoch;
                stamp(&mut state.written, region.start, region.end, epoch);
            }
            if scan.walk_end <= cursor {
                break;
            }
            cursor = scan.walk_end;
        }
        Ok(())
    }
}

/// The thread of a notified watch, until `stop` reads: each write fault adds
/// its page to `runs` and resumes its writer with the page writable; each
/// removal adds its range, and each unmapping or move its range with the
/// mapping gone. A page joins `runs` before its writer resumes, so a take
/// that empties `runs` leaves no writable page unrecorded.
fn resolve(uffd: RawFd, stop: RawFd, runs: &Mutex<Vec<(u64, u64, bool)>>) {
    let mut messages = [Message::default(); MESSAGES];
    loop {
        let mut ready = [
            polytime_core::linux_abi::pollfd {
                fd: uffd,
                events: polytime_core::linux_abi::POLLIN,
                revents: 0,
            },
            polytime_core::linux_abi::pollfd {
                fd: stop,
                events: polytime_core::linux_abi::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: the watch joins this thread before it closes either
        // descriptor.
        if unsafe { polytime_core::linux_abi::poll(ready.as_mut_ptr(), 2, -1) } < 0 {
            continue;
        }
        if ready[1].revents != 0 {
            return;
        }
        let read = unsafe {
            polytime_core::linux_abi::read(
                uffd,
                messages.as_mut_ptr().cast(),
                std::mem::size_of_val(&messages),
            )
        };
        let Ok(read) = usize::try_from(read) else {
            continue;
        };
        let mut held = runs.lock().unwrap_or_else(PoisonError::into_inner);
        for message in &messages[..read / std::mem::size_of::<Message>()] {
            let [first, second, third] = message.arguments;
            match message.event {
                UFFD_EVENT_PAGEFAULT => {
                    let page = second & !(PAGE - 1);
                    held.push((page, page + PAGE, false));
                    // Clearing the protection wakes the writer; a page the
                    // kernel keeps protected wakes it to fault again.
                    let mut open = ProtectArgument {
                        start: page,
                        length: PAGE,
                        mode: 0,
                    };
                    while unsafe {
                        polytime_core::linux_abi::ioctl(uffd, UFFDIO_WRITEPROTECT, &mut open)
                    } != 0
                    {
                        if io::Error::last_os_error().raw_os_error()
                            != Some(polytime_core::linux_abi::EAGAIN)
                        {
                            let mut range = RangeArgument {
                                start: page,
                                length: PAGE,
                            };
                            unsafe {
                                polytime_core::linux_abi::ioctl(uffd, UFFDIO_WAKE, &mut range);
                            }
                            break;
                        }
                    }
                }
                UFFD_EVENT_REMOVE => held.push((first, second, false)),
                UFFD_EVENT_UNMAP => held.push((first, second, true)),
                UFFD_EVENT_REMAP => {
                    held.push((first, first.saturating_add(third), true))
                }
                _ => {}
            }
        }
    }
}

/// Whether each range met a write since its previous observation, every
/// range observed now.
fn answer(
    state: &mut State,
    ranges: &[(u64, u64)],
    pages: &[Option<(u64, u64)>],
    failed: &[bool],
) -> Vec<bool> {
    let now = state.epoch;
    ranges
        .iter()
        .zip(pages)
        .zip(failed)
        .map(|((range, span), &failed)| {
            let Some((start, end)) = *span else {
                return false;
            };
            if failed {
                state.observed.remove(range);
                return true;
            }
            let latest = overlapping(&state.written, start, end)
                .iter()
                .map(|&(_, _, epoch)| epoch)
                .max()
                .unwrap_or(0);
            match state.observed.insert(*range, now) {
                Some(previous) => latest > previous,
                None => true,
            }
        })
        .collect()
}

/// Intervals of `written` that intersect `start..end`.
fn overlapping(
    written: &BTreeMap<u64, (u64, u64)>,
    start: u64,
    end: u64,
) -> Vec<(u64, u64, u64)> {
    let mut result = Vec::new();
    for (&begin, &(stop, epoch)) in written.range(..end).rev() {
        if stop <= start {
            break;
        }
        result.push((begin, stop, epoch));
    }
    result
}

/// Record `start..end` as written at `epoch`, keeping the intervals disjoint.
fn stamp(
    written: &mut BTreeMap<u64, (u64, u64)>,
    start: u64,
    end: u64,
    epoch: u64,
) {
    for (begin, stop, previous) in overlapping(written, start, end) {
        written.remove(&begin);
        if begin < start {
            written.insert(begin, (start, previous));
        }
        if stop > end {
            written.insert(end, (stop, previous));
        }
    }
    written.insert(start, (end, epoch));
}

/// Join `start..end` into the disjoint intervals of `released`.
fn release_pages(released: &mut BTreeMap<u64, u64>, start: u64, end: u64) {
    let (mut begin, mut stop) = (start, end);
    let joined = released
        .range(..=end)
        .filter(|entry| *entry.1 >= start)
        .map(|(&first, &last)| (first, last))
        .collect::<Vec<_>>();
    for (first, last) in joined {
        released.remove(&first);
        begin = begin.min(first);
        stop = stop.max(last);
    }
    released.insert(begin, stop);
}

/// The parts of `start..end` a live interval of any owner reaches, joined.
fn live_parts(
    live: &BTreeMap<usize, Vec<(u64, u64)>>,
    start: u64,
    end: u64,
) -> Vec<(u64, u64)> {
    let mut parts = Vec::new();
    for intervals in live.values() {
        let at = intervals.partition_point(|interval| interval.1 <= start);
        for &(first, last) in intervals[at..]
            .iter()
            .take_while(|interval| interval.0 < end)
        {
            parts.push((first.max(start), last.min(end)));
        }
    }
    parts.sort_unstable();
    let mut joined: Vec<(u64, u64)> = Vec::with_capacity(parts.len());
    for (first, last) in parts {
        match joined.last_mut() {
            Some(previous) if first <= previous.1 => {
                previous.1 = previous.1.max(last)
            }
            _ => joined.push((first, last)),
        }
    }
    joined
}

/// The parts of `start..end` outside the intervals of `released`.
fn unreleased(
    released: &BTreeMap<u64, u64>,
    start: u64,
    end: u64,
) -> Vec<(u64, u64)> {
    let mut parts = Vec::new();
    let mut cursor = start;
    for (&first, &last) in released.range(..end) {
        if last <= cursor {
            continue;
        }
        if first > cursor {
            parts.push((cursor, first));
        }
        cursor = cursor.max(last);
    }
    if cursor < end {
        parts.push((cursor, end));
    }
    parts
}

/// The registered interval holding all of `start..end`.
fn covering(
    registered: &BTreeMap<u64, u64>,
    start: u64,
    end: u64,
) -> Option<(u64, u64)> {
    registered
        .range(..=start)
        .next_back()
        .filter(|entry| *entry.1 >= end)
        .map(|(&begin, &stop)| (begin, stop))
}
