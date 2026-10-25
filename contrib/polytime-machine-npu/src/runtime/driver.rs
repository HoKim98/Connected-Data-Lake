//! Linux userspace session for RNGD management, PDMA and PE commands.
//!
//! The command layouts follow the authored kernel module's node.rs. A session
//! retains the PE files, ATU arena and io_uring until its resident tasks close.

use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    io::{self, Read, Seek, SeekFrom},
    os::fd::{AsRawFd, RawFd},
    path::{Path, PathBuf},
    time::Instant,
};

use super::{backend::Hold, pe_bootstrap, pe_window::PeWindow, wire};
use crate::consts::runtime::driver::{
    COMPLETION_LIMIT, COMPLETION_SPIN, HUGE_PAGE, PE_RELEASE_FREQUENCY,
    STAGE_BYTES, STAGE_GAP, STAGE_MIN, STAGE_TOTAL,
};
pub(crate) use crate::consts::runtime::driver::{
    HBM_BASE, HBM_USABLE, MAX_PE_REPLY, MAX_PE_REQUEST, PE_MEMORY_BASE,
    PEER_REMOTES,
};
use io_uring::{IoUring, opcode, types};

/// Physically contiguous host pages that large device-to-host spans land in.
///
/// The PLDA engine writes a host span at full rate only when the span is
/// physically contiguous and agrees with its device source modulo 64 B: a
/// 303872 B logits row takes 20 us that way, 65 us into scattered 4 KiB pages
/// and 105-145 us when the two addresses differ modulo 64 B (benchmarks
/// rngd-d2h-dest-*). Guest buffers sit on 4 KiB pages at 16 B alignment, so
/// a large span lands in these 2 MiB pages at its device address's page
/// offset and reaches its destination through one CPU copy.
struct Staging {
    mapping: *mut libc::c_void,
    base: *mut u8,
}

// SAFETY: the session owns the mapping exclusively and moves it with itself.
unsafe impl Send for Staging {}

impl Staging {
    fn new() -> io::Result<Self> {
        let length = STAGE_BYTES + HUGE_PAGE;
        let mapping = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                length,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if mapping == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let base = unsafe {
            mapping
                .cast::<u8>()
                .add(HUGE_PAGE - mapping as usize % HUGE_PAGE)
        };
        unsafe {
            libc::madvise(base.cast(), STAGE_BYTES, libc::MADV_HUGEPAGE);
            for page in (0..STAGE_BYTES).step_by(4096) {
                base.add(page).write_volatile(0);
            }
            libc::madvise(base.cast(), STAGE_BYTES, 25); // MADV_COLLAPSE
        }
        Ok(Self { mapping, base })
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.mapping, STAGE_BYTES + HUGE_PAGE);
        }
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn request(number: u8, size: u16) -> libc::c_ulong {
    libc::c_ulong::from(
        0xc000_4e00u32 | (u32::from(size) << 16) | u32::from(number),
    )
}

fn control(
    file: &File,
    number: u8,
    size: u16,
    data: *mut libc::c_void,
) -> io::Result<i32> {
    // The node handler reads exactly the request's encoded packed extent.
    let result =
        unsafe { libc::ioctl(file.as_raw_fd(), request(number, size), data) };
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

#[derive(Clone, Debug)]
pub(crate) struct DriverConfig {
    pub(crate) devfs: PathBuf,
    pub(crate) chip: u32,
    pub(crate) pe_mask: u8,
    pub(crate) ring_entries: u32,
    pub(crate) sq_thread_idle: Option<u32>,
    pub(crate) direct_scatter: bool,
    pub(crate) direct_pe: bool,
    pub(crate) cache_programs: bool,
    /// Task runs whose frames the PE remembers join one RUN_BATCH request,
    /// submitted while the PE is idle and completed before any other device
    /// operation ([`RngdSession::queue_task`]).
    pub(crate) batch_runs: bool,
    /// PF-local HBM base supplied to the management ATU and PDMA commands.
    pub(crate) hbm_base: u64,
    pub(crate) hbm_size: u64,
    /// Device memory the card's elements address above the firmware's own
    /// span (`hbm_bytes` of the device record).
    pub(crate) device_bytes: u64,
    /// The management device directory whose record attributes this
    /// session reads and the image loader writes.
    pub(crate) record: Option<PathBuf>,
}

impl Default for DriverConfig {
    fn default() -> Self {
        Self {
            devfs: PathBuf::from("/dev/rngd"),
            chip: 0,
            pe_mask: 0x0f,
            ring_entries: 1024,
            sq_thread_idle: Some(1000),
            direct_scatter: false,
            direct_pe: false,
            cache_programs: false,
            batch_runs: false,
            hbm_base: PE_MEMORY_BASE,
            hbm_size: HBM_USABLE - (PE_MEMORY_BASE - HBM_BASE),
            device_bytes: HBM_USABLE,
            record: None,
        }
    }
}

#[derive(Copy, Clone, Debug)]
pub(crate) struct DeviceBuffer {
    /// Address used by a PE after its ATU window has been programmed.
    pub(crate) address: u64,
    pub(crate) size: u64,
}

impl DeviceBuffer {
    pub(crate) fn task_offset(self) -> u64 {
        self.address - HBM_BASE
    }
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub(crate) struct DmaTransfer {
    pub(crate) src: u64,
    pub(crate) dst: u64,
    pub(crate) len: u64,
}

#[derive(Copy, Clone, Debug)]
pub(crate) enum DmaDirection {
    DeviceToHost,
    HostToDevice,
}

impl DmaDirection {
    fn opcode(self) -> u32 {
        match self {
            Self::DeviceToHost => 0,
            Self::HostToDevice => 1,
        }
    }
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub(crate) struct PeerDescriptor {
    pub(crate) file_id: u32,
    pub(crate) npu_id: u32,
    pub(crate) dram_addr: u64,
    pub(crate) dram_size: u64,
}

#[derive(Clone, Debug)]
pub(crate) struct AdminReply {
    pub(crate) raw: u32,
    pub(crate) data: Vec<u32>,
}

struct PeGroup {
    mask: u8,
    files: Vec<(u8, File)>,
}

#[derive(Default)]
struct CommandCache {
    bytes: usize,
    frames: BTreeMap<Vec<u8>, u16>,
}

/// One group's loaded task programs: their bytes, their runs since the
/// previous placement and the PE cache address each keeps.
#[derive(Default)]
struct ProgramCache {
    sizes: BTreeMap<u32, u32>,
    calls: BTreeMap<u32, u64>,
    placed: BTreeMap<u32, u32>,
}

/// One submitted RUN_BATCH: its command identity and the reply buffer the
/// kernel fills before the CQE.
struct InFlight {
    id: u64,
    reply: Vec<u8>,
}

/// One chip's descriptor ring and resident HBM allocation arena.
pub(crate) struct RngdSession {
    config: DriverConfig,
    management: File,
    channels: Vec<File>,
    peers: Option<File>,
    groups: Vec<PeGroup>,
    ring: IoUring,
    next_command: u64,
    arena_cursor: u64,
    shared_cursor: u64,
    shared_limit: u64,
    window_ready: bool,
    bootstrap_ready: bool,
    virtual_id: u32,
    peer_count: u32,
    pe_timing: Option<(u64, u64, u64)>,
    task_timings: BTreeMap<u32, (u64, u64, u64)>,
    /// Nanoseconds of run requests before their RUN frames (argument
    /// spills and copies) and of the RUN batches themselves.
    run_nanos: [u64; 2],
    dma_totals: [u64; 2],
    command_cache: BTreeMap<usize, CommandCache>,
    programs: BTreeMap<usize, ProgramCache>,
    staging: Option<Staging>,
    /// Per 2 MiB host page a device-to-host span met: whether a huge page
    /// backs it whole.
    huge: BTreeMap<u64, bool>,
    /// While the subscriber records debug events: device operations that
    /// completed queued runs first (H2D, D2H, PE requests, other commands,
    /// answered works), then queues sent to an idle PE; and the PE timing
    /// totals at the previous answered work.
    flushes: [u64; 6],
    reported: (u64, u64, u64),
    /// Channel commands by opcode (D2H, H2D, local copy): count and wall
    /// nanoseconds from submission to their CQE.
    commands: [(u64, u64); 3],
    /// Queued (task, frame slot) runs of `batch_group`, in call order.
    batch: Vec<(u32, u16)>,
    batch_group: usize,
    /// Per (group, task): the HBM words of an argument list past one frame.
    /// Per task: the HBM buffer of its spilled arguments and the words it
    /// holds.
    argv_buffers: BTreeMap<(usize, u32), (DeviceBuffer, Vec<u64>)>,
    in_flight: Option<InFlight>,
    /// Declared last: the held group releases the PCI function after every
    /// file above closes.
    hold: Option<Hold>,
}

impl RngdSession {
    pub(crate) fn open(mut config: DriverConfig) -> io::Result<Self> {
        group_names(config.pe_mask)?;
        if config.record.is_none() {
            config.record =
                Some(super::target::chip_dir(Path::new("/sys"), config.chip));
        }
        if config.ring_entries == 0
            || !config.ring_entries.is_power_of_two()
            || config.hbm_base < PE_MEMORY_BASE
            || !config.hbm_base.is_multiple_of(4096)
            || config.hbm_size == 0
            || !config.hbm_size.is_multiple_of(4096)
        {
            return Err(invalid("RNGD chip, ring and HBM window geometry"));
        }
        let dma_base = config.hbm_base;
        if dma_base
            .checked_add(config.hbm_size)
            .is_none_or(|end| end > HBM_BASE + config.device_bytes)
        {
            return Err(invalid("RNGD PDMA HBM extent"));
        }
        let open = |suffix: &str| {
            OpenOptions::new()
                .read(true)
                .write(true)
                .open(config.devfs.join(format!("npu{}{suffix}", config.chip)))
        };
        let management = open("mgmt")?;
        let channels = (0..8)
            .map(|channel| open(&format!("ch{channel}")))
            .collect::<io::Result<Vec<_>>>()?;
        let mut builder = IoUring::builder();
        if let Some(idle) = config.sq_thread_idle {
            builder.setup_sqpoll(idle);
        }
        let ring = builder.build(config.ring_entries)?;
        Ok(Self {
            config,
            management,
            channels,
            peers: None,
            groups: Vec::new(),
            ring,
            next_command: 1,
            arena_cursor: 0,
            shared_cursor: 0,
            shared_limit: 0,
            window_ready: false,
            bootstrap_ready: false,
            virtual_id: 0,
            peer_count: 1,
            pe_timing: ::wasm_direct_core::tracing::enabled!(
                ::wasm_direct_core::tracing::Level::DEBUG
            )
            .then_some((0, 0, 0)),
            task_timings: BTreeMap::new(),
            run_nanos: [0; 2],
            dma_totals: [0; 2],
            command_cache: BTreeMap::new(),
            programs: BTreeMap::new(),
            staging: None,
            huge: BTreeMap::new(),
            flushes: [0; 6],
            reported: (0, 0, 0),
            commands: [(0, 0); 3],
            batch: Vec::new(),
            batch_group: 0,
            argv_buffers: BTreeMap::new(),
            in_flight: None,
            hold: None,
        })
    }

    /// Keep the held group of the session's card alive for the session's
    /// lifetime.
    pub(crate) fn retain_lease(&mut self, hold: Hold) {
        self.hold = Some(hold);
    }

    pub(crate) fn config(&self) -> &DriverConfig {
        &self.config
    }

    pub(crate) fn group_count(&self) -> usize {
        self.groups.len()
    }

    pub(crate) fn group_mask(&self, group: usize) -> Option<u8> {
        self.groups.get(group).map(|item| item.mask)
    }

    /// Sleeps in the kernel until a completion arrives, at most until
    /// [`COMPLETION_LIMIT`] past `spinning`, the end of the caller's spin.
    /// A request still running then answers the PE report of every group
    /// this session holds.
    fn await_completion(&mut self, spinning: Instant) -> io::Result<()> {
        let deadline = spinning + COMPLETION_LIMIT - COMPLETION_SPIN;
        let left = deadline.saturating_duration_since(Instant::now());
        let timespec = types::Timespec::from(left);
        let arguments = types::SubmitArgs::new().timespec(&timespec);
        match self.ring.submitter().submit_with_args(1, &arguments) {
            Ok(_) => Ok(()),
            Err(failure) if failure.kind() == io::ErrorKind::Interrupted => {
                Ok(())
            }
            Err(failure)
                if failure.raw_os_error() == Some(libc::ETIME)
                    && !self.ring.completion().is_empty() =>
            {
                Ok(())
            }
            Err(failure) if failure.raw_os_error() == Some(libc::ETIME) => {
                let report = self
                    .groups
                    .iter()
                    .map(|group| {
                        self.boot_report(group.mask).map_or_else(
                            |failure| failure.to_string(),
                            |rows| rows.join("; "),
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(" | ");
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "no PE completion within {} s; PE report: {report}",
                        COMPLETION_LIMIT.as_secs()
                    ),
                ))
            }
            Err(failure) => Err(failure),
        }
    }

    /// Management SQE/CQE occupy two 124-byte halves of the ioctl argument.
    pub(crate) fn admin(
        &self,
        command: u32,
        payload: &[u32],
    ) -> io::Result<AdminReply> {
        if payload.len() > 29 {
            return Err(invalid("RNGD management payload"));
        }
        let mut words = [0u32; 62];
        words[0] = command;
        words[1] =
            u32::try_from(payload.len()).map_err(|_| invalid("admin count"))?;
        words[2..2 + payload.len()].copy_from_slice(payload);
        control(&self.management, 2, 248, words.as_mut_ptr().cast())?;
        let count = usize::try_from(words[32])
            .map_err(|_| invalid("management reply count"))?;
        if count > 29 {
            return Err(invalid("RNGD management reply extent"));
        }
        Ok(AdminReply {
            raw: words[31],
            data: words[33..33 + count].to_vec(),
        })
    }

    /// Map the stable arena for all selected PEs before opening their nodes.
    pub(crate) fn configure_window(&mut self) -> io::Result<()> {
        if !self.groups.is_empty() {
            return Err(invalid("ATU configuration precedes PE start"));
        }
        let mut packed = [0u8; 18];
        packed[1] = self.config.pe_mask;
        packed[2..10].copy_from_slice(&self.config.hbm_base.to_le_bytes());
        packed[10..18].copy_from_slice(&self.config.hbm_size.to_le_bytes());
        control(&self.management, 3, 18, packed.as_mut_ptr().cast())?;
        self.window_ready = true;
        Ok(())
    }

    /// Prepare each PE group and place the bootstrap image in every selected PE
    /// SPM.
    ///
    /// The secure ATU comes from the management CPU's TEE; NEC and PEC clocks
    /// from the own module's prepare ioctl; slice, TUC and tensor-DMA words and
    /// the SPM image from host stores through the BAR2 PE window.
    pub(crate) fn upload_bootstrap(&mut self, image: &[u8]) -> io::Result<()> {
        if image.is_empty() || !self.groups.is_empty() {
            return Err(invalid("PE bootstrap upload geometry"));
        }
        let window = PeWindow::open(self)?;
        self.ensure_boot_layout()?;
        for (mask, _) in group_names(self.config.pe_mask)? {
            super::management_atu::prepare(self, mask, self.virtual_id)
                .map_err(|error| {
                    io::Error::new(
                        error.kind(),
                        format!("PE ATU setup mask={mask:#x}: {error}"),
                    )
                })?;
            let mut reserved = [0u32; 8];
            let mut preparation = [0u8; 16];
            preparation[..4].copy_from_slice(
                &(u32::from(mask) | 0xc000_0000).to_le_bytes(),
            );
            preparation[4..8].copy_from_slice(&32u32.to_le_bytes());
            preparation[8..]
                .copy_from_slice(&(reserved.as_mut_ptr() as u64).to_le_bytes());
            // The firmware's PE initialization releases the NEC and PEC
            // clocks and resets under a 500 MHz PE frequency limit and then
            // restores the operating limit (commands 211 and 210).
            let operating = frequency_limit(self, None)?;
            frequency_limit(self, Some(PE_RELEASE_FREQUENCY))?;
            let copied = control(
                &self.channels[0],
                4,
                16,
                preparation.as_mut_ptr().cast(),
            )
            .map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("PE core preparation mask={mask:#x}: {error}"),
                )
            });
            frequency_limit(self, Some(operating))?;
            let copied = copied?;
            if copied != 32 {
                return Err(invalid("PE bootstrap SFR geometry extent"));
            }
            let controls = super::sfr::group_controls(self, mask, &reserved)
                .map_err(|error| {
                    io::Error::new(
                        error.kind(),
                        format!("PE group controls mask={mask:#x}: {error}"),
                    )
                })?;
            ::wasm_direct_core::tracing::info!(
                "Polytime PE group npu{} mask={mask:#x} virtual={} operating limit {operating} Hz reserved slices {:?} controls {:?} {}",
                self.config.chip,
                self.virtual_id,
                reserved,
                controls
                    .iter()
                    .flatten()
                    .map(|control| (
                        control.reserved_slice,
                        control.dma_base,
                        control.dma_enable
                    ))
                    .collect::<Vec<_>>(),
                super::sfr::ManagementBus::new(self)
                    .describe(mask)
                    .unwrap_or_else(|error| error.to_string())
            );
            for pe in 0..8u8 {
                if mask & (1 << pe) == 0 {
                    continue;
                }
                let bound = pe_bootstrap::bind_image(
                    image,
                    self.config.chip,
                    pe,
                    self.virtual_id,
                    self.peer_count,
                    mask,
                    &controls[usize::from(pe)].unwrap_or_default(),
                )
                .map_err(|message| {
                    io::Error::new(io::ErrorKind::InvalidInput, message)
                })?;
                let size = u32::try_from(bound.len())
                    .map_err(|_| invalid("PE bootstrap image size"))?;
                let mut packed = [0u8; 16];
                packed[..4].copy_from_slice(
                    &(u32::from(1u8 << pe) | 0x8000_0000).to_le_bytes(),
                );
                packed[4..8].copy_from_slice(&size.to_le_bytes());
                packed[8..]
                    .copy_from_slice(&(bound.as_ptr() as u64).to_le_bytes());
                let copied = control(
                    &self.channels[0],
                    4,
                    16,
                    packed.as_mut_ptr().cast(),
                )
                .map_err(|error| {
                    io::Error::new(
                        error.kind(),
                        format!("PE raw stage pe={pe}: {error}"),
                    )
                })?;
                if copied as usize != bound.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "PE bootstrap SRAM extent",
                    ));
                }
                window.place_image(self, pe, &bound).map_err(|error| {
                    io::Error::new(
                        error.kind(),
                        format!("PE window image pe={pe}: {error}"),
                    )
                })?;
            }
        }
        self.bootstrap_ready = true;
        self.write_record(super::target::FIRMWARE_SLOTS, &rngd_task_cells())?;
        Ok(())
    }

    /// Gives the own module the `boot_layout` descriptor of the release the
    /// card's management firmware runs: the store's descriptor of that
    /// release, else the one the architecture carries.
    fn ensure_boot_layout(&self) -> io::Result<()> {
        let Some(version) = self.record("fw_version") else {
            return Ok(());
        };
        let Some(release) =
            version.split_whitespace().next().map(str::to_owned)
        else {
            return Err(invalid("RNGD firmware release"));
        };
        let standing = self.record("boot_layout").unwrap_or_default();
        if standing
            .split_whitespace()
            .next()
            .and_then(|word| word.strip_prefix("release="))
            .is_some_and(|known| {
                !known.is_empty() && release.starts_with(known)
            })
        {
            return Ok(());
        }
        let object = crate::arch::furiosa::rngd::BOOT_LAYOUT_OBJECT
            .replace("{release}", &release);
        let stored = wasm_direct_fs::store::attached_or_default()
            .and_then(|store| store.read(&object).ok())
            .and_then(|bytes| String::from_utf8(bytes).ok());
        let layout = stored.or_else(|| crate::arch::furiosa::rngd::boot_layout(&release).map(str::to_owned))
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound,
                format!("firmware {release} has no boot layout: the store holds no {object}")))?;
        self.write_record("boot_layout", layout.trim())
    }

    /// Writes one record attribute of this session's card, when the session
    /// knows its management device.
    fn write_record(&self, name: &str, text: &str) -> io::Result<()> {
        let Some(dir) = &self.config.record else {
            return Ok(());
        };
        std::fs::write(dir.join(name), format!("{text}\n")).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("{}: {error}", dir.join(name).display()),
            )
        })
    }

    /// One record attribute of this session's card, as text.
    pub(crate) fn record(&self, name: &str) -> Option<String> {
        let dir = self.config.record.as_ref()?;
        std::fs::read_to_string(dir.join(name))
            .ok()
            .map(|text| text.trim().to_owned())
    }

    /// Node open registers the CQ and starts the authored PE image through the
    /// own driver.
    pub(crate) fn start_pe(&mut self) -> io::Result<()> {
        if !self.window_ready || !self.bootstrap_ready {
            return Err(invalid("PE start requires ATU and bootstrap"));
        }
        if !self.groups.is_empty() {
            return Ok(());
        }
        let mut groups = Vec::new();
        for (mask, name) in group_names(self.config.pe_mask)? {
            let pe = mask.trailing_zeros() as u8;
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(self.node_path(&name))?;
            let caps = control(&file, 0, 0, core::ptr::null_mut())?;
            if caps & 2 == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "PE command capability",
                ));
            }
            super::management_atu::set_run(self, mask, true).map_err(
                |error| {
                    io::Error::new(
                        error.kind(),
                        format!("PE secure run mask={mask:#x}: {error}"),
                    )
                },
            )?;
            let files = vec![(pe, file)];
            groups.push(PeGroup { mask, files });
        }
        self.groups = groups;
        for group in 0..self.groups.len() {
            if let Err(error) = self.init_runtime(group, 60_000) {
                let mask = self.groups[group].mask;
                let report = self.boot_report(mask).map_or_else(
                    |report| report.to_string(),
                    |rows| rows.join("; "),
                );
                return Err(io::Error::new(
                    error.kind(),
                    format!(
                        "PE runtime init mask={mask:#x}: {error}; {report}"
                    ),
                ));
            }
        }
        Ok(())
    }

    /// Boot stage, exception words and SQ indices each PE of `mask` published.
    pub(crate) fn boot_report(&self, mask: u8) -> io::Result<Vec<String>> {
        let window = PeWindow::open(self)?;
        let mut rows = (0..8u8)
            .filter(|pe| mask & (1 << pe) != 0)
            .map(|pe| {
                window.boot_report(
                    self,
                    pe,
                    self.virtual_id * 8 + u32::from(pe),
                )
            })
            .collect::<io::Result<Vec<_>>>()?;
        rows.push(format!(
            "atu_state {}",
            self.record("atu_state").unwrap_or_default()
        ));
        rows.push(format!(
            "secure atu {}",
            super::management_atu::dump_atu(self, mask).map_or_else(
                |error| error.to_string(),
                |text| text.lines().collect::<Vec<_>>().join(" | ")
            )
        ));
        rows.push(format!(
            "engines{}",
            super::sfr::ManagementBus::new(self)
                .engines(mask)
                .unwrap_or_else(|error| error.to_string())
        ));
        Ok(rows)
    }

    pub(crate) fn stop_pe(&mut self) {
        let _ = self.flush_runs();
        for group in &self.groups {
            let _ = super::management_atu::set_run(self, group.mask, false);
        }
        self.groups.clear();
    }

    /// Peer HBM descriptors carry a 32-bit offset within each remote window.
    pub(crate) fn reserve_shared_arena(&mut self) -> io::Result<()> {
        if self.peer_count == 1 {
            return Ok(());
        }
        if self.arena_cursor != 0 || self.config.hbm_base != PE_MEMORY_BASE {
            return Err(invalid(
                "peer HBM arena requires the common PF-local base before allocation",
            ));
        }
        self.shared_limit = self
            .config
            .hbm_size
            .min((1u64 << 32) - (PE_MEMORY_BASE - HBM_BASE));
        self.arena_cursor = self.shared_limit;
        Ok(())
    }

    pub(crate) fn allocate_shared(
        &mut self,
        bytes: u64,
        alignment: u64,
    ) -> io::Result<DeviceBuffer> {
        if self.peer_count == 1 {
            return self.allocate(bytes, alignment);
        }
        if bytes == 0 || alignment == 0 || !alignment.is_power_of_two() {
            return Err(invalid("shared HBM allocation geometry"));
        }
        let start = self
            .shared_cursor
            .checked_add(alignment - 1)
            .map(|value| value & !(alignment - 1))
            .ok_or_else(|| invalid("shared HBM alignment extent"))?;
        let end = start
            .checked_add(bytes)
            .ok_or_else(|| invalid("shared HBM allocation extent"))?;
        if end > self.shared_limit {
            return Err(io::Error::new(
                io::ErrorKind::OutOfMemory,
                "peer HBM window full",
            ));
        }
        self.shared_cursor = end;
        Ok(DeviceBuffer {
            address: PE_MEMORY_BASE + start,
            size: bytes,
        })
    }

    pub(crate) fn allocate(
        &mut self,
        bytes: u64,
        alignment: u64,
    ) -> io::Result<DeviceBuffer> {
        if bytes == 0 || alignment == 0 || !alignment.is_power_of_two() {
            return Err(invalid("HBM allocation geometry"));
        }
        let start = self
            .arena_cursor
            .checked_add(alignment - 1)
            .map(|value| value & !(alignment - 1))
            .ok_or_else(|| invalid("HBM alignment extent"))?;
        let end = start
            .checked_add(bytes)
            .ok_or_else(|| invalid("HBM allocation extent"))?;
        if end > self.config.hbm_size {
            return Err(io::Error::new(
                io::ErrorKind::OutOfMemory,
                "HBM resident arena full",
            ));
        }
        self.arena_cursor = end;
        Ok(DeviceBuffer {
            address: PE_MEMORY_BASE + start,
            size: bytes,
        })
    }

    pub(crate) fn dma_address(
        &self,
        address: u64,
        bytes: u64,
    ) -> io::Result<u64> {
        let offset = address
            .checked_sub(PE_MEMORY_BASE)
            .ok_or_else(|| invalid("PE HBM address"))?;
        if offset
            .checked_add(bytes)
            .is_none_or(|end| end > self.config.hbm_size)
        {
            return Err(invalid("PE HBM range"));
        }
        Ok(self.config.hbm_base + offset)
    }

    pub(crate) fn upload(
        &mut self,
        address: u64,
        bytes: &[u8],
    ) -> io::Result<()> {
        for (index, chunk) in bytes.chunks(32 * 1024 * 1024).enumerate() {
            let offset = (index as u64) * (32 * 1024 * 1024);
            let target = address
                .checked_add(offset)
                .ok_or_else(|| invalid("HBM upload address"))?;
            let transfer = DmaTransfer {
                src: chunk.as_ptr() as u64,
                dst: self.dma_address(target, chunk.len() as u64)?,
                len: chunk.len() as u64,
            };
            // The immutable source remains borrowed through its CQE.
            unsafe {
                self.scatter(0, DmaDirection::HostToDevice, &[transfer])?;
            }
        }
        Ok(())
    }

    pub(crate) fn download(
        &mut self,
        address: u64,
        bytes: &mut [u8],
    ) -> io::Result<()> {
        for (index, chunk) in bytes.chunks_mut(32 * 1024 * 1024).enumerate() {
            let offset = (index as u64) * (32 * 1024 * 1024);
            let source = address
                .checked_add(offset)
                .ok_or_else(|| invalid("HBM download address"))?;
            let transfer = DmaTransfer {
                src: self.dma_address(source, chunk.len() as u64)?,
                dst: chunk.as_mut_ptr() as u64,
                len: chunk.len() as u64,
            };
            // The exclusive destination remains borrowed through its CQE.
            unsafe {
                self.scatter(0, DmaDirection::DeviceToHost, &[transfer])?;
            }
        }
        Ok(())
    }

    pub(crate) fn upload_file(
        &mut self,
        address: u64,
        path: impl AsRef<Path>,
        file_offset: u64,
        len: u64,
    ) -> io::Result<()> {
        let mut file = File::open(path)?;
        file.seek(SeekFrom::Start(file_offset))?;
        let mut staging = vec![
            0u8;
            usize::try_from(len.min(32 * 1024 * 1024))
                .map_err(|_| invalid("file upload buffer"))?
        ];
        let mut offset = 0;
        while offset < len {
            let count =
                usize::try_from((len - offset).min(staging.len() as u64))
                    .map_err(|_| invalid("file upload extent"))?;
            file.read_exact(&mut staging[..count])?;
            self.upload(
                address
                    .checked_add(offset)
                    .ok_or_else(|| invalid("file upload address"))?,
                &staging[..count],
            )?;
            offset += count as u64;
        }
        Ok(())
    }

    /// Transfer addresses are local PDMA addresses returned by dma_address.
    /// Host pointer ranges remain owned by the caller through the CQE.
    ///
    /// # Safety
    /// Each host source is readable and each destination is exclusively
    /// writable for its descriptor's length through the complete submission.
    pub(crate) unsafe fn scatter(
        &mut self,
        channel: usize,
        direction: DmaDirection,
        transfers: &[DmaTransfer],
    ) -> io::Result<()> {
        if transfers.is_empty() {
            return Ok(());
        }
        self.note_flush(if matches!(direction, DmaDirection::DeviceToHost) {
            1
        } else {
            0
        });
        self.flush_runs()?;
        let fd = self
            .channels
            .get(channel)
            .ok_or_else(|| invalid("PDMA channel"))?
            .as_raw_fd();
        let total = transfers
            .iter()
            .try_fold(0u64, |total, item| total.checked_add(item.len))
            .ok_or_else(|| invalid("PDMA total extent"))?;
        if total >= (1u64 << 32) {
            return Err(invalid("PDMA request extent"));
        }
        if self.pe_timing.is_some() {
            match direction {
                DmaDirection::HostToDevice => self.dma_totals[0] += total,
                DmaDirection::DeviceToHost => self.dma_totals[1] += total,
            }
        }
        // A span inside one 2 MiB host page that a huge page backs whole,
        // its address agreeing with its device source modulo 64 B, lands in
        // place at full rate.
        let mut whole = Vec::new();
        let mut rest = Vec::new();
        let transfers = if matches!(direction, DmaDirection::DeviceToHost)
            && transfers.iter().any(|transfer| transfer.len >= STAGE_MIN)
        {
            for &transfer in transfers {
                if self.whole_huge(transfer) {
                    whole.push(transfer);
                } else {
                    rest.push(transfer);
                }
            }
            if whole.is_empty() {
                transfers
            } else {
                rest.as_slice()
            }
        } else {
            transfers
        };
        // Device-to-host spans in device order join one run where each
        // starts within STAGE_GAP of the run's end; a run of two spans or
        // more, or one span from STAGE_MIN, lands in the staging pages at
        // its device page offset as one transfer, then each span reaches its
        // destination from its offset in the run.
        let mut staged = Vec::new();
        let mut restaged = Vec::new();
        let transfers = if matches!(direction, DmaDirection::DeviceToHost)
            && (transfers.len() > 1
                || transfers.iter().any(|transfer| transfer.len >= STAGE_MIN))
        {
            if self.staging.is_none() {
                self.staging = Some(Staging::new()?);
            }
            let base = self
                .staging
                .as_ref()
                .map_or(0, |staging| staging.base as u64);
            let mut order = (0..transfers.len()).collect::<Vec<_>>();
            order.sort_unstable_by_key(|&index| transfers[index].src);
            let mut runs: Vec<(u64, u64, Vec<usize>)> = Vec::new();
            for index in order {
                let transfer = transfers[index];
                match runs.last_mut() {
                    Some(run)
                        if transfer.src >= run.1
                            && transfer.src - run.1 <= STAGE_GAP =>
                    {
                        run.1 = transfer.src + transfer.len;
                        run.2.push(index);
                    }
                    _ => runs.push((
                        transfer.src,
                        transfer.src + transfer.len,
                        vec![index],
                    )),
                }
            }
            let mut cursor = 0u64;
            for (start, end, members) in runs {
                let length = end - start;
                let slot = cursor.next_multiple_of(4096) + start % 4096;
                if (members.len() > 1 || length >= STAGE_MIN)
                    && slot + length <= STAGE_BYTES as u64
                {
                    for &member in &members {
                        let transfer = transfers[member];
                        staged.push((
                            transfer.dst,
                            base + slot + (transfer.src - start),
                            transfer.len,
                        ));
                    }
                    restaged.push(DmaTransfer {
                        src: start,
                        dst: base + slot,
                        len: length,
                    });
                    cursor = slot + length;
                } else {
                    restaged.extend(
                        members.iter().map(|&member| transfers[member]),
                    );
                }
            }
            if restaged.iter().map(|transfer| transfer.len).sum::<u64>()
                > STAGE_TOTAL.max(total)
            {
                staged.clear();
                transfers
            } else {
                restaged.as_slice()
            }
        } else {
            transfers
        };
        let joined;
        let transfers = if whole.is_empty() {
            transfers
        } else {
            joined = whole.iter().chain(transfers).copied().collect::<Vec<_>>();
            joined.as_slice()
        };
        let mut header = [0u8; 16];
        header[..8].copy_from_slice(&(transfers.len() as u64).to_le_bytes());
        header[8..].copy_from_slice(&(transfers.as_ptr() as u64).to_le_bytes());
        if self.config.direct_scatter && direction.opcode() <= 1 {
            control(
                &self.channels[channel],
                0x40 + direction.opcode() as u8,
                16,
                header.as_mut_ptr().cast(),
            )?;
        } else {
            self.command(fd, direction.opcode(), header)?;
        }
        for (destination, slot, length) in staged {
            // SAFETY: the caller hands each destination over for its length;
            // the staging slot holds the bytes the device just wrote.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    slot as *const u8,
                    destination as *mut u8,
                    length as usize,
                );
            }
        }
        Ok(())
    }

    /// Whether `transfer` lies inside one 2 MiB host page a huge page backs
    /// whole, its host address agreeing with its device source modulo 64 B.
    /// A page's first span asks the kernel to collapse it (`MADV_COLLAPSE`),
    /// and the page keeps the answer.
    fn whole_huge(&mut self, transfer: DmaTransfer) -> bool {
        let huge = HUGE_PAGE as u64;
        let page = transfer.dst - transfer.dst % huge;
        if transfer.len < STAGE_MIN
            || !(transfer.dst ^ transfer.src).is_multiple_of(64)
            || transfer.dst + transfer.len > page + huge
        {
            return false;
        }
        *self.huge.entry(page).or_insert_with(|| {
            // SAFETY: the caller hands the destination over through the
            // submission; collapsing keeps every byte of the page.
            unsafe {
                libc::madvise(page as *mut libc::c_void, HUGE_PAGE, 25) == 0 // MADV_COLLAPSE
            }
        })
    }

    /// The firmware reply fills the retained user buffer before the CQE.
    /// Its typed wire decoder determines the meaningful reply extent.
    pub(crate) fn pe_request(
        &mut self,
        group: usize,
        input: &[u8],
        reply_capacity: usize,
    ) -> io::Result<Vec<u8>> {
        if input.is_empty()
            || input.len() > MAX_PE_REQUEST
            || reply_capacity < input.len()
            || reply_capacity > MAX_PE_REPLY
        {
            return Err(invalid("PE request and reply extents"));
        }
        let requests = self
            .groups
            .get(group)
            .ok_or_else(|| invalid("PE group"))?
            .files
            .iter()
            .map(|(_, file)| (file.as_raw_fd(), input.to_vec()))
            .collect::<Vec<_>>();
        Ok(self.pe_batch(&requests, reply_capacity)?.remove(0))
    }

    pub(crate) fn init_runtime(
        &mut self,
        group: usize,
        timeout_millis: u64,
    ) -> io::Result<()> {
        let requests = self
            .groups
            .get(group)
            .ok_or_else(|| invalid("PE group"))?
            .files
            .iter()
            .map(|(pe, file)| {
                (
                    file.as_raw_fd(),
                    wire::init(
                        self.config.chip,
                        u32::from(*pe),
                        self.virtual_id,
                        timeout_millis,
                        self.config.cache_programs,
                    ),
                )
            })
            .collect::<Vec<_>>();
        for reply in self.pe_batch(&requests, 64)? {
            wire::reply(&reply, wire::INIT, 0)?;
        }
        self.command_cache.remove(&group);
        Ok(())
    }

    pub(crate) fn load_task(
        &mut self,
        group: usize,
        task_id: u32,
        program_address: u64,
        program_size: u32,
        entry_offset: u32,
    ) -> io::Result<()> {
        self.dma_address(program_address, u64::from(program_size))?;
        let frame =
            wire::load(task_id, program_address, program_size, entry_offset)?;
        let requests = self
            .groups
            .get(group)
            .ok_or_else(|| invalid("PE group"))?
            .files
            .iter()
            .map(|(_, file)| (file.as_raw_fd(), frame.clone()))
            .collect::<Vec<_>>();
        for reply in self.pe_batch(&requests, 32)? {
            wire::reply(&reply, wire::LOAD, task_id)?;
        }
        let programs = self.programs.entry(group).or_default();
        programs.sizes.insert(task_id, program_size);
        programs.placed.remove(&task_id);
        Ok(())
    }

    /// Keep the most run task programs in the lead PE's program cache.
    ///
    /// The PE copies a program into its cache on the task's first run while
    /// room is left and streams every other program before each run. Runs
    /// since the previous placement rank the loaded programs; the most run
    /// fill the two cache regions, and a layout that changes reaches the PE
    /// as PLACE frames. Each placement halves the run counts, so the ranking
    /// follows the recent calls.
    pub(crate) fn place_programs(&mut self) -> io::Result<()> {
        if let Some(totals) = self.pe_timing {
            // The window's flush and command counts restart at each report.
            let flushes = core::mem::take(&mut self.flushes);
            let commands = core::mem::take(&mut self.commands);
            let (calls, copying, running) = (
                totals.0 - self.reported.0,
                totals.1 - self.reported.1,
                totals.2 - self.reported.2,
            );
            ::wasm_direct_core::tracing::info!(
                "Polytime PE answer chip={} replies={calls} copy_us={} task_us={} flushes={flushes:?} commands={:?} placed={:?}",
                self.config.chip,
                copying / 25,
                running / 25,
                commands.map(|(count, nanos)| (count, nanos / 1000)),
                self.programs
                    .iter()
                    .map(|(group, programs)| (
                        *group,
                        programs
                            .placed
                            .iter()
                            .map(|(task, address)| (
                                *task,
                                *address,
                                programs.sizes.get(task).copied().unwrap_or(0)
                            ))
                            .collect::<Vec<_>>()
                    ))
                    .collect::<Vec<_>>()
            );
            if self.reported == (0, 0, 0) {
                ::wasm_direct_core::tracing::info!(
                    "Polytime PE programs chip={} {:?}",
                    self.config.chip,
                    self.programs
                        .iter()
                        .map(|(group, programs)| (
                            *group,
                            programs.sizes.clone()
                        ))
                        .collect::<Vec<_>>()
                );
            }
            self.reported = totals;
        }
        if !self.config.cache_programs {
            return Ok(());
        }
        let regions = pe_bootstrap::PROGRAM_CACHE_REGIONS;
        let page = |size: u32| size.div_ceil(4096) * 4096;
        for group in 0..self.groups.len() {
            let Some(programs) = self.programs.get_mut(&group) else {
                continue;
            };
            let mut ranked = programs
                .calls
                .iter()
                .filter(|&(_, &calls)| calls > 0)
                .filter_map(|(&task, &calls)| {
                    programs
                        .sizes
                        .get(&task)
                        .map(|&size| (calls, page(size), task))
                })
                .collect::<Vec<_>>();
            ranked.sort_by(|left, right| {
                right
                    .0
                    .cmp(&left.0)
                    .then(left.1.cmp(&right.1))
                    .then(left.2.cmp(&right.2))
            });
            let mut free = regions.map(|(start, end)| end - start);
            let mut chosen = [Vec::new(), Vec::new()];
            for &(_, bytes, task) in &ranked {
                if let Some(region) =
                    (0..regions.len()).find(|&region| free[region] >= bytes)
                {
                    free[region] -= bytes;
                    chosen[region].push((task, bytes));
                }
            }
            // One chosen set has one layout: addresses follow task order per
            // region.
            let mut layout = BTreeMap::new();
            for (region, members) in chosen.iter_mut().enumerate() {
                members.sort_unstable();
                let mut cursor = regions[region].0;
                for &(task, bytes) in members.iter() {
                    layout.insert(task, cursor);
                    cursor += bytes;
                }
            }
            for calls in programs.calls.values_mut() {
                *calls /= 2;
            }
            if layout == programs.placed {
                continue;
            }
            let entries = programs
                .sizes
                .keys()
                .map(|&task| (task, layout.get(&task).copied().unwrap_or(0)))
                .collect::<Vec<_>>();
            programs.placed = layout;
            for chunk in entries.chunks(wire::BATCH_LIMIT) {
                let frame = wire::place(chunk)?;
                let reply = self.pe_request(group, &frame, frame.len())?;
                wire::reply(&reply, wire::PLACE, 0)?;
            }
        }
        Ok(())
    }

    pub(crate) fn run_task(
        &mut self,
        group: usize,
        task_id: u32,
        argv: &[u64],
    ) -> io::Result<()> {
        self.run_tasks(&[(group, task_id, argv)])
    }

    pub(crate) fn copy_hbm_many(
        &mut self,
        transfers: &[(u64, u64, u64)],
    ) -> io::Result<()> {
        for &(source, destination, bytes) in transfers {
            self.dma_address(source, bytes)?;
            self.dma_address(destination, bytes)?;
        }
        self.copy_records(0, transfers)
    }

    /// COPY frames of `transfers` on the lead PE of `group`, endpoints as
    /// the PE addresses them.
    fn copy_records(
        &mut self,
        group: usize,
        transfers: &[(u64, u64, u64)],
    ) -> io::Result<()> {
        for chunk in
            transfers.chunks((MAX_PE_REQUEST - wire::HEADER_BYTES) / 24)
        {
            let request = wire::copy(chunk);
            let reply = self.pe_request(group, &request, request.len())?;
            wire::reply(&reply, wire::COPY, 0)?;
        }
        Ok(())
    }

    /// Every cluster lead receives its Run before any CQE is awaited.
    pub(crate) fn run_tasks(
        &mut self,
        tasks: &[(usize, u32, &[u64])],
    ) -> io::Result<()> {
        self.run_tasks_with_copies(tasks, &[])
    }

    /// An argument list past one frame: its words land in the task's HBM
    /// buffer, and the frame carries `[ARGV_MARKER, count]` with one copy
    /// record that moves the words to `wire::ARGV_AREA` before the task.
    fn spill_argv(
        &mut self,
        group: usize,
        task: u32,
        argv: &[u64],
    ) -> io::Result<Option<SpilledArgv>> {
        if argv.len() <= wire::FRAME_ARGV {
            return Ok(None);
        }
        if argv.len() > wire::ARGV_LIMIT {
            return Err(invalid("argument words past the PE argument area"));
        }
        let (buffer, held) = match self.argv_buffers.get(&(group, task)) {
            Some((buffer, words)) => (*buffer, words.as_slice() == argv),
            None => {
                let buffer =
                    self.allocate((wire::ARGV_LIMIT * 8) as u64, 256)?;
                self.argv_buffers
                    .insert((group, task), (buffer, Vec::new()));
                (buffer, false)
            }
        };
        let bytes = (argv.len() * 8) as u64;
        // The buffer keeps the words of the task's last upload.
        if !held {
            let words = argv
                .iter()
                .flat_map(|word| word.to_le_bytes())
                .collect::<Vec<_>>();
            if let Some((_, held)) = self.argv_buffers.get_mut(&(group, task)) {
                held.clear();
            }
            self.upload(buffer.address, &words)?;
            if let Some((_, held)) = self.argv_buffers.get_mut(&(group, task)) {
                held.extend_from_slice(argv);
            }
        }
        Ok(Some((
            vec![wire::ARGV_MARKER, argv.len() as u64],
            (buffer.address, wire::ARGV_AREA, bytes),
        )))
    }

    /// The upload of task `task`'s spilled arguments as one host-to-device
    /// transfer from `words`, which the caller joins to a batch of its own
    /// and holds until that batch completes; `None` when the arguments fit
    /// one frame or the task's buffer holds them already.
    pub(crate) fn argv_transfer(
        &mut self,
        group: usize,
        task: u32,
        argv: &[u64],
        words: &mut Vec<u8>,
    ) -> io::Result<Option<DmaTransfer>> {
        if argv.len() <= wire::FRAME_ARGV || argv.len() > wire::ARGV_LIMIT {
            return Ok(None);
        }
        let buffer = match self.argv_buffers.get_mut(&(group, task)) {
            Some((_, held)) if held.as_slice() == argv => return Ok(None),
            Some((buffer, held)) => {
                held.clear();
                *buffer
            }
            None => {
                let buffer =
                    self.allocate((wire::ARGV_LIMIT * 8) as u64, 256)?;
                self.argv_buffers
                    .insert((group, task), (buffer, Vec::new()));
                buffer
            }
        };
        words.clear();
        words.extend(argv.iter().flat_map(|word| word.to_le_bytes()));
        Ok(Some(DmaTransfer {
            src: words.as_ptr() as u64,
            dst: self.dma_address(buffer.address, words.len() as u64)?,
            len: words.len() as u64,
        }))
    }

    /// Task `task`'s argument buffer holds `argv` once the batch that
    /// carried its [`Self::argv_transfer`] completed.
    pub(crate) fn hold_argv(&mut self, group: usize, task: u32, argv: &[u64]) {
        if let Some((_, held)) = self.argv_buffers.get_mut(&(group, task)) {
            held.clear();
            held.extend_from_slice(argv);
        }
    }

    pub(crate) fn run_tasks_with_copies(
        &mut self,
        tasks: &[(usize, u32, &[u64])],
        transfers: &[(u64, u64, u64)],
    ) -> io::Result<()> {
        let started = self.pe_timing.is_some().then(Instant::now);
        for &(source, destination, bytes) in transfers {
            self.dma_address(source, bytes)?;
            self.dma_address(destination, bytes)?;
        }
        // Argument lists past one frame reach the PE through a copy record
        // into its argument area.
        let mut spilled = Vec::new();
        for &(group, task, argv) in tasks {
            spilled.push(self.spill_argv(group, task, argv)?);
        }
        let owned = tasks
            .iter()
            .zip(&spilled)
            .map(|(&(group, task, argv), spilled)| {
                (
                    group,
                    task,
                    spilled.as_ref().map_or_else(
                        || argv.to_vec(),
                        |(words, _)| words.clone(),
                    ),
                )
            })
            .collect::<Vec<_>>();
        let tasks = owned
            .iter()
            .map(|(group, task, argv)| (*group, *task, argv.as_slice()))
            .collect::<Vec<_>>();
        let records = spilled
            .iter()
            .flatten()
            .map(|(_, record)| *record)
            .collect::<Vec<_>>();
        let combined = tasks.len() == 1
            && self
                .groups
                .get(tasks[0].0)
                .is_some_and(|group| group.files.len() == 1)
            && 24
                + tasks[0].2.len() * 8
                + (transfers.len() + records.len()) * 24
                <= MAX_PE_REQUEST;
        let joined = transfers
            .iter()
            .chain(&records)
            .copied()
            .collect::<Vec<_>>();
        // Each task of a several-task run copies its own spilled
        // arguments on its group's PEs before it runs; the transfers every
        // task reads complete first.
        let copies: &[(u64, u64, u64)] = if combined {
            &joined
        } else {
            self.copy_hbm_many(transfers)?;
            &[]
        };
        let tasks = tasks.as_slice();
        let mut requests = Vec::new();
        let mut owners = Vec::new();
        let mut capacity = wire::REPLY_BYTES + 16;
        for (&(group, task, argv), spilled) in tasks.iter().zip(&spilled) {
            let copies = match spilled {
                Some((_, record)) if !combined => core::slice::from_ref(record),
                _ => copies,
            };
            *self
                .programs
                .entry(group)
                .or_default()
                .calls
                .entry(task)
                .or_default() += 1;
            let mut frame = wire::run_copies(task, argv, copies)?;
            let cache = self.command_cache.entry(group).or_default();
            if let Some(&slot) = cache.frames.get(&frame) {
                frame = wire::run_cached(task, slot);
            } else if cache.bytes + frame.len() <= wire::COMMAND_CACHE_BYTES {
                let slot = (cache.bytes / 8 + 1) as u16;
                cache.bytes += frame.len();
                cache.frames.insert(frame.clone(), slot);
                frame[6..8].copy_from_slice(&slot.to_le_bytes());
            }
            capacity = capacity.max(frame.len());
            for (_, file) in &self
                .groups
                .get(group)
                .ok_or_else(|| invalid("PE group"))?
                .files
            {
                requests.push((file.as_raw_fd(), frame.clone()));
                owners.push((
                    group,
                    task,
                    if copies.is_empty() {
                        wire::RUN
                    } else {
                        wire::RUN_COPIES
                    },
                ));
            }
        }
        let prepared = started.map(|started| (started, Instant::now()));
        let replies = self.pe_batch(&requests, capacity)?;
        if let Some((started, prepared)) = prepared {
            self.run_nanos[0] += (prepared - started).as_nanos() as u64;
            self.run_nanos[1] += prepared.elapsed().as_nanos() as u64;
        }
        for (reply, (group, task, operation)) in replies.iter().zip(owners) {
            if let Err(error) = wire::reply(reply, operation, task) {
                let report = self
                    .group_mask(group)
                    .map(|mask| {
                        self.boot_report(mask).map_or_else(
                            |failure| failure.to_string(),
                            |rows| rows.join("; "),
                        )
                    })
                    .unwrap_or_default();
                return Err(io::Error::new(
                    error.kind(),
                    format!("{error}; PE report: {report}"),
                ));
            }
            if let Some((calls, copying, running)) = &mut self.pe_timing {
                *calls += 1;
                let copy =
                    u64::from_le_bytes(reply[16..24].try_into().unwrap());
                let run = u64::from_le_bytes(reply[24..32].try_into().unwrap());
                *copying += copy;
                *running += run;
                let task_time = self.task_timings.entry(task).or_default();
                task_time.0 += 1;
                task_time.1 += copy;
                task_time.2 += run;
                if *calls % 64 == 0 {
                    ::wasm_direct_core::tracing::info!(
                        "Polytime PE timing chip={} calls={} copy_us={} task_us={} prelude_us={} batch_us={} h2d_bytes={} d2h_bytes={} hbm_bytes={} task_ticks={:?}",
                        self.config.chip,
                        calls,
                        *copying / 25,
                        *running / 25,
                        self.run_nanos[0] / 1000,
                        self.run_nanos[1] / 1000,
                        self.dma_totals[0],
                        self.dma_totals[1],
                        self.arena_cursor,
                        self.task_timings
                    );
                }
            }
        }
        Ok(())
    }

    fn pe_batch(
        &mut self,
        requests: &[(RawFd, Vec<u8>)],
        capacity: usize,
    ) -> io::Result<Vec<Vec<u8>>> {
        if requests.is_empty() {
            return Ok(Vec::new());
        }
        self.note_flush(2);
        self.flush_runs()?;
        if capacity > MAX_PE_REPLY
            || requests.len() as u32 > self.config.ring_entries
            || requests.iter().any(|(_, frame)| {
                frame.is_empty()
                    || frame.len() > MAX_PE_REQUEST
                    || frame.len() > capacity
            })
        {
            return Err(invalid("PE batch geometry"));
        }
        let first_id = self.next_command;
        self.next_command = first_id
            .checked_add(requests.len() as u64)
            .ok_or_else(|| invalid("PE batch command sequence"))?;
        let mut buffers = requests
            .iter()
            .map(|(_, input)| {
                let mut buffer = vec![0; capacity];
                buffer[..input.len()].copy_from_slice(input);
                buffer
            })
            .collect::<Vec<_>>();
        if self.config.direct_pe && requests.len() == 1 {
            let (fd, input) = &requests[0];
            let mut header = [0u8; 16];
            header[..8].copy_from_slice(
                &(buffers[0].as_mut_ptr() as u64).to_le_bytes(),
            );
            header[8..10].copy_from_slice(&(capacity as u16).to_le_bytes());
            header[10..12].copy_from_slice(&(input.len() as u16).to_le_bytes());
            let result = unsafe {
                libc::ioctl(*fd, request(0x42, 16), header.as_mut_ptr())
            };
            if result < 0 {
                return Err(io::Error::last_os_error());
            }
            return Ok(buffers);
        }
        let entries = requests
            .iter()
            .zip(&mut buffers)
            .enumerate()
            .map(|(index, ((fd, input), buffer))| {
                let mut header = [0u8; 16];
                header[..8].copy_from_slice(
                    &(buffer.as_mut_ptr() as u64).to_le_bytes(),
                );
                header[8..10].copy_from_slice(&(capacity as u16).to_le_bytes());
                header[10..12]
                    .copy_from_slice(&(input.len() as u16).to_le_bytes());
                opcode::UringCmd16::new(types::Fd(*fd), 0)
                    .cmd(header)
                    .build()
                    .user_data(first_id + index as u64)
            })
            .collect::<Vec<_>>();
        unsafe { self.ring.submission().push_multiple(&entries) }.map_err(
            |_| {
                io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "PE submission queue capacity",
                )
            },
        )?;
        let mut remaining = requests.len();
        let mut complete = vec![false; remaining];
        let mut error = None;
        loop {
            match self.ring.submit() {
                Ok(_) => break,
                Err(failure)
                    if failure.kind() == io::ErrorKind::Interrupted =>
                {
                    continue;
                }
                Err(failure) => return Err(failure),
            }
        }
        let spinning = Instant::now() + COMPLETION_SPIN;
        while remaining > 0 {
            for done in self.ring.completion() {
                let index = done
                    .user_data()
                    .checked_sub(first_id)
                    .and_then(|value| usize::try_from(value).ok())
                    .filter(|index| *index < complete.len())
                    .ok_or_else(|| invalid("PE batch CQE identity"))?;
                if complete[index] {
                    return Err(invalid("PE batch repeated CQE"));
                }
                complete[index] = true;
                remaining -= 1;
                if done.result() < 0 && error.is_none() {
                    error = Some(io::Error::from_raw_os_error(-done.result()));
                }
            }
            if remaining > 0 {
                if Instant::now() < spinning {
                    core::hint::spin_loop();
                } else {
                    self.await_completion(spinning)?;
                }
            }
        }
        if let Some(error) = error {
            Err(error)
        } else {
            Ok(buffers)
        }
    }

    /// Run one task after its HBM `copies`, queued behind the session's
    /// earlier queued runs when the PE remembers its frame. A queued run
    /// starts with the next RUN_BATCH the session submits while no batch
    /// runs; the PE performs the copies of each entry right before its task,
    /// so they follow every earlier queued run. Every other device operation
    /// first completes every queued run.
    pub(crate) fn queue_task(
        &mut self,
        group: usize,
        task: u32,
        argv: &[u64],
        copies: &[(u64, u64, u64)],
    ) -> io::Result<()> {
        let single = self
            .groups
            .get(group)
            .is_some_and(|item| item.files.len() == 1);
        let Some(frame) = wire::run_copies(task, argv, copies)
            .ok()
            .filter(|_| self.config.batch_runs && single)
        else {
            return self.run_tasks_with_copies(&[(group, task, argv)], copies);
        };
        let Some(slot) = self
            .command_cache
            .get(&group)
            .and_then(|cache| cache.frames.get(&frame))
            .copied()
        else {
            // The first run of a frame goes alone and leaves it remembered.
            return self.run_tasks_with_copies(&[(group, task, argv)], copies);
        };
        if !self.batch.is_empty() && self.batch_group != group {
            self.flush_runs()?;
        }
        if self.batch.len() == wire::BATCH_LIMIT {
            self.flush_runs()?;
        }
        self.batch_group = group;
        self.batch.push((task, slot));
        *self
            .programs
            .entry(group)
            .or_default()
            .calls
            .entry(task)
            .or_default() += 1;
        // An idle PE takes the queue at once; a running batch keeps it.
        if self.in_flight.is_none() || self.reap_batch(false)? {
            if self.pe_timing.is_some() {
                self.flushes[5] += 1;
            }
            self.submit_batch()?;
        }
        Ok(())
    }

    /// Count one device operation that completes queued runs first, by `cause`.
    pub(crate) fn note_flush(&mut self, cause: usize) {
        if self.pe_timing.is_some()
            && (self.in_flight.is_some() || !self.batch.is_empty())
        {
            self.flushes[cause] += 1;
        }
    }

    /// Complete the running batch and every queued run.
    pub(crate) fn flush_runs(&mut self) -> io::Result<()> {
        if self.in_flight.is_some() {
            self.reap_batch(true)?;
        }
        if self.batch.is_empty() {
            return Ok(());
        }
        self.submit_batch()?;
        self.reap_batch(true)?;
        Ok(())
    }

    fn submit_batch(&mut self) -> io::Result<()> {
        if self.batch.is_empty() {
            return Ok(());
        }
        let frame = wire::run_batch(&self.batch)?;
        let fd = self
            .groups
            .get(self.batch_group)
            .and_then(|group| group.files.first())
            .ok_or_else(|| invalid("PE batch group"))?
            .1
            .as_raw_fd();
        let capacity = wire::REPLY_BYTES + 16;
        let mut reply = vec![0u8; capacity.max(frame.len())];
        reply[..frame.len()].copy_from_slice(&frame);
        let id = self.next_command;
        self.next_command = id
            .checked_add(1)
            .ok_or_else(|| invalid("PE batch command sequence"))?;
        let mut header = [0u8; 16];
        header[..8].copy_from_slice(&(reply.as_mut_ptr() as u64).to_le_bytes());
        header[8..10].copy_from_slice(&(reply.len() as u16).to_le_bytes());
        header[10..12].copy_from_slice(&(frame.len() as u16).to_le_bytes());
        let entry = opcode::UringCmd16::new(types::Fd(fd), 0)
            .cmd(header)
            .build()
            .user_data(id);
        // The reply buffer stays owned by `in_flight` until its CQE.
        unsafe { self.ring.submission().push(&entry) }.map_err(|_| {
            io::Error::new(
                io::ErrorKind::WouldBlock,
                "PE batch submission queue",
            )
        })?;
        loop {
            match self.ring.submit() {
                Ok(_) => break,
                Err(failure)
                    if failure.kind() == io::ErrorKind::Interrupted =>
                {
                    continue;
                }
                Err(failure) => return Err(failure),
            }
        }
        self.batch.clear();
        self.in_flight = Some(InFlight { id, reply });
        Ok(())
    }

    /// Reap the running batch: `wait` spins until its CQE; otherwise one
    /// look. Answers whether no batch runs any more.
    fn reap_batch(&mut self, wait: bool) -> io::Result<bool> {
        let Some(id) = self.in_flight.as_ref().map(|flight| flight.id) else {
            return Ok(true);
        };
        let spinning = Instant::now() + COMPLETION_SPIN;
        let result = loop {
            if let Some(done) = self.ring.completion().next() {
                if done.user_data() != id {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "PE batch CQE identity",
                    ));
                }
                break done.result();
            }
            if !wait {
                return Ok(false);
            }
            if Instant::now() < spinning {
                core::hint::spin_loop();
            } else {
                self.await_completion(spinning)?;
            }
        };
        let flight = self
            .in_flight
            .take()
            .ok_or_else(|| invalid("PE batch flight"))?;
        if result < 0 {
            return Err(io::Error::from_raw_os_error(-result));
        }
        if let Err(error) = wire::reply(&flight.reply, wire::RUN_BATCH, 0) {
            let report = self
                .group_mask(self.batch_group)
                .map(|mask| {
                    self.boot_report(mask).map_or_else(
                        |failure| failure.to_string(),
                        |rows| rows.join("; "),
                    )
                })
                .unwrap_or_default();
            return Err(io::Error::new(
                error.kind(),
                format!("{error}; PE batch report: {report}"),
            ));
        }
        if let Some((calls, copying, running)) = &mut self.pe_timing {
            let copy =
                u64::from_le_bytes(flight.reply[16..24].try_into().unwrap());
            let run =
                u64::from_le_bytes(flight.reply[24..32].try_into().unwrap());
            *calls += 1;
            *copying += copy;
            *running += run;
            let batch = self.task_timings.entry(0).or_default();
            batch.0 += 1;
            batch.1 += copy;
            batch.2 += run;
        }
        Ok(true)
    }

    pub(crate) fn set_peer_group(
        &mut self,
        local_file_id: u32,
        ats: bool,
        remotes: &mut [PeerDescriptor],
    ) -> io::Result<()> {
        if remotes.len() > PEER_REMOTES || !self.groups.is_empty() {
            return Err(invalid("peer group membership"));
        }
        if self.peers.is_none() {
            self.peers = Some(
                OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(self.node_path("dmar"))?,
            );
        }
        let mut packed = [0u8; 200];
        packed[..4].copy_from_slice(&local_file_id.to_le_bytes());
        packed[4..6].copy_from_slice(&u16::from(ats).to_le_bytes());
        packed[6..8].copy_from_slice(&(remotes.len() as u16).to_le_bytes());
        for (index, peer) in remotes.iter().enumerate() {
            let start = 8 + index * 24;
            packed[start..start + 4]
                .copy_from_slice(&peer.file_id.to_le_bytes());
            packed[start + 4..start + 8]
                .copy_from_slice(&peer.npu_id.to_le_bytes());
            packed[start + 8..start + 16]
                .copy_from_slice(&peer.dram_addr.to_le_bytes());
            packed[start + 16..start + 24]
                .copy_from_slice(&peer.dram_size.to_le_bytes());
        }
        control(
            self.peers.as_ref().unwrap(),
            5,
            200,
            packed.as_mut_ptr().cast(),
        )?;
        self.virtual_id = remotes
            .iter()
            .filter(|peer| peer.file_id < local_file_id)
            .count() as u32;
        self.peer_count = remotes.len() as u32 + 1;
        for (index, peer) in remotes.iter_mut().enumerate() {
            let start = 8 + index * 24;
            peer.dram_addr = u64::from_le_bytes(
                packed[start + 8..start + 16].try_into().unwrap(),
            );
            peer.dram_size = u64::from_le_bytes(
                packed[start + 16..start + 24].try_into().unwrap(),
            );
        }
        Ok(())
    }

    fn node_path(&self, suffix: &str) -> PathBuf {
        self.config
            .devfs
            .join(format!("npu{}{suffix}", self.config.chip))
    }

    fn command(
        &mut self,
        fd: RawFd,
        opcode: u32,
        header: [u8; 16],
    ) -> io::Result<i32> {
        self.note_flush(3);
        self.flush_runs()?;
        let id = self.next_command;
        self.next_command = self
            .next_command
            .checked_add(1)
            .ok_or_else(|| invalid("RNGD command sequence"))?;
        let entry = opcode::UringCmd16::new(types::Fd(fd), opcode)
            .cmd(header)
            .build()
            .user_data(id);
        let submitted = self.pe_timing.map(|_| Instant::now());
        // One mutable session owns the ring and the addressed request buffers.
        unsafe { self.ring.submission().push(&entry) }.map_err(|_| {
            io::Error::new(
                io::ErrorKind::WouldBlock,
                "RNGD submission queue full",
            )
        })?;
        loop {
            match self.ring.submit() {
                Ok(_) => break,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                    continue;
                }
                Err(error) => return Err(error),
            }
        }
        let spinning = Instant::now() + COMPLETION_SPIN;
        loop {
            if let Some(done) = self.ring.completion().next() {
                if done.user_data() != id {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "RNGD CQE command identity",
                    ));
                }
                let result = done.result();
                if let (Some(submitted), Some(entry)) =
                    (submitted, self.commands.get_mut(opcode as usize))
                {
                    entry.0 += 1;
                    entry.1 += submitted.elapsed().as_nanos() as u64;
                }
                return if result < 0 {
                    Err(io::Error::from_raw_os_error(-result))
                } else {
                    Ok(result)
                };
            }
            if Instant::now() < spinning {
                core::hint::spin_loop();
            } else {
                self.await_completion(spinning)?;
            }
        }
    }
}

impl Drop for RngdSession {
    fn drop(&mut self) {
        self.stop_pe();
        if let Some(file) = self.peers.as_ref() {
            let _ = control(file, 6, 0, core::ptr::null_mut());
        }
    }
}

/// Reads (`None`, command 211) or sets (command 210) the all-PE frequency
/// limit in Hz.
fn frequency_limit(
    session: &RngdSession,
    value: Option<u32>,
) -> io::Result<u32> {
    let reply = match value {
        Some(hz) => session.admin(210, &[hz])?,
        None => session.admin(211, &[])?,
    };
    let status = (reply.raw >> 16) as u16 as i16;
    if status != 0 {
        return Err(io::Error::from_raw_os_error(-i32::from(status)));
    }
    match value {
        Some(hz) => Ok(hz),
        None => reply
            .data
            .first()
            .copied()
            .ok_or_else(|| invalid("PE frequency limit reply")),
    }
}

fn group_names(mask: u8) -> io::Result<Vec<(u8, String)>> {
    let groups = match mask {
        0 => return Err(invalid("PE mask")),
        0x03 => vec![(mask, "pe0-1".to_owned())],
        0x0f => vec![(mask, "pe0-3".to_owned())],
        0xf0 => vec![(mask, "pe4-7".to_owned())],
        0xff => vec![(0x0f, "pe0-3".to_owned()), (0xf0, "pe4-7".to_owned())],
        value if value.is_power_of_two() => {
            vec![(mask, format!("pe{}", value.trailing_zeros()))]
        }
        _ => return Err(invalid("PE group node geometry")),
    };
    Ok(groups)
}

/// The PE task cells the own PE runtime image installs, as the
/// `firmware_slots` record text the compiler's target reads.
fn rngd_task_cells() -> String {
    crate::arch::furiosa::rngd::firmware_table().text()
}

/// A spilled argument list: the frame words `[ARGV_MARKER, count]` and the
/// copy record `(source, destination, bytes)` that moves the words.
type SpilledArgv = (Vec<u64>, (u64, u64, u64));
