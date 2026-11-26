//! SQL requests and responses over a mapped ePipe arena.

use alloc::{format, rc::Rc, vec::Vec};
use core::ptr::NonNull;
use std::{
    fs::{File, OpenOptions},
    io,
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::Path,
    thread,
    time::Duration,
};

use io_uring::{IoUring, opcode, types};
use portable_atomic::{AtomicU64, Ordering};
#[cfg(feature = "subring-rdma")]
use wasm_direct_core::primitive::Primitive;
use wasm_direct_core::primitive::{ShortPrimitive, U64Primitive};

use crate::{
    Engine, consts,
    consts::transport::Command,
    query::RingContext,
    subring::{Arena, Entry, Payload, SubRing, Transfer},
    subring_device::{self as accelerator, ComparisonDevice},
    subring_sql::{self, *},
};
#[cfg(feature = "subring-rdma")]
pub use crate::{
    rdma::Configuration as RdmaConfiguration,
    subring_storage::Configuration as FileConfiguration,
};

fn fault(error: impl core::fmt::Display) -> io::Error {
    io::Error::other(format!("{error}"))
}

pub enum Reply {
    Shared(Payload),
    Assembled(Vec<u8>),
}

impl Reply {
    pub fn bytes(&self) -> &[u8] {
        match self {
            Self::Shared(payload) => payload.bytes(),
            Self::Assembled(bytes) => bytes,
        }
    }
}

struct Mapping {
    address: NonNull<u8>,
    length: usize,
    file: File,
}

impl Mapping {
    fn open(path: &Path, length: usize, create: bool) -> io::Result<Rc<Self>> {
        if length < PREFIX
            || length > isize::MAX.unsigned_abs()
            || !length.is_multiple_of(PREFIX)
        {
            return Err(fault(
                "Mapping requires a page-aligned bounded extent",
            ));
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(create)
            .mode(0o600)
            .open(path)?;
        if create {
            file.set_len(length.to_u64())?;
        }
        Self::map(file, length)
    }

    fn map(file: File, length: usize) -> io::Result<Rc<Self>> {
        if length < PREFIX
            || length > isize::MAX.unsigned_abs()
            || !length.is_multiple_of(PREFIX)
        {
            return Err(fault(
                "Mapping requires a page-aligned bounded extent",
            ));
        }
        let alignment = length
            .checked_next_power_of_two()
            .ok_or_else(|| fault("Mapping alignment exceeds address space"))?;
        let extent = length
            .checked_add(alignment)
            .filter(|extent| *extent <= isize::MAX.unsigned_abs())
            .ok_or_else(|| fault("Mapping extent exceeds address space"))?;
        // Both mappings preserve every chunk's alignment while their virtual
        // addresses remain independent. The temporary reservation uses no RAM.
        let reservation = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                extent,
                consts::PROT_NONE,
                consts::MAP_PRIVATE
                    | consts::MAP_ANONYMOUS
                    | consts::MAP_NORESERVE,
                -1,
                0,
            )
        };
        if reservation == consts::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let prefix = reservation.cast::<u8>().align_offset(alignment);
        let aligned = unsafe { reservation.cast::<u8>().add(prefix) };
        let address = unsafe {
            libc::mmap(
                aligned.cast(),
                length,
                consts::PROT_READ | consts::PROT_WRITE,
                consts::MAP_SHARED | consts::MAP_FIXED,
                file.as_raw_fd(),
                0,
            )
        };
        if address == consts::MAP_FAILED {
            let error = io::Error::last_os_error();
            unsafe {
                libc::munmap(reservation, extent);
            }
            return Err(error);
        }
        unsafe {
            if prefix != 0 {
                libc::munmap(reservation, prefix);
            }
            let suffix = extent - prefix - length;
            if suffix != 0 {
                libc::munmap(aligned.add(length).cast(), suffix);
            }
        }
        let address = NonNull::new(address.cast())
            .ok_or_else(|| fault("Mapping requires an address"))?;
        Ok(Rc::new(Self {
            address,
            length,
            file,
        }))
    }

    fn word(&self, index: usize) -> &AtomicU64 {
        assert!(index < self.length / core::mem::size_of::<AtomicU64>());
        unsafe { &*self.address.as_ptr().cast::<AtomicU64>().add(index) }
    }

    fn signal(&self) -> io::Result<Option<usize>> {
        let files =
            usize::try_from(self.word(FILE_COUNT).load(Ordering::Relaxed))
                .map_err(fault)?;
        if control_extent(files)
            .filter(|extent| *extent < self.length)
            .is_none()
        {
            return Err(fault(
                "Signal directory requires an admitted control extent",
            ));
        }
        let base = signal_base(files);
        match self.word(base + SIGNAL_MODE).load(Ordering::Acquire) {
            0 => Ok(None),
            1 | 2 => Ok(Some(base)),
            _ => Err(fault("Signal directory requires a registered mode")),
        }
    }

    fn bind(&self, offset: usize, length: usize, node: u16) -> io::Result<()> {
        let bits = usize::BITS.to_usize();
        let mut mask = alloc::vec![0usize; usize::from(node) / bits + 1];
        mask[usize::from(node) / bits] = 1usize << (usize::from(node) % bits);
        let result = unsafe {
            libc::syscall(
                consts::SYS_MBIND,
                self.address.as_ptr().add(offset),
                length,
                2,
                mask.as_ptr(),
                mask.len() * bits,
                0,
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.address.as_ptr().cast(), self.length);
        }
    }
}

struct DeviceCommands {
    queue: IoUring,
}

impl DeviceCommands {
    fn new() -> io::Result<Self> {
        Ok(Self {
            queue: IoUring::new(8)?,
        })
    }

    fn issue(
        &mut self,
        file: &File,
        command: Command,
        offset: u64,
        length: u64,
    ) -> io::Result<()> {
        let mut arguments = [0; 16];
        arguments[..8].copy_from_slice(&offset.to_le_bytes());
        arguments[8..].copy_from_slice(&length.to_le_bytes());
        let entry = opcode::UringCmd16::new(
            types::Fd(file.as_raw_fd()),
            command.word(),
        )
        .cmd(arguments)
        .build()
        .user_data(u64::from(command));
        unsafe { self.queue.submission().push(&entry) }
            .map_err(|_| fault("Device command queue requires credit"))?;
        loop {
            match self.queue.submit_and_wait(1) {
                Ok(_) => break,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                    continue;
                }
                Err(error) => return Err(error),
            }
        }
        let completion = self
            .queue
            .completion()
            .next()
            .ok_or_else(|| fault("Device command requires completion"))?;
        if completion.user_data() != u64::from(command) {
            return Err(fault(
                "Device completion requires its command identity",
            ));
        }
        if completion.result() < 0 {
            return Err(io::Error::from_raw_os_error(-completion.result()));
        }
        Ok(())
    }
}

struct Link {
    ring: SubRing,
    device: Option<SubRing>,
    arena: Arena,
    spaces: Vec<(Arena, usize)>,
    mapping: Rc<Mapping>,
    commands: Option<DeviceCommands>,
    capacity: usize,
    signal: Option<usize>,
}

impl Link {
    fn create(
        path: &Path,
        length: usize,
        capacity: usize,
        native_device: bool,
        nodes: &[u16],
        files: usize,
    ) -> io::Result<Self> {
        if capacity > u32::MAX.to_usize() {
            return Err(fault(
                "Queue slots require bounded carrier identities",
            ));
        }
        let control = control_extent(files).filter(|control| *control < length)
            .ok_or_else(|| fault("Endpoint directory requires an aligned control extent and arena storage"))?;
        let mapping = Mapping::open(path, length, true)?;
        for index in 0..control / core::mem::size_of::<AtomicU64>() {
            unsafe {
                mapping
                    .address
                    .as_ptr()
                    .cast::<AtomicU64>()
                    .add(index)
                    .write(AtomicU64::new(0));
            }
        }
        let count = nodes.len().max(1);
        if count > MAX_SPACES || count > capacity {
            return Err(fault(
                "Memory spaces require bounded nonzero queue credits",
            ));
        }
        let stride = (length - control) / count / PREFIX * PREFIX;
        if stride == 0 {
            return Err(fault("Memory spaces require a complete arena extent"));
        }
        let mut spaces = Vec::with_capacity(count);
        for index in 0..count {
            let offset = control + index * stride;
            let extent = if index + 1 == count {
                length - offset
            } else {
                stride
            };
            let slots =
                capacity / count + usize::from(index < capacity % count);
            if let Some(&node) = nodes.get(index) {
                mapping.bind(offset, extent, node)?;
            }
            let arena = unsafe {
                Arena::format_region(
                    index.to_u64() + 1,
                    mapping.address.as_ptr().add(offset).cast(),
                    extent,
                    capacity,
                    4,
                    mapping.clone(),
                )
            }
            .map_err(fault)?;
            let row = SPACE_TABLE + index * SPACE_WORDS;
            for (field, value) in [
                arena.id(),
                offset.to_u64(),
                extent.to_u64(),
                4,
                slots.to_u64(),
                nodes
                    .get(index)
                    .map(|node| u64::from(*node))
                    .unwrap_or(u64::MAX),
            ]
            .into_iter()
            .enumerate()
            {
                mapping.word(row + field).store(value, Ordering::Relaxed);
            }
            spaces.push((arena, slots));
        }
        mapping
            .word(SPACE_COUNT)
            .store(count.to_u64(), Ordering::Relaxed);
        let arena = spaces[0].0.clone();
        let ring = arena.reserve(1, capacity).map_err(fault)?;
        let transfer = unsafe { ring.handoff() }.map_err(fault)?;
        for (index, value) in [
            (0, MAGIC),
            (2, 1),
            (3, control.to_u64()),
            (4, mapping.word(SPACE_TABLE + 2).load(Ordering::Relaxed)),
            (5, capacity.to_u64()),
            (6, 4),
            (7, transfer.ring),
            (9, transfer.index),
            (10, transfer.offset),
            (11, transfer.length),
        ] {
            mapping.word(index).store(value, Ordering::Relaxed);
        }
        let device = if native_device {
            let device = arena.reserve(2, capacity).map_err(fault)?;
            let transfer = unsafe { device.handoff() }.map_err(fault)?;
            for (index, value) in [
                (accelerator::KIND, 1),
                (accelerator::RING, transfer.ring),
                (accelerator::INDEX, transfer.index),
                (accelerator::OFFSET, transfer.offset),
                (accelerator::LENGTH, transfer.length),
            ] {
                mapping.word(index).store(value, Ordering::Relaxed);
            }
            Some(device)
        } else {
            None
        };
        Ok(Self {
            ring,
            device,
            arena,
            spaces,
            mapping,
            commands: None,
            capacity,
            signal: None,
        })
    }

    unsafe fn attach(
        path: &Path,
        length: usize,
        device: bool,
    ) -> io::Result<Self> {
        let mut commands = if device {
            Some(DeviceCommands::new()?)
        } else {
            None
        };
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        if let Some(commands) = &mut commands {
            commands.issue(&file, Command::Bind, 0, length.to_u64())?;
        }
        let mapping = Mapping::map(file, length)?;
        while mapping.word(STATE).load(Ordering::Acquire) != READY {
            thread::yield_now();
        }
        if mapping.word(0).load(Ordering::Relaxed) != MAGIC {
            return Err(fault("Mapped SQL link requires matching geometry"));
        }
        let signal = mapping.signal()?;
        if let Some(base) = signal {
            commands
                .as_mut()
                .ok_or_else(|| {
                    fault("sigBPF requires its kernel device endpoint")
                })?
                .issue(
                    &mapping.file,
                    Command::SignalBind,
                    (base * 8).to_u64(),
                    (SIGNAL_WORDS * 8).to_u64(),
                )?;
        }
        let capacity = usize::try_from(mapping.word(5).load(Ordering::Relaxed))
            .map_err(fault)?;
        let spaces = unsafe {
            attach_spaces(
                mapping.address.as_ptr(),
                length,
                capacity,
                mapping.clone(),
            )
        }
        .map_err(fault)?;
        let arena = spaces[0].0.clone();
        let id = arena.id();
        let transfer = Transfer {
            arena: id,
            ring: mapping.word(7).load(Ordering::Relaxed),
            index: mapping.word(9).load(Ordering::Relaxed),
            offset: mapping.word(10).load(Ordering::Relaxed),
            length: mapping.word(11).load(Ordering::Relaxed),
        };
        let ring =
            unsafe { SubRing::attach(&arena, transfer) }.map_err(fault)?;
        let device =
            if mapping.word(accelerator::KIND).load(Ordering::Relaxed) == 1 {
                Some(
                    unsafe {
                        SubRing::attach(
                            &arena,
                            Transfer {
                                arena: id,
                                ring: mapping
                                    .word(accelerator::RING)
                                    .load(Ordering::Relaxed),
                                index: mapping
                                    .word(accelerator::INDEX)
                                    .load(Ordering::Relaxed),
                                offset: mapping
                                    .word(accelerator::OFFSET)
                                    .load(Ordering::Relaxed),
                                length: mapping
                                    .word(accelerator::LENGTH)
                                    .load(Ordering::Relaxed),
                            },
                        )
                    }
                    .map_err(fault)?,
                )
            } else {
                None
            };
        mapping.word(STATE).store(ATTACHED, Ordering::Release);
        Ok(Self {
            ring,
            device,
            arena,
            spaces,
            mapping,
            commands,
            capacity,
            signal,
        })
    }

    fn offer(&self) {
        if let Some(base) = self.signal {
            self.mapping
                .word(base + SIGNAL_OFFER)
                .fetch_add(1, Ordering::Release);
        }
    }

    fn completion(&self) -> Option<Entry> {
        if let Some(base) = self.signal {
            let state = self
                .mapping
                .word(base + SIGNAL_STATE)
                .load(Ordering::Acquire);
            let acknowledged =
                self.mapping.word(base + SIGNAL_ACK).load(Ordering::Relaxed);
            if state & 1 == 0 || state >> 1 <= acknowledged {
                return None;
            }
        }
        let completion = self.ring.take_completion()?;
        if let Some(base) = self.signal {
            self.mapping
                .word(base + SIGNAL_ACK)
                .fetch_add(1, Ordering::Release);
        }
        Some(completion)
    }

    fn notify(&mut self) -> io::Result<()> {
        if let Some(commands) = &mut self.commands {
            commands.issue(&self.mapping.file, Command::Notify, 0, 0)
        } else {
            self.mapping.word(BELL).fetch_add(1, Ordering::Release);
            Ok(())
        }
    }

    fn idle(&self) {
        thread::sleep(Duration::from_micros(50));
    }
}

pub struct Client {
    link: Link,
    request: u64,
    #[cfg(feature = "subring-rdma")]
    native: Vec<crate::rdma::Native>,
    #[cfg(feature = "subring-rdma")]
    admitted_arenas: Vec<u64>,
    #[cfg(feature = "subring-rdma")]
    storage: Option<crate::subring_storage::Storage>,
    #[cfg(feature = "subring-rdma")]
    deferred: Option<Entry>,
}

/// The RNIC endpoints, memory nodes, arena orders and direct files one shared
/// device publishes.
#[cfg(feature = "subring-rdma")]
struct Routes<'a> {
    configurations: &'a [RdmaConfiguration<'a>],
    nodes: &'a [u16],
    orders: &'a [Vec<usize>],
    files: &'a [FileConfiguration<'a>],
    graph: Option<&'a polylogy_graph::graph::Graph>,
}

impl Client {
    /// Enables kernel-published completion signals before the peer attaches.
    pub fn enable_sigbpf(&mut self) -> io::Result<()> {
        if self.link.mapping.word(STATE).load(Ordering::Acquire) != READY {
            return Err(fault("sigBPF selection requires the ready endpoint"));
        }
        let files = usize::try_from(
            self.link.mapping.word(FILE_COUNT).load(Ordering::Relaxed),
        )
        .map_err(fault)?;
        let base = signal_base(files);
        self.link
            .mapping
            .word(base + SIGNAL_MODE)
            .store(1, Ordering::Release);
        self.link.signal = self.link.mapping.signal()?;
        Ok(())
    }

    /// Selects the execution engine at a completed request boundary.
    pub fn signal_engine(&mut self, engine: &str) -> io::Result<()> {
        let mode = match engine {
            "sigbpf" => 1,
            "verilog" => 2,
            _ => return Err(fault("Signal engine requires sigbpf or verilog")),
        };
        let base = self.link.signal.ok_or_else(|| {
            fault("Signal engine requires an enabled endpoint")
        })?;
        let offered = self
            .link
            .mapping
            .word(base + SIGNAL_OFFER)
            .load(Ordering::Acquire);
        let acknowledged = self
            .link
            .mapping
            .word(base + SIGNAL_ACK)
            .load(Ordering::Acquire);
        if offered != acknowledged {
            return Err(fault(
                "Signal selection requires acknowledged completions",
            ));
        }
        self.link
            .mapping
            .word(base + SIGNAL_MODE)
            .store(mode, Ordering::Release);
        Ok(())
    }

    /// Creates a private arena file for a cooperating device or worker.
    ///
    /// # Safety
    /// Every peer follows the ePipe reference and immutable payload rules
    /// through closure. The caller retains the backing file throughout use.
    pub unsafe fn create(
        path: &Path,
        length: usize,
        capacity: usize,
    ) -> io::Result<Self> {
        let link = Link::create(path, length, capacity, false, &[], 0)?;
        link.mapping.word(STATE).store(READY, Ordering::Release);
        Ok(Self {
            link,
            request: 0,
            #[cfg(feature = "subring-rdma")]
            native: Vec::new(),
            #[cfg(feature = "subring-rdma")]
            admitted_arenas: Vec::new(),
            #[cfg(feature = "subring-rdma")]
            storage: None,
            #[cfg(feature = "subring-rdma")]
            deferred: None,
        })
    }

    /// Creates the same SQL arena with a registered native comparison endpoint.
    ///
    /// # Safety
    /// All peers obey the counted ownership and exclusive device access rules.
    /// The configured RNIC uses the admitted little-endian atomic word image.
    #[cfg(feature = "subring-rdma")]
    pub unsafe fn create_rdma(
        path: &Path,
        length: usize,
        capacity: usize,
        config: RdmaConfiguration<'_>,
    ) -> io::Result<Self> {
        unsafe { Self::create_rdma_spaces(path, length, capacity, config, &[]) }
    }

    /// Places disjoint ePipe arenas on the requested NUMA nodes before native
    /// registration.
    ///
    /// # Safety
    /// Peers retain every arena and its exclusive device references through
    /// completion.
    #[cfg(feature = "subring-rdma")]
    pub unsafe fn create_rdma_spaces(
        path: &Path,
        length: usize,
        capacity: usize,
        config: RdmaConfiguration<'_>,
        nodes: &[u16],
    ) -> io::Result<Self> {
        unsafe {
            Self::create_rdma_endpoints(
                path,
                length,
                capacity,
                &[config],
                nodes,
            )
        }
    }

    /// Routes independent native endpoints through the same submission and
    /// completion queues.
    ///
    /// # Safety
    /// Every configured endpoint retains its registered source references
    /// through native completion.
    #[cfg(feature = "subring-rdma")]
    pub unsafe fn create_rdma_endpoints(
        path: &Path,
        length: usize,
        capacity: usize,
        configurations: &[RdmaConfiguration<'_>],
        nodes: &[u16],
    ) -> io::Result<Self> {
        let spaces = nodes.len().max(1);
        let orders = (0..configurations.len())
            .map(|index| {
                (0..spaces)
                    .map(|distance| (index + distance) % spaces)
                    .collect()
            })
            .collect::<Vec<_>>();
        unsafe {
            Self::create_rdma_routes(
                path,
                length,
                capacity,
                Routes {
                    configurations,
                    nodes,
                    orders: &orders,
                    files: &[],
                    graph: None,
                },
            )
        }
    }

    /// Compiles Polylogy's observed PCI NUMA placement into the shared endpoint
    /// interface.
    ///
    /// # Safety
    /// The caller supplies the local graph and retains each native source
    /// through completion.
    #[cfg(feature = "subring-rdma")]
    pub unsafe fn create_rdma_topology(
        path: &Path,
        length: usize,
        capacity: usize,
        configurations: &[RdmaConfiguration<'_>],
        nodes: &[u16],
        graph: &polylogy_graph::graph::Graph,
    ) -> io::Result<Self> {
        let placements =
            crate::subring_topology::place(graph, configurations, nodes)?;
        ::wasm_direct_core::tracing::info!(
            "POLYLOGY_ROUTE {}",
            serde_json::to_string(&placements).map_err(fault)?
        );
        let orders = placements
            .iter()
            .map(|placement| {
                placement.arenas.iter().map(|arena| arena.arena).collect()
            })
            .collect::<Vec<_>>();
        unsafe {
            Self::create_rdma_routes(
                path,
                length,
                capacity,
                Routes {
                    configurations,
                    nodes,
                    orders: &orders,
                    files: &[],
                    graph: Some(graph),
                },
            )
        }
    }

    /// Publishes RNIC and direct file endpoints on one shared device SQ/CQ.
    ///
    /// # Safety
    /// Every participant retains its arena references through native and
    /// consumer retirement.
    #[cfg(feature = "subring-rdma")]
    pub unsafe fn create_rdma_devices(
        path: &Path,
        length: usize,
        capacity: usize,
        configurations: &[RdmaConfiguration<'_>],
        nodes: &[u16],
        files: &[FileConfiguration<'_>],
        graph: Option<&polylogy_graph::graph::Graph>,
    ) -> io::Result<Self> {
        let orders = if let Some(graph) = graph {
            let placements =
                crate::subring_topology::place(graph, configurations, nodes)?;
            ::wasm_direct_core::tracing::info!(
                "POLYLOGY_ROUTE {}",
                serde_json::to_string(&placements).map_err(fault)?
            );
            placements
                .iter()
                .map(|placement| {
                    placement.arenas.iter().map(|arena| arena.arena).collect()
                })
                .collect::<Vec<_>>()
        } else {
            let spaces = nodes.len().max(1);
            (0..configurations.len())
                .map(|index| {
                    (0..spaces)
                        .map(|distance| (index + distance) % spaces)
                        .collect()
                })
                .collect()
        };
        unsafe {
            Self::create_rdma_routes(
                path,
                length,
                capacity,
                Routes {
                    configurations,
                    nodes,
                    orders: &orders,
                    files,
                    graph,
                },
            )
        }
    }

    #[cfg(feature = "subring-rdma")]
    unsafe fn create_rdma_routes(
        path: &Path,
        length: usize,
        capacity: usize,
        routes: Routes<'_>,
    ) -> io::Result<Self> {
        let Routes {
            configurations,
            nodes,
            orders,
            files,
            graph,
        } = routes;
        if configurations.is_empty()
            || configurations.len() > MAX_ENDPOINTS
            || orders.len() != configurations.len()
        {
            return Err(fault(
                "Native endpoints require a bounded nonempty device list",
            ));
        }
        let link =
            Link::create(path, length, capacity, true, nodes, files.len())?;
        let mut native = Vec::with_capacity(configurations.len());
        let mut admitted_arenas = Vec::with_capacity(configurations.len());
        for (index, &configuration) in configurations.iter().enumerate() {
            let order = &orders[index];
            let mut arenas = 0u64;
            let mut packed = 0u64;
            if order.is_empty() || order.len() > link.spaces.len() {
                return Err(fault(
                    "Endpoint routing requires a bounded arena order",
                ));
            }
            for (rank, &arena) in order.iter().enumerate() {
                if arena >= link.spaces.len() || arenas & (1u64 << arena) != 0 {
                    return Err(fault(
                        "Endpoint routing requires distinct admitted arena identities",
                    ));
                }
                arenas |= 1u64 << arena;
                packed |= arena.to_u64() << (rank * 4);
            }
            admitted_arenas.push(arenas);
            ::wasm_direct_core::tracing::info!(
                "RNIC endpoint {}: device={} port={} gid={}",
                accelerator::DEVICE + index.to_u64(),
                configuration.device,
                configuration.port,
                configuration.gid
            );
            native.push(unsafe {
                crate::rdma::Native::open(
                    configuration,
                    link.mapping.address.as_ptr(),
                    length,
                    link.mapping.clone(),
                )
            }?);
            let row = ENDPOINT_TABLE + index * ENDPOINT_WORDS;
            for (field, value) in [
                accelerator::DEVICE + index.to_u64(),
                arenas,
                order[0].to_u64(),
            ]
            .into_iter()
            .enumerate()
            {
                link.mapping
                    .word(row + field)
                    .store(value, Ordering::Relaxed);
            }
            link.mapping
                .word(ENDPOINT_ORDER + index)
                .store(packed, Ordering::Relaxed);
        }
        let storage = if files.is_empty() {
            None
        } else {
            Some(crate::subring_storage::Storage::open(
                files,
                nodes,
                link.spaces.len(),
                capacity,
                graph,
            )?)
        };
        if let Some(storage) = &storage {
            for (index, file) in storage.endpoints().enumerate() {
                let row = FILE_TABLE + index * FILE_WORDS;
                let mask = file
                    .order
                    .iter()
                    .fold(0u64, |mask, arena| mask | (1u64 << arena));
                let packed = file.order.iter().enumerate().fold(
                    0u64,
                    |packed, (rank, arena)| {
                        packed | arena.to_u64() << (rank * 4)
                    },
                );
                for (field, value) in [file.device, mask, packed, file.length]
                    .into_iter()
                    .enumerate()
                {
                    link.mapping
                        .word(row + field)
                        .store(value, Ordering::Relaxed);
                }
                let mut name = [0u8; 32];
                name[..file.name.len()].copy_from_slice(file.name.as_bytes());
                for (part, bytes) in name.as_chunks::<8>().0.iter().enumerate()
                {
                    link.mapping
                        .word(row + 4 + part)
                        .store(u64::from_le_bytes(*bytes), Ordering::Relaxed);
                }
            }
        }
        link.mapping
            .word(FILE_COUNT)
            .store(files.len().to_u64(), Ordering::Relaxed);
        link.mapping
            .word(ENDPOINT_COUNT)
            .store(native.len().to_u64(), Ordering::Relaxed);
        link.mapping.word(STATE).store(READY, Ordering::Release);
        Ok(Self {
            link,
            request: 0,
            native,
            admitted_arenas,
            storage,
            deferred: None,
        })
    }

    #[cfg(feature = "subring-rdma")]
    fn drive_native(&mut self) -> io::Result<bool> {
        let Some(device) = &self.link.device else {
            return Ok(false);
        };
        if self.native.is_empty() {
            return Err(fault("Native endpoint requires a registered RNIC"));
        }
        let mut progressed = false;
        while let Some(entry) =
            self.deferred.take().or_else(|| device.take_submission())
        {
            if entry.device == 0 && entry.command == crate::subring::PADDING {
                progressed = true;
                continue;
            }
            if entry.device == 0 && entry.command == accelerator::PUBLISH {
                for native in &mut self.native {
                    native.publish();
                }
                progressed = true;
                continue;
            }
            if entry.device >= accelerator::FILE_DEVICE {
                let storage = self.storage.as_mut().ok_or_else(|| {
                    fault("Storage request requires its opened source")
                })?;
                if !storage.credit() {
                    self.deferred = Some(entry);
                    break;
                }
                let source = (|| {
                    let arena = usize::try_from(entry.arguments[2] >> 32)
                        .map_err(fault)?;
                    if !storage.admitted(entry.device, arena) {
                        return Err(fault(
                            "Storage request requires its admitted arena",
                        ));
                    }
                    let space = self.link.spaces.get(arena).ok_or_else(|| fault("Storage destination requires its arena identity"))?;
                    unsafe {
                        space.0.attach_device(
                            entry.arguments[0],
                            entry.arguments[1],
                        )
                    }
                    .map_err(fault)
                })();
                match source {
                    Ok(source) => storage.submit(entry, source)?,
                    Err(error) => storage.reject(entry, error),
                }
                progressed = true;
                continue;
            }
            let endpoint = entry
                .device
                .checked_sub(accelerator::DEVICE)
                .and_then(|value| usize::try_from(value).ok())
                .filter(|index| *index < self.native.len())
                .ok_or_else(|| {
                    fault(
                        "Native request requires a published endpoint identity",
                    )
                })?;
            let native = &mut self.native[endpoint];
            if !native.credit() {
                native.drain_credit();
                self.deferred = Some(entry);
                break;
            }
            progressed = true;
            let source = (|| {
                let arena_index =
                    usize::try_from(entry.arguments[2] >> 32).map_err(fault)?;
                let space = self.link.spaces.get(arena_index)
                    .ok_or_else(|| fault("Native endpoint requires its published arena identity"))?;
                let mask = self.admitted_arenas[endpoint];
                if mask & (1u64 << arena_index) == 0 {
                    return Err(fault(
                        "Native endpoint requires an admitted memory space",
                    ));
                }
                let arena = &space.0;
                match entry.command {
                    accelerator::LEASED_COMPARE | accelerator::WIDE_COMPARE => {
                        let cell = unsafe {
                            crate::subring_carrier::Remote::attach(
                                arena,
                                [
                                    entry.arguments[0],
                                    entry.arguments[1],
                                    entry.arguments[2] & u64::from(u32::MAX),
                                ],
                                entry.request,
                            )
                        }
                        .map_err(fault)?;
                        Ok((
                            crate::rdma::Source::Carrier(cell),
                            entry.arguments[3],
                        ))
                    }
                    _ => Err(fault(
                        "Native endpoint requires a registered command",
                    )),
                }
            })();
            match source {
                Ok((source, expected)) => {
                    native.submit(entry, source, expected)
                }
                Err(error) => native.reject(entry, error),
            }
        }
        self.link.mapping.word(accelerator::NATIVE_PEAK).fetch_max(
            self.native
                .iter()
                .map(crate::rdma::Native::pending)
                .sum::<usize>()
                .to_u64(),
            Ordering::Relaxed,
        );
        for (endpoint, native) in self.native.iter_mut().enumerate() {
            let endpoint_row = ENDPOINT_TABLE + endpoint * ENDPOINT_WORDS;
            while let Some(completion) = native.poll() {
                progressed = true;
                if completion.arguments[2] == 0 {
                    let wide = completion.command == accelerator::WIDE_COMPARE;
                    self.link
                        .mapping
                        .word(accelerator::COMPLETED)
                        .fetch_add(1, Ordering::Relaxed);
                    self.link
                        .mapping
                        .word(accelerator::ATOMICS_COMPLETED)
                        .fetch_add(if wide { 2 } else { 1 }, Ordering::Relaxed);
                    if wide {
                        self.link
                            .mapping
                            .word(accelerator::WIDE_COMPLETED)
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    let row = SPACE_TABLE
                        + completion.arguments[0].to_usize_or_max()
                            * SPACE_WORDS;
                    for (field, value) in
                        [1, u64::from(wide), if wide { 2 } else { 1 }]
                            .into_iter()
                            .enumerate()
                    {
                        self.link
                            .mapping
                            .word(row + 6 + field)
                            .fetch_add(value, Ordering::Relaxed);
                        self.link
                            .mapping
                            .word(endpoint_row + 3 + field)
                            .fetch_add(value, Ordering::Relaxed);
                    }
                    self.link.mapping.word(endpoint_row + 7).fetch_or(
                        1u64 << completion.arguments[0],
                        Ordering::Relaxed,
                    );
                }
                device.complete(completion).map_err(|_| {
                    fault("Native response queue requires credit")
                })?;
            }
            self.link
                .mapping
                .word(endpoint_row + 6)
                .store(native.peak().to_u64(), Ordering::Release);
        }
        if let Some(storage) = &mut self.storage {
            while let Some(completion) = storage.poll()? {
                progressed = true;
                if completion.arguments[2] == 0 {
                    let row = FILE_TABLE
                        + (completion.device - accelerator::FILE_DEVICE)
                            .to_usize_or_max()
                            * FILE_WORDS;
                    self.link
                        .mapping
                        .word(row + 8)
                        .fetch_add(1, Ordering::Relaxed);
                    self.link
                        .mapping
                        .word(row + 9)
                        .fetch_add(completion.arguments[1], Ordering::Relaxed);
                }
                device.complete(completion).map_err(|_| {
                    fault("Storage response queue requires credit")
                })?;
            }
        }
        Ok(progressed
            || self.deferred.is_some()
            || self.native.iter().any(crate::rdma::Native::busy)
            || self
                .storage
                .as_ref()
                .is_some_and(crate::subring_storage::Storage::busy))
    }

    #[cfg(feature = "subring-rdma")]
    pub fn specialization(&mut self, enabled: bool) {
        for native in &mut self.native {
            native.specialization(enabled);
        }
    }

    #[cfg(feature = "subring-rdma")]
    pub fn graph_specialization(&mut self, enabled: bool) {
        for native in &mut self.native {
            native.graph_specialization(enabled);
        }
    }

    #[cfg(feature = "subring-rdma")]
    pub fn cohort(&mut self, limit: usize) -> io::Result<()> {
        for native in &mut self.native {
            native.cohort(limit)?;
        }
        Ok(())
    }

    #[cfg(feature = "subring-rdma")]
    pub fn native_execution(&self) -> serde_json::Value {
        serde_json::json!(
            self.native
                .iter()
                .map(crate::rdma::Native::execution)
                .collect::<Vec<_>>()
        )
    }

    pub fn call(&mut self, json: &[u8]) -> io::Result<Reply> {
        while self.link.mapping.word(STATE).load(Ordering::Acquire) != ATTACHED
        {
            self.link.idle();
        }
        let mut input = self.link.arena.allocate().map_err(fault)?;
        input.append(json).map_err(fault)?;
        let input = input.freeze();
        let (index, length) = unsafe { input.handoff() }.map_err(fault)?;
        self.request = self
            .request
            .checked_add(1)
            .ok_or_else(|| fault("SQL request counter exhausted"))?;
        let entry = Entry {
            request: self.request,
            device: 1,
            command: SQL,
            arguments: [index, length, 0, 0],
        };
        self.link
            .ring
            .submit(entry)
            .map_err(|_| fault("SQL request queue requires credit"))?;
        self.link.notify()?;
        let mut bytes = Vec::new();
        let mut ordinal = 0;
        let mut empty_polls = 0u8;
        loop {
            let completion = loop {
                if let Some(completion) = self.link.completion() {
                    break completion;
                }
                #[cfg(feature = "subring-rdma")]
                if self.drive_native()? {
                    continue;
                }
                empty_polls = empty_polls.wrapping_add(1);
                if empty_polls == 0 {
                    thread::yield_now();
                } else {
                    core::hint::spin_loop();
                }
            };
            if completion.request != self.request
                || completion.device != 1
                || completion.command != SQL
                || completion.arguments[3] != ordinal
            {
                return Err(fault(
                    "SQL completion requires its request, device, command, and fragment identities",
                ));
            }
            let more = match completion.arguments[2] {
                0 => false,
                RESPONSE_MORE => true,
                _ => {
                    return Err(fault(
                        "SQL device response requires a published payload",
                    ));
                }
            };
            let payload = unsafe {
                self.link.arena.attach_payload(
                    completion.arguments[0],
                    completion.arguments[1],
                )
            }
            .map_err(fault)?;
            if ordinal == 0 && !more {
                return Ok(Reply::Shared(payload));
            }
            bytes.extend_from_slice(payload.bytes());
            drop(payload);
            if !more {
                return Ok(Reply::Assembled(bytes));
            }
            self.link
                .ring
                .submit(Entry {
                    request: self.request,
                    device: 1,
                    command: RESPONSE_ACK,
                    arguments: [ordinal, 0, 0, 0],
                })
                .map_err(|_| {
                    fault("SQL response acknowledgement requires credit")
                })?;
            self.link.notify()?;
            ordinal += 1;
        }
    }

    pub fn close(self) -> io::Result<()> {
        self.link
            .ring
            .submit(Entry {
                request: 0,
                device: 1,
                command: STOP,
                arguments: [0; 4],
            })
            .map_err(|_| fault("SQL request queue requires credit"))?;
        while self.link.mapping.word(STATE).load(Ordering::Acquire) != CLOSED {
            self.link.idle();
        }
        Ok(())
    }
}

/// Executes the independent SQL engine on a cooperating mapped endpoint.
///
/// # Safety
/// The peer owns the arena and obeys the ePipe reference and immutable payload
/// rules. It keeps the mapping and device backing available through closure.
/// The mapping uses coherent, writable RAM with 64-bit atomic support.
pub unsafe fn serve(
    path: &Path,
    length: usize,
    device: bool,
) -> io::Result<()> {
    if length < PREFIX || !length.is_multiple_of(PREFIX) {
        return Err(fault("SQL link requires page-aligned storage"));
    }
    let mut link = unsafe { Link::attach(path, length, device) }?;
    let comparison = link
        .device
        .as_ref()
        .map(|ring| {
            let endpoints = unsafe {
                attach_endpoints(
                    link.mapping.address.as_ptr(),
                    link.spaces.len(),
                )
            }
            .map_err(fault)?;
            let files = unsafe {
                attach_files(
                    link.mapping.address.as_ptr(),
                    length,
                    link.spaces.len(),
                )
            }
            .map_err(fault)?;
            Ok::<_, io::Error>(ComparisonDevice::new(
                link.spaces.clone(),
                endpoints,
                files,
                ring.clone(),
            ))
        })
        .transpose()?;
    let mut engine = Engine::default();
    loop {
        let Some(entry) = link.ring.take_submission() else {
            link.idle();
            continue;
        };
        if entry.device != 1 {
            return Err(fault("SQL endpoint requires device identity 1"));
        }
        if entry.command == STOP {
            break;
        }
        if entry.command != SQL {
            return Err(fault("SQL endpoint requires a registered command"));
        }
        let input = unsafe {
            link.arena
                .attach_payload(entry.arguments[0], entry.arguments[1])
        }
        .map_err(fault)?;
        let response = subring_sql::execute(
            &mut engine,
            &RingContext {
                arena: &link.spaces[link.spaces.len() - 1].0,
                ring: entry.request,
                capacity: link.capacity,
                comparison: comparison.as_ref(),
            },
            input.bytes(),
        );
        if let Some(comparison) = &comparison {
            comparison.release_idle();
            unsafe {
                publish_pools(link.mapping.address.as_ptr(), comparison);
            }
        }
        let mut output = link.arena.allocate().map_err(fault)?;
        drop(input);
        match serde_json::to_writer(&mut output, &response) {
            Ok(()) => {
                let output = output.freeze();
                let (index, length) =
                    unsafe { output.handoff() }.map_err(fault)?;
                let completion = Entry {
                    arguments: [index, length, 0, 0],
                    ..entry
                };
                link.ring.complete(completion).map_err(|_| {
                    fault("SQL completion queue requires credit")
                })?;
                link.offer();
                link.notify()?;
            }
            Err(_) => {
                drop(output);
                let encoded = serde_json::to_vec(&response).map_err(fault)?;
                let mut offset = 0;
                let mut ordinal = 0;
                loop {
                    let (completion, count) = response_fragment(
                        &link.arena,
                        &encoded[offset..],
                        entry,
                        ordinal,
                    )
                    .map_err(fault)?;
                    link.ring.complete(completion).map_err(|_| {
                        fault("SQL completion queue requires credit")
                    })?;
                    link.offer();
                    link.notify()?;
                    offset += count;
                    if completion.arguments[2] == 0 {
                        break;
                    }
                    let acknowledgement = loop {
                        if let Some(acknowledgement) =
                            link.ring.take_submission()
                        {
                            break acknowledgement;
                        }
                        link.idle();
                    };
                    if acknowledgement.request != entry.request
                        || acknowledgement.device != entry.device
                        || acknowledgement.command != RESPONSE_ACK
                        || acknowledgement.arguments[0] != ordinal
                    {
                        return Err(fault(
                            "SQL response acknowledgement requires its request and fragment identities",
                        ));
                    }
                    ordinal += 1;
                }
            }
        }
        link.mapping.word(12).fetch_add(1, Ordering::Relaxed);
    }
    let mapping = link.mapping.clone();
    drop(comparison);
    drop(link);
    mapping.word(STATE).store(CLOSED, Ordering::Release);
    Ok(())
}

#[cfg(feature = "subring-polytime")]
struct GuestOverlay {
    address: *mut u8,
    length: usize,
}

#[cfg(feature = "subring-polytime")]
impl Drop for GuestOverlay {
    fn drop(&mut self) {
        // The work is idle and its queue and payload handles have retired.
        // Restore private pages before its heap releases this allocation.
        let restored = unsafe {
            libc::mmap(
                self.address.cast(),
                self.length,
                consts::PROT_READ | consts::PROT_WRITE,
                consts::MAP_PRIVATE | consts::MAP_ANONYMOUS | consts::MAP_FIXED,
                -1,
                0,
            )
        };
        if restored == consts::MAP_FAILED {
            std::process::abort();
        }
    }
}

/// Maps the arena into a retained Polytime AOT work allocation and drives SQL.
///
/// # Safety
/// The peer preserves the arena and payload ownership rules through closure.
/// The guest module implements the `db::subring` interface on this allocation.
#[cfg(feature = "subring-polytime")]
pub unsafe fn serve_poly(
    path: &Path,
    length: usize,
    device: bool,
    poly: &Path,
) -> io::Result<()> {
    unsafe { serve_poly_signal(path, length, device, poly, None) }
}

/// Drives the admitted kernel callback and an optional emitted RTL model.
///
/// # Safety
/// The shared object implements the signal model ABI and the peers preserve
/// the arena ownership rules and select engines at acknowledged boundaries.
#[cfg(feature = "subring-polytime")]
pub unsafe fn serve_poly_signal(
    path: &Path,
    length: usize,
    device: bool,
    poly: &Path,
    model: Option<&Path>,
) -> io::Result<()> {
    use core::{alloc::Layout, future::Future, task::Poll};

    use wasm_direct_core::{
        RuntimeBuilder,
        default::TryDefault,
        dylib::{Symbol, handle::GuestWorkHandleExt},
    };
    use wasm_direct_dylib_polytime::PolytimeLaneBuilder;

    let mut commands = if device {
        Some(DeviceCommands::new()?)
    } else {
        None
    };
    let file = OpenOptions::new().read(true).write(true).open(path)?;
    if let Some(commands) = &mut commands {
        commands.issue(&file, Command::Bind, 0, length.to_u64())?;
    }
    let mapping = Mapping::map(file, length)?;
    while mapping.word(STATE).load(Ordering::Acquire) != READY {
        thread::yield_now();
    }
    if mapping.word(0).load(Ordering::Relaxed) != MAGIC {
        return Err(fault("SQL arena requires its format identity"));
    }
    let signal = mapping.signal()?;
    if let Some(base) = signal {
        commands
            .as_mut()
            .ok_or_else(|| fault("sigBPF requires its kernel device endpoint"))?
            .issue(
                &mapping.file,
                Command::SignalBind,
                (base * 8).to_u64(),
                (SIGNAL_WORDS * 8).to_u64(),
            )?;
    }
    let mut model = model
        .map(|path| unsafe { crate::transport_signal::Model::open(path) })
        .transpose()?;
    let plain = if model.is_some() {
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        commands
            .as_mut()
            .ok_or_else(|| {
                fault("RTL signal execution requires the PCI endpoint")
            })?
            .issue(&file, Command::Bind, 0, length.to_u64())?;
        Some(file)
    } else {
        None
    };
    let capacity = usize::try_from(mapping.word(5).load(Ordering::Relaxed))
        .map_err(fault)?;
    let alignment = Arena::chunk_bytes(capacity).map_err(fault)?.max(PREFIX);
    let lane = PolytimeLaneBuilder::default().build().map_err(fault)?;
    let module = lane.open(poly).map_err(fault)?;
    let template = module
        .get(&Symbol {
            namespace: "db".into(),
            name: "subring".into(),
        })
        .map_err(fault)?;
    let mut runtime = RuntimeBuilder::try_default().map_err(fault)?;
    runtime.edma.edma_kind = wasm_direct_core::edma::EDMAKind::Blocking;
    let runtime = runtime.build_local().map_err(fault)?;
    let mut work = template
        .instantiate()
        .map_err(fault)?
        .typed::<(u64, u64), ()>()
        .map_err(fault)?;
    let layout = Layout::from_size_align(length, alignment).map_err(fault)?;
    let (address, pointer) = work.alloc_layout(layout).map_err(fault)?;
    if pointer.addr() % alignment != 0 {
        return Err(fault(
            "Polytime memory base requires arena chunk alignment",
        ));
    }
    // This range belongs exclusively to the idle work's retained allocation.
    let mapped = unsafe {
        libc::mmap(
            pointer.cast(),
            length,
            consts::PROT_READ | consts::PROT_WRITE,
            consts::MAP_SHARED | consts::MAP_FIXED,
            mapping.file.as_raw_fd(),
            0,
        )
    };
    if mapped == consts::MAP_FAILED {
        return Err(io::Error::last_os_error());
    }
    let overlay = GuestOverlay {
        address: pointer,
        length,
    };
    let mut notified = 0;
    let mut observed = (0, 0);
    let signal_timings = std::env::var_os("CDL_SIGNAL_TIMINGS").is_some();
    let mut signal_cost = [Vec::<u64>::new(), Vec::<u64>::new()];
    let answer = runtime.block_on(async {
        let mut future = core::pin::pin!(work(address, length.to_u64()));
        core::future::poll_fn(|context| {
            let state = future.as_mut().poll(context);
            if let Some(base) = signal {
                let offered =
                    mapping.word(base + SIGNAL_OFFER).load(Ordering::Acquire);
                let acknowledged =
                    mapping.word(base + SIGNAL_ACK).load(Ordering::Acquire);
                if observed != (offered, acknowledged) {
                    let mode = mapping
                        .word(base + SIGNAL_MODE)
                        .load(Ordering::Acquire);
                    let started = signal_timings.then(std::time::Instant::now);
                    let answer = (|| {
                        if mode == 2 {
                            let model = model.as_mut().ok_or_else(|| {
                                fault(
                                    "RTL selection requires its emitted model",
                                )
                            })?;
                            let previous = mapping
                                .word(base + SIGNAL_STATE)
                                .load(Ordering::Acquire);
                            let ready =
                                u64::from(acknowledged >= previous >> 1);
                            if offered > u64::MAX >> 1 {
                                return Err(fault(
                                    "Signal sequence exceeds its scalar extent",
                                ));
                            }
                            let output = model.step([
                                previous,
                                ready,
                                if offered == 0 {
                                    0
                                } else {
                                    (offered << 1) | 1
                                },
                                0,
                                0,
                            ])?;
                            mapping
                                .word(base + SIGNAL_CALLS)
                                .fetch_add(1, Ordering::Relaxed);
                            if previous & 1 != 0 && ready == 0 {
                                mapping
                                    .word(base + SIGNAL_HOLDS)
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                            mapping
                                .word(base + SIGNAL_STATE)
                                .store(output, Ordering::Release);
                            if previous != output {
                                mapping
                                    .word(base + SIGNAL_PUBLISHED)
                                    .fetch_add(1, Ordering::Relaxed);
                                commands
                                    .as_mut()
                                    .expect("RTL device binding")
                                    .issue(
                                        plain.as_ref().expect(
                                            "RTL notification endpoint",
                                        ),
                                        Command::Notify,
                                        0,
                                        0,
                                    )?;
                            }
                            Ok(())
                        } else {
                            commands
                                .as_mut()
                                .expect("sigBPF device binding")
                                .issue(&mapping.file, Command::Notify, 0, 0)
                        }
                    })();
                    if let Err(error) = answer {
                        return Poll::Ready(Err(error));
                    }
                    if let Some(started) = started {
                        signal_cost[usize::from(mode == 2)].push(
                            u64::try_from(started.elapsed().as_nanos())
                                .unwrap_or(u64::MAX),
                        );
                    }
                    observed = (offered, acknowledged);
                }
                return state.map(|answer| answer.map_err(fault));
            }
            let completed = mapping.word(12).load(Ordering::Acquire);
            while notified < completed {
                let answer = if let Some(commands) = &mut commands {
                    commands.issue(&mapping.file, Command::Notify, 0, 0)
                } else {
                    mapping.word(BELL).fetch_add(1, Ordering::Release);
                    Ok(())
                };
                if let Err(error) = answer {
                    return Poll::Ready(Err(error));
                }
                notified += 1;
            }
            state.map(|answer| answer.map_err(fault))
        })
        .await
    });
    if signal_timings {
        ::wasm_direct_core::tracing::info!(
            "SIGNAL_EXECUTION {{\"sigbpf_ns\":{:?},\"verilog_ns\":{:?}}}",
            signal_cost[0],
            signal_cost[1]
        );
    }
    drop(overlay);
    answer
}
