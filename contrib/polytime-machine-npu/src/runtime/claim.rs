//! Runtime claim of free RNGD PCI functions, in the manner of a DPDK port.
//!
//! A function is free when no driver holds it, when vfio-pci holds it with a
//! closed group, or when the own module serves it and the selected PEs carry no
//! holder. A fresh claim resets each function while the own module is absent,
//! loads the module from its build output through `finit_module` with automatic
//! probing paused, binds exactly the claimed functions and waits for their
//! management devices. Dropping the claim unloads the module it loaded and
//! returns every function to its previous owner.

use std::{
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{self, Read},
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use super::driver::{DriverConfig, RngdSession};
use crate::{arch::furiosa::{Architecture, PCI_VENDOR_ID}, pci::Address};

const RNGD_DEVICE: u16 = 0x0001;
const MODULE: &str = "furiosa_rngd";
const MODULE_FILE: &str = "furiosa_rngd.ko";
const MODULE_AUTHOR: &[u8] = b"author=Connected Data Lake\0";
/// RNGD PE groups follow the hardware cluster of four physical PEs.
const CLUSTER_PES: usize = 4;
const PES: usize = 8;
/// PLDA bridge inside BAR0, its HOST status and the channel CONTROL words.
const PLDA_BASE: u64 = 0x4000_0000;
const PLDA_HOST_STATUS: usize = 0x18c;
const PLDA_CONTROL: usize = 0x41c;
const PLDA_CHANNEL_STRIDE: usize = 0x40;
const READY_WAIT: Duration = Duration::from_secs(60);

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

fn busy(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::ResourceBusy, message.into())
}

fn annotate(path: &Path) -> impl FnOnce(io::Error) -> io::Error + '_ {
    move |error| io::Error::new(error.kind(), format!("{}: {error}", path.display()))
}

fn write_text(path: &Path, text: &str) -> io::Result<()> {
    fs::write(path, text).map_err(annotate(path))
}

fn read_text(path: &Path) -> io::Result<String> {
    fs::read_to_string(path).map_err(annotate(path)).map(|text| text.trim().to_owned())
}

/// The placement an EDF program set asks for, read from its own header.
#[derive(Clone, Copy, Debug)]
pub struct ClaimRequest {
    pub chips: usize,
    pub clusters_per_chip: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Owner {
    Unbound,
    Vfio { driver_override: String },
    Own,
}

/// One PCI function this process holds, its driver index and PE selection.
#[derive(Debug)]
pub struct ClaimedFunction {
    pub address: Address,
    pub chip: u32,
    pub pe_mask: u8,
    previous: Owner,
}

/// Functions held by this process; `Drop` releases them.
#[derive(Debug)]
pub struct DeviceClaim {
    sysfs: PathBuf,
    devfs: PathBuf,
    functions: Vec<ClaimedFunction>,
    loaded_module: bool,
}

#[derive(Clone, Debug)]
struct Function {
    address: Address,
    driver: Option<String>,
}

impl DeviceClaim {
    /// Claim `request.chips` functions with `clusters_per_chip` free PE clusters each.
    pub fn acquire(request: ClaimRequest) -> io::Result<Arc<Self>> {
        Self::acquire_in(Path::new("/sys"), Path::new("/dev"), request)
    }

    pub fn acquire_in(sysfs: &Path, devfs: &Path, request: ClaimRequest) -> io::Result<Arc<Self>> {
        if request.chips == 0 || request.chips > PES
            || !(1..=PES / CLUSTER_PES).contains(&request.clusters_per_chip) {
            return Err(invalid(format!("RNGD claim geometry {request:?}")));
        }
        let lock = ClaimLock::take()?;
        let mut claim = Self {
            sysfs: sysfs.to_owned(),
            devfs: devfs.join("rngd"),
            functions: Vec::new(),
            loaded_module: false,
        };
        if let Err(error) = claim.populate(request) {
            let released = claim.release();
            claim.functions.clear();
            claim.loaded_module = false;
            drop(lock);
            return Err(match released {
                Ok(()) => error,
                Err(release) => io::Error::new(error.kind(), format!("{error}; release: {release}")),
            });
        }
        drop(lock);
        Ok(Arc::new(claim))
    }

    fn populate(&mut self, request: ClaimRequest) -> io::Result<()> {
        let module = self.sysfs.join("module").join(MODULE);
        if module.exists() {
            if !module.join("parameters/io_metrics").exists() {
                return Err(busy("a foreign furiosa_rngd module serves the RNGD functions"));
            }
            self.reuse(request)?;
            if self.functions.len() == request.chips {
                return Ok(());
            }
            if read_text(&module.join("refcnt"))? != "0" || !self.functions.is_empty() {
                return Err(busy(format!(
                    "the own module serves {} free functions of {} and other processes hold it",
                    self.functions.len(), request.chips)));
            }
            // Nobody holds the idle module: unload it so every function resets alone.
            delete_module()?;
        }
        self.fresh(request)
    }

    pub fn functions(&self) -> &[ClaimedFunction] { &self.functions }

    /// One session per claimed function, each retaining this claim until it closes.
    pub fn open_sessions(self: &Arc<Self>, template: &DriverConfig) -> io::Result<Vec<RngdSession>> {
        self.functions.iter().map(|function| {
            let mut config = template.clone();
            config.devfs = self.devfs.clone();
            config.chip = function.chip;
            config.pe_mask = function.pe_mask;
            let mut session = RngdSession::open(config)?;
            session.retain_claim(Arc::clone(self));
            Ok(session)
        }).collect()
    }

    fn inventory(&self) -> io::Result<Vec<Function>> {
        let root = self.sysfs.join("bus/pci/devices");
        let mut functions = Vec::new();
        for entry in fs::read_dir(&root).map_err(annotate(&root))? {
            let path = entry?.path();
            let number = |name: &str| -> io::Result<u16> {
                let text = read_text(&path.join(name))?;
                u16::from_str_radix(text.trim_start_matches("0x"), 16)
                    .map_err(|_| invalid(format!("{}: PCI identity", path.display())))
            };
            if number("vendor")? != PCI_VENDOR_ID || number("device")? != RNGD_DEVICE { continue; }
            let Some(address) = path.file_name().and_then(|name| name.to_str())
                .and_then(|name| name.parse::<Address>().ok()) else { continue };
            let driver = fs::read_link(path.join("driver")).ok()
                .and_then(|link| link.file_name().and_then(|name| name.to_str()).map(str::to_owned));
            functions.push(Function { address, driver });
        }
        functions.sort_by_key(|function| function.address.to_string());
        Ok(functions)
    }

    fn device(&self, address: Address) -> PathBuf {
        self.sysfs.join("bus/pci/devices").join(address.to_string())
    }

    /// Management index and free PE mask of a function the own module serves.
    fn served(&self, address: Address, clusters: usize) -> io::Result<Option<(u32, u8)>> {
        let class = self.sysfs.join("class").join(Architecture::Rngd.management_class());
        let Ok(entries) = fs::read_dir(&class) else { return Ok(None) };
        for entry in entries {
            let path = entry?.path();
            let Some(index) = path.file_name().and_then(|name| name.to_str())
                .and_then(|name| name.strip_prefix("rngd!npu")?.strip_suffix("mgmt")?.parse::<u32>().ok())
            else { continue };
            if read_text(&path.join("busname")).ok().and_then(|text| text.parse::<Address>().ok())
                != Some(address) { continue; }
            if read_text(&path.join(Architecture::Rngd.health_attribute()))? != "0" { return Ok(None); }
            let occupancy = read_text(&path.join("pe_occupancy"))?;
            let held = occupancy.lines().enumerate()
                .filter(|(_, line)| line.trim() != "0").fold(0u8, |mask, (pe, _)| mask | (1 << pe));
            if occupancy.lines().count() < PES { return Ok(None); }
            return Ok(select_mask(held, clusters).map(|mask| (index, mask)));
        }
        Ok(None)
    }

    fn reuse(&mut self, request: ClaimRequest) -> io::Result<()> {
        for function in self.inventory()? {
            if self.functions.len() == request.chips { break; }
            if function.driver.as_deref() != Some(MODULE) { continue; }
            if let Some((chip, pe_mask)) = self.served(function.address, request.clusters_per_chip)? {
                self.functions.push(ClaimedFunction { address: function.address, chip, pe_mask,
                    previous: Owner::Own });
            }
        }
        Ok(())
    }

    fn fresh(&mut self, request: ClaimRequest) -> io::Result<()> {
        let mut selected = Vec::new();
        for function in self.inventory()? {
            if selected.len() == request.chips { break; }
            match function.driver.as_deref() {
                None => selected.push((function.address, Owner::Unbound)),
                Some("vfio-pci") if self.vfio_group_closed(function.address)? => {
                    let driver_override = read_text(&self.device(function.address).join("driver_override"))?;
                    selected.push((function.address, Owner::Vfio { driver_override }));
                }
                _ => {}
            }
        }
        if selected.len() < request.chips {
            return Err(busy(format!("{} free RNGD functions for {} requested", selected.len(), request.chips)));
        }
        let module = locate_module()?;
        for (address, previous) in &selected {
            let device = self.device(*address);
            if matches!(previous, Owner::Vfio { .. }) {
                write_text(&device.join("driver/unbind"), &address.to_string())?;
                write_text(&device.join("driver_override"), "\n")?;
            }
            // The previous owner keeps the function until here; the claim records it first.
            self.functions.push(ClaimedFunction { address: *address, chip: u32::MAX, pe_mask: 0,
                previous: previous.clone() });
            write_text(&device.join("reset"), "1")?;
            quiesce_bridge(&device)?;
        }
        let autoprobe = self.sysfs.join("bus/pci/drivers_autoprobe");
        let previous_autoprobe = read_text(&autoprobe)?;
        write_text(&autoprobe, "0")?;
        let loaded = load_module(&module);
        let restored = write_text(&autoprobe, &previous_autoprobe);
        self.loaded_module = loaded?;
        restored?;
        let bind = self.sysfs.join("bus/pci/drivers").join(MODULE).join("bind");
        for index in 0..self.functions.len() {
            let address = self.functions[index].address;
            write_text(&bind, &address.to_string())?;
            let deadline = Instant::now() + READY_WAIT;
            let (chip, pe_mask) = loop {
                if let Some(found) = self.served(address, request.clusters_per_chip)? {
                    let node = self.devfs.join(format!("npu{}mgmt", found.0));
                    if node.exists() { break found; }
                }
                if Instant::now() >= deadline {
                    return Err(io::Error::new(io::ErrorKind::TimedOut,
                        format!("{address}: own module management device readiness")));
                }
                thread::sleep(Duration::from_millis(50));
            };
            self.functions[index].chip = chip;
            self.functions[index].pe_mask = pe_mask;
        }
        Ok(())
    }

    /// VFIO admits one open of a group; a successful open shows that no process holds it.
    fn vfio_group_closed(&self, address: Address) -> io::Result<bool> {
        let group = fs::read_link(self.device(address).join("iommu_group"))?;
        let Some(name) = group.file_name() else { return Ok(false) };
        match OpenOptions::new().read(true).write(true).open(Path::new("/dev/vfio").join(name)) {
            Ok(_) => Ok(true),
            Err(error) if error.raw_os_error() == Some(libc::EBUSY) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// The caller holds the claim lock.
    fn release(&mut self) -> io::Result<()> {
        let module = self.sysfs.join("module").join(MODULE);
        let mut result = Ok(());
        if self.loaded_module && module.exists() {
            // Closing the last session drops its file references asynchronously.
            let deadline = Instant::now() + Duration::from_secs(5);
            while read_text(&module.join("refcnt"))? != "0" && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(20));
            }
            if read_text(&module.join("refcnt"))? == "0" { result = delete_module(); }
        }
        // Another holder keeps the module and the functions it serves; the
        // previous owners return once the module is gone.
        if module.exists() { return result; }
        for function in &self.functions {
            if let Owner::Vfio { driver_override } = &function.previous {
                let device = self.device(function.address);
                let attempt = write_text(&device.join("driver_override"), driver_override).and_then(|()|
                    write_text(&self.sysfs.join("bus/pci/drivers_probe"), &function.address.to_string()));
                if result.is_ok() { result = attempt; }
            }
        }
        result
    }
}

impl Drop for DeviceClaim {
    fn drop(&mut self) {
        if self.functions.is_empty() && !self.loaded_module { return; }
        let released = ClaimLock::take().and_then(|_lock| self.release());
        if let Err(error) = released {
            eprintln!("RNGD claim release: {error}");
        }
    }
}

/// The lowest free hardware clusters that satisfy the request.
fn select_mask(held: u8, clusters: usize) -> Option<u8> {
    let free = (0..PES / CLUSTER_PES).map(|cluster| 0x0fu8 << (cluster * CLUSTER_PES))
        .filter(|mask| held & mask == 0).collect::<Vec<_>>();
    (free.len() >= clusters).then(|| free[..clusters].iter().fold(0, |mask, cluster| mask | cluster))
}

/// After a function reset the PLDA channels stay idle; stale end/error latches are cleared.
fn quiesce_bridge(device: &Path) -> io::Result<()> {
    let mut command = [0u8; 2];
    let config = device.join("config");
    File::open(&config).and_then(|mut file| {
        file.read_exact(&mut [0u8; 4])?;
        file.read_exact(&mut command)
    }).map_err(annotate(&config))?;
    let decoding = u16::from_le_bytes(command) & 2 != 0;
    if !decoding { write_text(&device.join("enable"), "1")?; }
    let path = device.join("resource0");
    let outcome = (|| {
        let file = OpenOptions::new().read(true).write(true).open(&path).map_err(annotate(&path))?;
        let window = unsafe {
            libc::mmap(core::ptr::null_mut(), 4096, libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED, file.as_raw_fd(), PLDA_BASE as libc::off_t)
        };
        if window == libc::MAP_FAILED { return Err(io::Error::last_os_error()); }
        let word = |offset: usize| window.cast::<u8>().wrapping_add(offset).cast::<u32>();
        let running = (0..8).any(|channel| unsafe {
            word(PLDA_CONTROL + PLDA_CHANNEL_STRIDE * channel).read_volatile() & 1 != 0 });
        if !running {
            unsafe {
                let latched = word(PLDA_HOST_STATUS).read_volatile() & 0xffff;
                word(PLDA_HOST_STATUS).write_volatile(latched);
            }
        }
        unsafe { libc::munmap(window, 4096) };
        if running { Err(busy(format!("{}: a PLDA channel runs after the function reset", device.display()))) }
        else { Ok(()) }
    })();
    if !decoding { write_text(&device.join("enable"), "0")?; }
    outcome
}

fn kernel_release() -> io::Result<String> {
    read_text(Path::new("/proc/sys/kernel/osrelease"))
}

/// The own build output: beside the executable, then the running kernel's module tree.
fn locate_module() -> io::Result<PathBuf> {
    let release = kernel_release()?;
    let vermagic = format!("vermagic={release} ");
    let accepts = |path: &Path| fs::read(path).is_ok_and(|bytes| {
        let has = |needle: &[u8]| bytes.windows(needle.len()).any(|window| window == needle);
        has(MODULE_AUTHOR) && has(b"name=furiosa_rngd\0") && has(vermagic.as_bytes())
    });
    let mut candidates = Vec::new();
    if let Some(directory) = std::env::current_exe().ok().as_deref().and_then(Path::parent) {
        candidates.push(directory.join(MODULE_FILE));
    }
    let mut pending = vec![(Path::new("/lib/modules").join(&release), 0)];
    while let Some((directory, depth)) = pending.pop() {
        let Ok(entries) = fs::read_dir(&directory) else { continue };
        for entry in entries.flatten() {
            let path = entry.path();
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) && depth < 6 {
                pending.push((path, depth + 1));
            } else if path.file_name().is_some_and(|name| name == MODULE_FILE) {
                candidates.push(path);
            }
        }
    }
    candidates.into_iter().find(|path| accepts(path)).ok_or_else(|| io::Error::new(io::ErrorKind::NotFound,
        format!("own {MODULE_FILE} for kernel {release} beside the executable or under /lib/modules/{release}")))
}

/// Ok(true) when this call loaded the module, Ok(false) when another loader won.
///
/// A resident EDF task holds its PE for as long as its bucket's work takes:
/// the long-context attention buckets run for minutes on the PE cores, so
/// the module's per-request deadline is one hour.
fn load_module(path: &Path) -> io::Result<bool> {
    let file = File::open(path).map_err(annotate(path))?;
    let result = unsafe { libc::syscall(libc::SYS_finit_module, file.as_raw_fd(),
        c"ipc_timeout_ms=3600000".as_ptr(), 0) };
    if result == 0 { return Ok(true); }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::EEXIST) { Ok(false) }
    else { Err(io::Error::new(error.kind(), format!("finit_module {}: {error}", path.display()))) }
}

fn delete_module() -> io::Result<()> {
    let name = CString::new(MODULE).map_err(|_| invalid("module name"))?;
    let result = unsafe { libc::syscall(libc::SYS_delete_module, name.as_ptr(), libc::O_NONBLOCK) };
    if result == 0 { Ok(()) } else {
        let error = io::Error::last_os_error();
        Err(io::Error::new(error.kind(), format!("delete_module {MODULE}: {error}")))
    }
}

/// Serializes claim and release among processes on this host.
struct ClaimLock {
    _file: File,
}

impl ClaimLock {
    fn take() -> io::Result<Self> {
        let directory = if Path::new("/run").is_dir() { Path::new("/run") } else { Path::new("/tmp") };
        let path = directory.join("polytime-rngd-claim.lock");
        let file = OpenOptions::new().create(true).truncate(false).read(true).write(true)
            .open(&path).map_err(annotate(&path))?;
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { _file: file })
    }
}
