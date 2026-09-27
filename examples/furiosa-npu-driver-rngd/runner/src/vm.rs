//! Boots a QEMU guest, loads the module there and runs commands inside it.
//!
//! A module load on the build host collides with whatever that host already
//! carries, including real accelerators and other work, so every load, every
//! unload and every device touch belongs to a guest. The guest is an
//! initramfs holding a static shell and the module, booted with a readable
//! kernel image whose release matches the module build tree.
//!
//! The module loads with the parameters the caller names, which reach
//! `insmod` as words after the module, in the order the caller gives them.
//! A value a shell reads as more than one word is refused before a guest is
//! built, because `init` is a shell script and a parameter is a word in it.
//!
//! The guest runs the commands the caller names, one file per command, each
//! bounded by its own timeout and delimited in the console log by the index
//! the caller sees in the printed table. A command's output is the text
//! between its two markers, so the caller reads which output belongs to
//! which command rather than guessing from order.
//!
//! The initramfs carries whatever files the caller names beside busybox and
//! the module. A dynamically linked binary reaches the guest with the
//! libraries `ldd` resolves for it and with its loader, and the guest's
//! `LD_LIBRARY_PATH` names the directories those libraries landed in, so a
//! vendor binary staged on the host runs inside the guest unchanged.
//!
//! The kernel command line carries no `quiet`, so `pr_info` from the module
//! reaches `ttyS0` and lands in the captured log beside the command output.
//!
//! The guest prints markers the host reads back, and every one of them is
//! read. A run with no completion marker is a refusal, so a guest that died
//! early is never read as a guest that passed. A guest naming a kernel
//! release other than the one this run was asked for is a refusal, because
//! the module is built against one release and the loader reads `vermagic`.
//! A guest whose load marker is absent is a refusal, because a module that
//! refused to load answers nothing about itself. A load from which the
//! kernel dropped a parameter is a refusal, because the module then ran its
//! own value for that parameter rather than the one the caller named. A
//! module standing in `lsmod` after its removal was asked for and watched
//! for [`UNLOAD_SECONDS`] seconds is a refusal, because a driver that holds
//! the kernel is a result of the run. The console log is written before
//! every one of those judgements, so a guest that hung leaves its evidence
//! behind.
//!
//! Every marker carries one token, drawn from this host's random source once
//! per run, so a marker belongs to the run being read only when it carries
//! that run's token. The token travels as a file inside the image; `init`
//! reads it, removes it before the first command runs, keeps it in a
//! variable it never exports and never puts it on a command line or on the
//! kernel command line, so a command's shell inherits nothing of it, and a
//! command that prints `GUEST_COMMAND_END 1 rc=0` and `GUEST_RUN_COMPLETE`
//! out of its own text prints two lines this runner reads as ordinary
//! output.
//!
//! What the token establishes is which run a line belongs to, and nothing
//! more. It does not establish that `init` wrote the line. A guest command
//! runs as root, as it must to load a module and open a device node, and a
//! process of that privilege and that uid reads another process's address
//! space through `/proc/<pid>/mem`: `init` is pid 1, it holds the token in
//! a shell variable for the whole run, and the bytes of that variable are
//! there to be read. Reading it is enough to end the run, because a command
//! that prints the two markers with the real token in them and then powers
//! the guest off leaves a log this runner reads as a command that answered
//! `rc=0` and a guest that finished. That is measured rather than supposed:
//! `/mnt/build/polytime-npu-work/09bf-d2-forge/` carries a boot in which one
//! command swept the writable regions of `/proc/1/maps` through
//! `/proc/1/mem`, found the run's token, printed both markers and powered
//! off, and this runner answered `rc=0` and exit status 0 over an empty
//! `command-1.log`.
//!
//! No arrangement of the token inside the guest changes that, because the
//! reader has every privilege the holder has. Closing it means taking that
//! privilege away from the commands, and the privilege is the one the
//! commands exist to exercise. So the guest's code is trusted here because
//! this tree writes it, not because the guest is contained, and a marker is
//! read as a statement of which run it belongs to rather than as proof of
//! who wrote it.
//!
//! What a command answered reaches this runner's own exit status: a command
//! that refused is a refusal here, named with its status and the file its
//! output landed in. The records of an earlier run are removed once this run
//! is past every refusal it can answer from its arguments and from what is
//! on disk, so a `command-1.log` a reader finds beside a run that reached a
//! guest is that run's, and a run refused over its own arguments leaves the
//! last run's records exactly where they were.

use std::{
    path::{Path, PathBuf},
    time::SystemTime,
};

use crate::{
    Layout, Outcome, Refusal, copy_file, kbuild, make_directory, provenance,
    tolerate, write_file,
};

/// The marker the guest prints once its work is finished.
pub const COMPLETE: &str = "GUEST_RUN_COMPLETE";

/// The marker the guest prints with the kernel it is running.
pub const KERNEL: &str = "GUEST_KERNEL";

/// The marker the guest prints when the module loads.
pub const LOADED: &str = "MODULE_LOADED";

/// The marker the guest prints when the module unloads.
pub const UNLOADED: &str = "MODULE_UNLOADED";

/// A successful guest run's token and the exact module bytes it loaded.
pub const RECEIPT: &str = "module.receipt";

/// The marker the guest prints with its count of bound RNGD PCI functions.
pub const BOUND: &str = "RNGD_BOUND";

/// The marker that opens one command's output.
pub const COMMAND_BEGIN: &str = "GUEST_COMMAND_BEGIN";

/// The marker that closes one command's output and carries its status.
pub const COMMAND_END: &str = "GUEST_COMMAND_END";

/// The applets the init script itself calls. A busybox that carries none of
/// one of these is refused before a guest is built, because the refusal is
/// then a sentence rather than a guest that dies at its third line.
const REQUIRED: [&str; 17] = [
    "sh", "mount", "mkdir", "poweroff", "cat", "ls", "echo", "printf",
    "insmod", "rmmod", "lsmod", "dmesg", "sleep", "timeout", "grep", "test",
    "rm",
];

/// The file the token travels in, which `init` reads and then removes.
const TOKEN_FILE: &str = "run.token";

/// The programs on this host's `PATH` that carry out one boot.
const BOOT_PROGRAMS: [&str; 2] = ["timeout", "qemu-system-x86_64"];

/// The seconds the unload is watched for before the guest states it did not
/// finish. The unload is never waited on directly, because a removal that
/// never returns would otherwise take the completion marker with it.
const UNLOAD_SECONDS: u64 = 20;

/// What one guest run is asked to do.
#[derive(Clone, Debug)]
pub struct Request {
    /// The kernel image the guest boots.
    pub kernel: PathBuf,
    /// The static shell the guest root carries.
    pub busybox: PathBuf,
    /// The seconds the whole run is given before it is stopped.
    pub timeout: u64,
    /// The seconds one command is given before it is killed.
    pub command_timeout: u64,
    /// Guest RAM in MiB. When absent, size it from the initramfs archive.
    pub guest_memory_mib: Option<usize>,
    /// The commands the guest runs, in order, after the module load.
    pub commands: Vec<String>,
    /// The extra files the initramfs carries, each `HOST` or `HOST:GUEST`.
    pub files: Vec<String>,
    /// RNGD PCI functions the host has already bound to vfio-pci.
    pub vfio_pci: Vec<String>,
    /// Whether the initramfs carries the module and the guest loads it.
    pub module: bool,
    /// Exact module digest supplied by an isolated VM host's operator.
    pub module_sha256: Option<String>,
    /// The module parameters the guest's `insmod` line carries, each
    /// `NAME=VALUE`, in the order the caller gave them.
    pub parameters: Vec<String>,
}

/// What one command answered inside the guest.
#[derive(Clone, Debug)]
pub struct Answer {
    /// The index the markers carry, counted from one.
    pub index: usize,
    /// The command as the caller wrote it.
    pub command: String,
    /// The status the guest reported, absent when no end marker arrived.
    pub status: Option<i32>,
    /// The file this command's output was written to.
    pub output: PathBuf,
}

/// Boots the guest, loads the module there and answers the console log.
pub fn boot(layout: &Layout, request: &Request) -> Outcome<String> {
    let module = layout.object();
    // Every answer this run can give from its own arguments and from what is
    // on disk stands here, above the removal below. A run refused at this
    // point has written nothing and removed nothing, so the records a reader
    // finds in the run directory are still the last run's and one typo costs
    // no evidence.
    let load = load_line(request)?;
    if !request.kernel.is_file() {
        return Err(Refusal::new(format!(
            "{}: no readable kernel image",
            request.kernel.display()
        )));
    }
    // A path that stands is not a path that opens, and qemu opens this one.
    // The open stands here, so a kernel image this host will not read is a
    // sentence about the argument rather than a guest that never starts.
    readable(&request.kernel, "qemu reads this image to boot the guest")?;
    let shell = examine(&request.busybox)?;
    let mappings = mappings(&request.files)?;
    let named = resolve(&mappings)?;
    let passed = passthrough(request)?;
    if request.module {
        if let Some(digest) = &request.module_sha256 {
            prebuilt(layout, &module, digest)?;
        } else {
            fresh(layout, &module)?;
        }
    }
    for program in BOOT_PROGRAMS {
        resolved(program)?;
    }
    let token = token()?;

    // Whatever an earlier run left here goes now, with every refusal this
    // run can answer on its own already behind it: a record of a run that
    // did not happen is worse than no record, because it reads exactly like
    // a record of one that did.
    let run_directory = layout.guest_run();
    make_directory(&run_directory)?;
    clear(&run_directory)?;
    if request.module {
        println!("module: the guest runs {load}");
    } else {
        println!(
            "module: none, because --no-module was given, and this guest \
             makes no claim about one"
        );
    }
    let root = run_directory.join("root");
    if root.exists()
        && let Err(source) = std::fs::remove_dir_all(&root)
    {
        return Err(Refusal::new(format!("{}: {source}", root.display())));
    }
    for directory in ["bin", "proc", "sys", "dev", "commands"] {
        make_directory(&root.join(directory))?;
    }
    place(&root, &request.busybox, &shell)?;
    if request.module {
        copy_file(&module, &root.join(format!("{}.ko", kbuild::MODULE)))?;
    }
    let libraries = stage(&root, &mappings, &named)?;
    commands(&root, &request.commands)?;
    write_file(&root.join(TOKEN_FILE), &format!("{token}\n"))?;
    write_file(&root.join("init"), &init(request, &libraries, &load))?;
    set_executable(&root.join("init"))?;
    set_executable(&root.join("bin/busybox"))?;

    let manifest = run_directory.join("commands.txt");
    let mut listing = String::new();
    for (index, command) in request.commands.iter().enumerate() {
        listing.push_str(&format!("{} {command}\n", index + 1));
    }
    write_file(&manifest, &listing)?;

    let archive = run_directory.join("initramfs.cpio");
    let packed = pack(&root)?;
    std::fs::write(&archive, &packed).map_err(|source| {
        Refusal::new(format!("{}: {source}", archive.display()))
    })?;

    let minimum_memory = 1024 + packed.len() / (1024 * 1024) * 3;
    let memory = match request.guest_memory_mib {
        Some(value) if value < minimum_memory => {
            return Err(Refusal::new(format!(
                "guest RAM {value} MiB is below the {minimum_memory} MiB initramfs minimum"
            )));
        }
        Some(value) => value,
        None => minimum_memory,
    };
    // `timeout` bounds the run, because a guest that hangs must answer with a
    // refusal rather than hold this command open.
    let mut arguments = vec![
        request.timeout.to_string(),
        "qemu-system-x86_64".to_owned(),
        "-machine".to_owned(),
        if passed.is_empty() {
            "q35,accel=tcg"
        } else {
            "q35,accel=kvm,kernel-irqchip=split"
        }
        .to_owned(),
        "-cpu".to_owned(),
        if passed.is_empty() { "max" } else { "host" }.to_owned(),
        "-m".to_owned(),
        memory.to_string(),
        "-smp".to_owned(),
        "2".to_owned(),
        "-nographic".to_owned(),
        "-no-reboot".to_owned(),
        "-nic".to_owned(),
        "none".to_owned(),
        "-kernel".to_owned(),
        request.kernel.display().to_string(),
        "-initrd".to_owned(),
        archive.display().to_string(),
    ];
    if !passed.is_empty() {
        // A passed-through PCI function needs a guest IOMMU group before
        // wasm-direct-core can take it through virt-pci and vfio-pci. The
        // group also gives its DMA buffers a translated guest IOVA.
        arguments.push("-device".to_owned());
        arguments.push("intel-iommu,intremap=on,caching-mode=on".to_owned());
    }
    for (index, bdf) in passed.iter().enumerate() {
        let port = format!("rngd-port-{index}");
        arguments.push("-device".to_owned());
        arguments.push(format!("pcie-root-port,id={port}"));
        arguments.push("-device".to_owned());
        arguments.push(format!("vfio-pci,host={bdf},bus={port}"));
    }
    // No `quiet`: the module's `pr_info` lines reach `ttyS0` and land in
    // the captured log. The token stays out of /proc/cmdline.
    arguments.push("-append".to_owned());
    arguments.push(if passed.is_empty() {
        "console=ttyS0 panic=-1 rdinit=/init".to_owned()
    } else {
        "console=ttyS0 panic=-1 rdinit=/init intel_iommu=on".to_owned()
    });
    // The console log is written whatever the status was, because a guest
    // that hung until the bound expired is exactly the guest whose log is
    // worth reading.
    let (finished, log) =
        tolerate(Path::new("timeout"), &arguments, Some(&run_directory), &[])?;
    let recorded = run_directory.join("boot.log");
    write_file(&recorded, &log)?;
    println!("guest log: {}", recorded.display());
    let answers = split(&log, &request.commands, &run_directory, &token)?;
    report(&answers);
    if !finished {
        println!("qemu ended with a non-zero status, which the bound explains");
    }
    let complete = format!("{COMPLETE} {token}");
    if !log.lines().any(|line| line.trim() == complete) {
        return Err(Refusal::new(format!(
            "{}: no line reads `{complete}`, so the guest did not reach the \
             end of its own init and every record here is partial",
            recorded.display()
        )));
    }
    // The release the guest booted, out of the marker `init` prints before
    // it loads anything. The module is built against one release and the
    // loader reads `vermagic`, so a guest on another release answers a
    // different question from the one this run asked.
    let marker = format!("{KERNEL} {token} ");
    let Some(version) = log
        .lines()
        .find_map(|line| line.trim().strip_prefix(&marker))
    else {
        return Err(Refusal::new(format!(
            "{}: no line reads `{KERNEL} {token}`, so the guest named no \
             kernel and this run says nothing about which one it ran",
            recorded.display()
        )));
    };
    if !version.contains(&layout.release) {
        return Err(Refusal::new(format!(
            "{}: the guest runs `{version}`, and this run names {} as the \
             release the module is built against, so the guest that answered \
             here is not the guest that was asked for",
            recorded.display(),
            layout.release
        )));
    }
    if request.module {
        // A load that refused leaves a guest with no driver in it, and every
        // command after it reads a kernel this module never entered.
        let loaded = format!("{LOADED} {token}");
        if !log.lines().any(|line| line.trim() == loaded) {
            return Err(Refusal::new(format!(
                "{}: no line reads `{loaded}`, so `{load}` refused inside \
                 the guest and every record here was taken from a kernel \
                 this module never entered",
                recorded.display()
            )));
        }
        let dropped = ignored(&log, &token);
        if !dropped.is_empty() {
            return Err(Refusal::new(format!(
                "{}: the kernel dropped {} of the parameters `{load}` \
                 carries, {}, so this guest ran {}'s own value for each of \
                 them and answers nothing about the value that was named",
                recorded.display(),
                dropped.len(),
                dropped.join(", "),
                kbuild::MODULE
            )));
        }
        if !passed.is_empty() {
            let expected = format!("{BOUND} {token} {}", passed.len());
            if !log.lines().any(|line| line.trim() == expected) {
                return Err(Refusal::new(format!(
                    "{}: the guest did not bind all {} passed RNGD PCI functions; \
                     expected `{expected}`",
                    recorded.display(),
                    passed.len(),
                )));
            }
        }
    }
    for answer in &answers {
        if answer.status.is_none() {
            return Err(Refusal::new(format!(
                "{}: command {} left no end marker",
                recorded.display(),
                answer.index
            )));
        }
    }
    // What the guest answered is this runner's answer. A command that
    // refused is named here with the status it gave and the file its output
    // landed in, and the exit status of this process states it.
    let refused = answers
        .iter()
        .filter(|answer| answer.status != Some(0))
        .collect::<Vec<_>>();
    if !refused.is_empty() {
        let mut named = String::new();
        for answer in &refused {
            named.push_str(&format!(
                "\n  command {} answered rc={} : {}\n    {}",
                answer.index,
                answer.status.unwrap_or(-1),
                answer.command,
                answer.output.display()
            ));
        }
        return Err(Refusal::new(format!(
            "{} of {} guest commands answered a non-zero status:{named}",
            refused.len(),
            answers.len()
        )));
    }
    if request.module {
        // The guest asks for the removal, watches the module list for
        // [`UNLOAD_SECONDS`] and states what it saw. A module still listed
        // there holds a kernel that cannot be given back, which is a result
        // of the run and is answered as one.
        let unloaded = format!("{UNLOADED} {token}");
        if !log.lines().any(|line| line.trim() == unloaded) {
            return Err(Refusal::new(format!(
                "{}: no line reads `{unloaded}`, so {} stood in the guest's \
                 module list {UNLOAD_SECONDS} seconds after its removal was \
                 asked for",
                recorded.display(),
                kbuild::MODULE
            )));
        }
    }
    if request.module {
        let hashes = provenance::digests(std::slice::from_ref(&module))?;
        let hash = hashes.first().ok_or_else(|| {
            Refusal::new(format!(
                "{}: sha256sum named no module",
                module.display()
            ))
        })?;
        write_file(&run_directory.join(RECEIPT), &format!("{token} {hash}\n"))?;
    }
    Ok(log)
}

/// Every parameter name the load carried that the kernel then dropped.
///
/// `parse_args` answers a name no parameter of this module declares with
/// `<module>: unknown parameter '<name>' ignored` and lets the load succeed,
/// so the module runs with its own value for that parameter while `insmod`
/// answers 0 and the guest prints its load marker. The line is the kernel's
/// own, it names the module and the parameter, and it is read back here out
/// of the console log the run just wrote.
///
/// The kernel prints it while the module loads, which is before the first
/// command marker, so the reading ends at that marker and the text a command
/// prints reaches no decision here.
fn ignored(log: &str, token: &str) -> Vec<String> {
    let opening = format!("{COMMAND_BEGIN} {token} ");
    let mark = format!("{}: unknown parameter '", kbuild::MODULE);
    let mut found = Vec::new();
    for line in log.lines() {
        let line = line.trim();
        if line.starts_with(&opening) {
            break;
        }
        let Some((_, rest)) = line.split_once(&mark) else {
            continue;
        };
        let Some((name, _)) = rest.split_once('\'') else {
            continue;
        };
        remember(&mut found, name.to_owned());
    }
    found
}

/// Admits only RNGD functions the host has already assigned to vfio-pci.
///
/// This is a read-only host preflight. The guest owns the function only while
/// QEMU runs, and this runner never binds, unbinds or loads a host driver.
fn passthrough(request: &Request) -> Outcome<Vec<String>> {
    if request.vfio_pci.is_empty() {
        return Ok(Vec::new());
    }
    let mut passed = Vec::new();
    for raw in &request.vfio_pci {
        let bdf = raw.to_ascii_lowercase();
        let bytes = bdf.as_bytes();
        let valid = bytes.len() == 12
            && bytes[4] == b':'
            && bytes[7] == b':'
            && bytes[10] == b'.'
            && bytes[11] <= b'7'
            && [0, 1, 2, 3, 5, 6, 8, 9, 11]
                .into_iter()
                .all(|index| bytes[index].is_ascii_hexdigit())
            && u8::from_str_radix(&bdf[8..10], 16).is_ok_and(|slot| slot <= 31);
        if !valid {
            return Err(Refusal::new(format!(
                "{raw}: expected a PCI address DDDD:BB:SS.F with slot 00-1f and function 0-7"
            )));
        }
        if passed.contains(&bdf) {
            return Err(Refusal::new(format!(
                "{bdf}: duplicate VFIO PCI function"
            )));
        }
        let device = Path::new("/sys/bus/pci/devices").join(&bdf);
        let vendor = pci_identity(&device.join("vendor"))?;
        let product = pci_identity(&device.join("device"))?;
        if vendor != "0x1ed2" || product != "0x0001" {
            return Err(Refusal::new(format!(
                "{bdf}: PCI identity {vendor}:{product} is outside RNGD 1ed2:0001"
            )));
        }
        let driver =
            device.join("driver").canonicalize().map_err(|source| {
                Refusal::new(format!(
                    "{}: {source}",
                    device.join("driver").display()
                ))
            })?;
        if driver.file_name().is_none_or(|name| name != "vfio-pci") {
            return Err(Refusal::new(format!(
                "{bdf}: host driver is {}, expected a pre-bound vfio-pci function",
                driver.display()
            )));
        }
        passed.push(bdf);
    }
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/kvm")
        .map_err(|source| {
            Refusal::new(format!("/dev/kvm: {source}; VFIO runs use KVM"))
        })?;
    Ok(passed)
}

/// Reads one sysfs PCI identity word.
fn pci_identity(path: &Path) -> Outcome<String> {
    std::fs::read_to_string(path)
        .map(|value| value.trim().to_ascii_lowercase())
        .map_err(|source| Refusal::new(format!("{}: {source}", path.display())))
}

/// One run's token, drawn from this host's random source.
fn token() -> Outcome<String> {
    use std::io::Read;

    let mut source = std::fs::File::open("/dev/urandom")
        .map_err(|source| Refusal::new(format!("/dev/urandom: {source}")))?;
    let mut bytes = [0u8; 16];
    source
        .read_exact(&mut bytes)
        .map_err(|source| Refusal::new(format!("/dev/urandom: {source}")))?;
    let mut text = String::new();
    for byte in bytes {
        text.push_str(&format!("{byte:02x}"));
    }
    Ok(text)
}

/// Removes the records an earlier run left in this directory.
///
/// The console log and every command log go, because a file from another
/// run reads exactly like a file from this one. This runs once [`boot`] is
/// past every refusal it can answer from its arguments and from what is on
/// disk, so a run refused over a parameter, a path or a stale module leaves
/// the last run's records standing and a reader keeps the evidence they
/// had.
fn clear(run_directory: &Path) -> Outcome<()> {
    let Ok(entries) = std::fs::read_dir(run_directory) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let stale = name == "boot.log"
            || name == RECEIPT
            || (name.starts_with("command-") && name.ends_with(".log"));
        if !stale {
            continue;
        }
        let path = entry.path();
        std::fs::remove_file(&path).map_err(|source| {
            Refusal::new(format!("{}: {source}", path.display()))
        })?;
        println!("guest run: removed {}", path.display());
    }
    Ok(())
}

/// Refuses a module older than any source the module is built from.
///
/// This runner verifies rather than builds, because a build is the `build`
/// command's work and a guest run that quietly rebuilt would hide which
/// module it booted. `--build-module` runs that build first, and then this
/// same verification passes on the module that build produced.
fn fresh(layout: &Layout, module: &Path) -> Outcome<()> {
    if !module.is_file() {
        return Err(Refusal::new(format!(
            "{}: build the module before booting a guest",
            module.display()
        )));
    }
    let built = modified(module)?;
    let mut sources = Vec::new();
    collect(&layout.guest(), &mut sources)?;
    sources.push(layout.archive_object());
    sources.push(layout.module().join("main.o"));
    let mut counted = 0;
    for source in &sources {
        if !source.is_file() {
            continue;
        }
        counted += 1;
        let stamp = modified(source)?;
        if stamp > built {
            return Err(Refusal::new(format!(
                "{}: the module is older than {}: module {built}, source {stamp}, \
                 in seconds since the epoch; run the `build` command or pass \
                 --build-module",
                module.display(),
                source.display()
            )));
        }
    }
    println!(
        "module: {} is newer than each of {counted} sources",
        module.display()
    );
    // An mtime says only "newer than", and one `touch` satisfies it, as does
    // a module copied in from another work directory. What the module was
    // built from is read from the module itself and recomputed from the tree.
    provenance::verify(layout, module)
}

/// Checks an exact module transferred from a separately verified builder.
///
/// A VM host may hold only the module, kernel image and runner. The digest
/// binds this run to the bytes the builder reviewed, while `vermagic` binds
/// those bytes to the guest kernel release requested here. The normal local
/// build path additionally checks every source through [`fresh`].
fn prebuilt(layout: &Layout, module: &Path, expected: &str) -> Outcome<()> {
    if expected.len() != 64
        || !expected.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(Refusal::new(
            "--module-sha256 expects exactly 64 hexadecimal characters",
        ));
    }
    let hashes = provenance::digests(&[module.to_path_buf()])?;
    let found = hashes.first().ok_or_else(|| {
        Refusal::new(format!("{}: sha256sum named no module", module.display()))
    })?;
    if found != &expected.to_ascii_lowercase() {
        return Err(Refusal::new(format!(
            "{}: module SHA-256 is {found}, expected {expected}",
            module.display()
        )));
    }
    let vermagic = crate::capture(
        Path::new("modinfo"),
        &[
            "-F".to_owned(),
            "vermagic".to_owned(),
            module.display().to_string(),
        ],
        None,
        &[],
    )?;
    if vermagic.split_whitespace().next() != Some(layout.release.as_str()) {
        return Err(Refusal::new(format!(
            "{}: vermagic is {:?}, expected guest kernel {}",
            module.display(),
            vermagic.trim(),
            layout.release
        )));
    }
    let sources = crate::capture(
        Path::new("modinfo"),
        &[
            "-F".to_owned(),
            provenance::FIELD.to_owned(),
            module.display().to_string(),
        ],
        None,
        &[],
    )?;
    if sources.trim().len() != 64
        || !sources.trim().bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(Refusal::new(format!(
            "{}: the transferred module carries no source manifest digest",
            module.display()
        )));
    }
    println!(
        "module: {} matches SHA-256 {found}, kernel {} and sources={}",
        module.display(),
        layout.release,
        sources.trim()
    );
    Ok(())
}

/// One file's modification time, in seconds since the epoch.
fn modified(path: &Path) -> Outcome<u64> {
    let metadata = std::fs::metadata(path).map_err(|source| {
        Refusal::new(format!("{}: {source}", path.display()))
    })?;
    let stamp = metadata.modified().map_err(|source| {
        Refusal::new(format!("{}: {source}", path.display()))
    })?;
    let since =
        stamp
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(|source| {
                Refusal::new(format!("{}: {source}", path.display()))
            })?;
    Ok(since.as_secs())
}

/// What the shell this run was given carries.
#[derive(Clone, Debug)]
struct Shell {
    /// Every applet the binary carries, sorted and holding no duplicate.
    applets: Vec<String>,
    /// Every shared library the binary loads, as paths on this host.
    libraries: Vec<String>,
}

/// Reads the static shell and answers what it carries.
///
/// A busybox missing an applet `init` calls is a guest that dies at its
/// third line, and a busybox whose libraries this host cannot resolve is a
/// guest that starts no shell at all. Both are answers about the argument
/// rather than about the guest, so both are read here, before a guest is
/// built and before this run removes the records of the last one.
fn examine(busybox: &Path) -> Outcome<Shell> {
    if !busybox.is_file() {
        return Err(Refusal::new(format!(
            "{}: no readable shell for the guest root",
            busybox.display()
        )));
    }
    readable(busybox, "the guest root carries this shell")?;
    let libraries = libraries(busybox, &[])?;
    for library in &libraries {
        readable(
            Path::new(library),
            "the guest root carries it beside the shell",
        )?;
    }
    let listing = crate::capture(busybox, &["--list".to_owned()], None, &[]);
    let mut applets = Vec::new();
    if let Ok(listing) = listing {
        for line in listing.lines() {
            let name = line.trim();
            if !name.is_empty() && !name.contains('/') && name != "busybox" {
                applets.push(name.to_owned());
            }
        }
    }
    for required in REQUIRED {
        if !applets.iter().any(|applet| applet == required) {
            return Err(Refusal::new(format!(
                "{}: carries no {required} applet",
                busybox.display()
            )));
        }
    }
    applets.sort();
    applets.dedup();
    Ok(Shell { applets, libraries })
}

/// Places the static shell and links every applet it carries.
fn place(root: &Path, busybox: &Path, shell: &Shell) -> Outcome<()> {
    copy_file(busybox, &root.join("bin/busybox"))?;
    for library in &shell.libraries {
        let inside = root.join(library.trim_start_matches('/'));
        copy_file(Path::new(library), &inside)?;
    }
    for applet in &shell.applets {
        let link = root.join("bin").join(applet);
        if link.exists() {
            continue;
        }
        std::os::unix::fs::symlink("busybox", &link).map_err(|source| {
            Refusal::new(format!("{}: {source}", link.display()))
        })?;
    }
    println!("guest shell: busybox with {} applets", shell.applets.len());
    Ok(())
}

/// The host path and the guest path of every file this run was asked to
/// carry.
///
/// Each mapping is `HOST` or `HOST:GUEST`. A mapping spelled some other way,
/// a host path that is not there, and a host path this host will not open
/// are answers about the argument, so they are read here, before a guest is
/// built and before this run removes the records of the last one.
///
/// Presence and readability are two different answers, and the copy into
/// the initramfs asks for the second: it opens every file a mapping names.
/// Every one of those files is opened here as well, which is the file
/// itself when the mapping names one and each regular file underneath when
/// it names a directory.
fn mappings(files: &[String]) -> Outcome<Vec<(PathBuf, String)>> {
    let mut rules = Vec::new();
    for mapping in files {
        let (from, to) = divide(mapping)?;
        if !from.exists() {
            return Err(Refusal::new(format!("{}: absent", from.display())));
        }
        for source in &beneath(&from)? {
            readable(source, "the initramfs carries it into the guest")?;
        }
        rules.push((from, to));
    }
    Ok(rules)
}

/// Every shared library the named files load, resolved on this host.
///
/// Each ELF file the mappings name is read by `ldd` with every directory
/// those mappings occupy on its search path, which are the directories the
/// same trees occupy inside the guest. A library `ldd` does not resolve is a
/// refusal here, where it names a file and where nothing has been written
/// yet, rather than a guest that fails to start a binary. A library this
/// host resolves and will not open is one the copy into the initramfs would
/// stop at, so each one is opened here too.
fn resolve(rules: &[(PathBuf, String)]) -> Outcome<Vec<String>> {
    let mut search: Vec<String> = Vec::new();
    for (from, _) in rules {
        for source in &beneath(from)? {
            if let Some(parent) = source.parent() {
                remember(&mut search, parent.display().to_string());
            }
        }
    }
    let mut named = Vec::new();
    for (from, _) in rules {
        for source in &beneath(from)? {
            if !elf(source) {
                continue;
            }
            for library in libraries(source, &search)? {
                remember(&mut named, library);
            }
        }
    }
    for library in &named {
        readable(
            Path::new(library),
            "the initramfs carries it beside the binary that names it",
        )?;
    }
    Ok(named)
}

/// Every regular file one mapping names, which is the file itself when the
/// mapping names a file and every file under it when it names a directory.
fn beneath(from: &Path) -> Outcome<Vec<PathBuf>> {
    let mut sources = Vec::new();
    if from.is_dir() {
        collect(from, &mut sources)?;
    } else {
        sources.push(from.to_path_buf());
    }
    Ok(sources)
}

/// Copies the files the caller named into the initramfs with the libraries
/// [`resolve`] found, and answers the guest directories those landed in.
///
/// A host directory is copied whole, symbolic links kept as links, so a
/// library's `SONAME` link reaches the guest beside the file it names.
fn stage(
    root: &Path,
    rules: &[(PathBuf, String)],
    named: &[String],
) -> Outcome<Vec<String>> {
    let mut inside: Vec<String> = Vec::new();
    for (from, to) in rules {
        let target = root.join(to.trim_start_matches('/'));
        if from.is_dir() {
            copy_tree(from, &target)?;
        } else {
            copy_file(from, &target)?;
        }
        println!("guest file: {} -> {to}", from.display());
        for directory in directories(&target, to)? {
            remember(&mut inside, directory);
        }
    }
    for library in named {
        let path = Path::new(library);
        let mut guest = format!("/{}", library.trim_start_matches('/'));
        for (from, to) in rules {
            if let Ok(rest) = path.strip_prefix(from) {
                guest =
                    format!("{}/{}", to.trim_end_matches('/'), rest.display());
                break;
            }
        }
        let target = root.join(guest.trim_start_matches('/'));
        if !target.exists() {
            copy_file(path, &target)?;
            println!("guest library: {library} -> {guest}");
        }
        if let Some(parent) = Path::new(&guest).parent() {
            remember(&mut inside, parent.display().to_string());
        }
    }
    Ok(inside)
}

/// Adds one entry to a list that keeps its order and holds no duplicate.
fn remember(list: &mut Vec<String>, entry: String) {
    if !list.contains(&entry) {
        list.push(entry);
    }
}

/// The host path and the guest path one mapping names.
///
/// A mapping is `HOST:GUEST` when its last colon is followed by an absolute
/// path, and `HOST` alone otherwise, in which case the file lands at the
/// same absolute path it has on the host.
fn divide(mapping: &str) -> Outcome<(PathBuf, String)> {
    if let Some((left, right)) = mapping.rsplit_once(':')
        && right.starts_with('/')
        && !left.is_empty()
    {
        return Ok((PathBuf::from(left), right.to_owned()));
    }
    let from = PathBuf::from(mapping);
    if !from.is_absolute() {
        return Err(Refusal::new(format!(
            "{mapping}: name an absolute host path, or HOST:/guest/path"
        )));
    }
    let to = from.display().to_string();
    Ok((from, to))
}

/// Every guest directory under one placed tree that holds a shared object.
fn directories(target: &Path, guest: &str) -> Outcome<Vec<String>> {
    let mut found = Vec::new();
    if target.is_file() {
        if let Some(parent) = Path::new(guest).parent() {
            found.push(parent.display().to_string());
        }
        return Ok(found);
    }
    let mut entries = Vec::new();
    collect(target, &mut entries)?;
    for entry in &entries {
        let name = match entry.file_name() {
            Some(name) => name.to_string_lossy().into_owned(),
            None => continue,
        };
        if !name.contains(".so") {
            continue;
        }
        let rest = match entry.strip_prefix(target) {
            Ok(rest) => rest.to_path_buf(),
            Err(_) => continue,
        };
        let mut directory =
            format!("{}/{}", guest.trim_end_matches('/'), rest.display());
        if let Some(parent) = Path::new(&directory).parent() {
            directory = parent.display().to_string();
        }
        if !found.contains(&directory) {
            found.push(directory);
        }
    }
    Ok(found)
}

/// Refuses a path this run reads that this host will not open, and one that
/// is no regular file.
///
/// A file that stands and denies an open passes every test of presence and
/// answers at the copy, which is past the point where the last run's
/// records are removed. The test is the open itself, because an open is
/// what the copy performs and a mode alone answers for neither an access
/// list nor a mount that denies the read.
///
/// The kind is read first, by a `stat` that blocks for nothing. A pipe
/// answers an open only once a writer arrives and a character device
/// answers one forever, so each of them is a copy that never returns, and
/// this run carries regular files into its guest.
fn readable(path: &Path, purpose: &str) -> Outcome<()> {
    let metadata = std::fs::metadata(path).map_err(|source| {
        Refusal::new(format!("{}: {source}, and {purpose}", path.display()))
    })?;
    if !metadata.is_file() {
        return Err(Refusal::new(format!(
            "{}: this run carries regular files, this is none, and {purpose}",
            path.display()
        )));
    }
    std::fs::File::open(path).map(|_| ()).map_err(|source| {
        Refusal::new(format!("{}: {source}, and {purpose}", path.display()))
    })
}

/// Refuses a program this boot runs that this host's `PATH` does not carry.
///
/// The guest is started by `timeout` and `qemu-system-x86_64`. A name that
/// resolves to nothing answers `No such file or directory` at the spawn,
/// which stands after the image is packed and after the last run's records
/// are gone, so the lookup the spawn performs — the first directory of
/// `PATH` holding an executable file of that name — stands here instead.
fn resolved(program: &str) -> Outcome<()> {
    let path = std::env::var("PATH").unwrap_or_default();
    for directory in path.split(':') {
        if directory.is_empty() {
            continue;
        }
        let candidate = Path::new(directory).join(program);
        let Ok(metadata) = std::fs::metadata(&candidate) else {
            continue;
        };
        if metadata.is_file() && executable(&metadata) {
            return Ok(());
        }
    }
    Err(Refusal::new(format!(
        "{program}: no directory of PATH carries an executable of this \
         name, and this boot runs it"
    )))
}

/// Whether one file opens with the ELF signature.
fn elf(path: &Path) -> bool {
    let Ok(contents) = std::fs::read(path) else {
        return false;
    };
    contents.starts_with(b"\x7fELF")
}

/// Copies a directory tree, keeping symbolic links as links.
fn copy_tree(from: &Path, to: &Path) -> Outcome<()> {
    make_directory(to)?;
    let entries = std::fs::read_dir(from).map_err(|source| {
        Refusal::new(format!("{}: {source}", from.display()))
    })?;
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let target = to.join(&name);
        let metadata = std::fs::symlink_metadata(&path).map_err(|source| {
            Refusal::new(format!("{}: {source}", path.display()))
        })?;
        if metadata.file_type().is_symlink() {
            let points = std::fs::read_link(&path).map_err(|source| {
                Refusal::new(format!("{}: {source}", path.display()))
            })?;
            if target.exists() {
                continue;
            }
            std::os::unix::fs::symlink(&points, &target).map_err(|source| {
                Refusal::new(format!("{}: {source}", target.display()))
            })?;
        } else if metadata.is_dir() {
            copy_tree(&path, &target)?;
        } else {
            copy_file(&path, &target)?;
            let mode = executable(&metadata);
            if mode {
                set_executable(&target)?;
            }
        }
    }
    Ok(())
}

/// Whether one file carries an execute bit.
fn executable(metadata: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    metadata.permissions().mode() & 0o111 != 0
}

/// Writes one file per command the guest runs.
fn commands(root: &Path, commands: &[String]) -> Outcome<()> {
    for (index, command) in commands.iter().enumerate() {
        let path = root.join(format!("commands/{}.sh", index + 1));
        write_file(&path, &format!("{command}\n"))?;
    }
    Ok(())
}

/// The `insmod` line the guest runs, carrying every module parameter.
///
/// A parameter is a name, `=` and a value, and it reaches the guest as a word
/// of `init`, which a shell splits on whitespace and reads its own
/// metacharacters in. A value carrying either becomes a second word or a
/// second command inside the guest, so every parameter passing here is a name
/// of letters, digits and underscores and a value of [`admissible`] bytes,
/// and the refusal for anything else lands on this host, before a guest is
/// built.
///
/// A run that loads no module carries no parameter either: there is nothing
/// for one to reach, and a parameter dropped on this host leaves no line in
/// the guest's console log for [`ignored`] to read, so the drop would be
/// answered by nobody.
fn load_line(request: &Request) -> Outcome<String> {
    if !request.module && !request.parameters.is_empty() {
        return Err(Refusal::new(format!(
            "--module-parameter {} stands beside --no-module, and a guest \
             that loads no module has nothing to pass it to",
            request.parameters.join(" ")
        )));
    }
    let mut line = format!("/bin/insmod /{}.ko", kbuild::MODULE);
    for parameter in &request.parameters {
        let Some((name, value)) = parameter.split_once('=') else {
            return Err(Refusal::new(format!(
                "module parameter {parameter:?} carries no `=`, and a \
                 parameter is a name, `=` and a value"
            )));
        };
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            return Err(Refusal::new(format!(
                "module parameter {parameter:?} names {name:?}, and a \
                 parameter name is letters, digits and underscores"
            )));
        }
        if value.is_empty() || !value.bytes().all(admissible) {
            return Err(Refusal::new(format!(
                "module parameter {parameter:?} carries {value:?}, and a \
                 value is one or more of these bytes: letters, digits, \
                 `_-.,:+/`"
            )));
        }
        line.push(' ');
        line.push_str(parameter);
    }
    Ok(line)
}

/// Whether one byte may stand in a module parameter's value.
///
/// These are the bytes a shell passes through as themselves, and they cover
/// what the kernel's own parameter types read: a number, a name, a list
/// separated by commas, a path.
fn admissible(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(byte, b'_' | b'-' | b'.' | b',' | b':' | b'+' | b'/')
}

/// The guest's first process.
///
/// The token is read from its file and the file is removed before any
/// command runs. It stays in a variable this script never exports and never
/// passes as an argument, so a command's own shell, which is a child of
/// this one, inherits it neither in its environment nor on a command line,
/// and finds it in no file of the image.
///
/// It stays in this shell's own memory for the whole run, where a command
/// that goes looking reads it through `/proc/1/mem`. The module doc names
/// the run that measured that. What is kept from a command here is what a
/// command inherits, which is what keeps a command that spells a marker out
/// of its own text from ending a record; what is not kept from it is the
/// token itself.
fn init(request: &Request, libraries: &[String], load: &str) -> String {
    let module = kbuild::MODULE;
    let mut script = String::from("#!/bin/sh\n");
    script.push_str("/bin/mount -t proc proc /proc\n");
    script.push_str("/bin/mount -t sysfs sysfs /sys\n");
    script.push_str("/bin/mount -t devtmpfs devtmpfs /dev\n");
    script.push_str(&format!("token=$(/bin/cat /{TOKEN_FILE})\n"));
    script.push_str(&format!("/bin/rm -f /{TOKEN_FILE}\n"));
    script.push_str("export PATH=/bin\n");
    if !libraries.is_empty() {
        script.push_str(&format!(
            "export LD_LIBRARY_PATH={}\n",
            libraries.join(":")
        ));
    }
    // The release marker carries the token as every other marker does, and
    // the version follows it as its own line's remainder, because
    // `/proc/version` is a sentence of many words and `printf '%s'` takes
    // one.
    script.push_str(&format!("printf '%s %s ' {KERNEL} \"$token\"\n"));
    script.push_str("/bin/cat /proc/version\n");
    if request.module {
        script.push_str("loaded=0\n");
        script.push_str(&format!(
            "if {load}; then echo {LOADED} $token; \
             loaded=1; else echo MODULE_LOAD_REFUSED; fi\n"
        ));
        script.push_str("/bin/lsmod\n");
        script.push_str(&format!("/bin/dmesg | /bin/grep {module}\n"));
        if !request.vfio_pci.is_empty() {
            script.push_str("bound=0\n");
            script.push_str("for device in /sys/bus/pci/drivers/furiosa_rngd/????:??:??.?; do\n");
            script.push_str(
                "  if [ -L \"$device\" ]; then bound=$((bound+1)); fi\n",
            );
            script.push_str("done\n");
            script.push_str(&format!(
                "printf '%s %s %s\\n' {BOUND} \"$token\" \"$bound\"\n"
            ));
        }
    }
    for index in 1..=request.commands.len() {
        script.push_str(&format!(
            "printf '%s %s %s\\n' {COMMAND_BEGIN} \"$token\" {index}\n"
        ));
        script.push_str(&format!(
            "/bin/timeout -s KILL {} /bin/sh /commands/{index}.sh 2>&1\n",
            request.command_timeout
        ));
        script.push_str(&format!(
            "printf '%s %s %s rc=%d\\n' {COMMAND_END} \"$token\" {index} $?\n"
        ));
    }
    // The unload is started and then watched, never waited on: a removal
    // that never returns leaves a task the guest cannot reap, and waiting on
    // it would take the completion marker and the power-off with it. The
    // module leaving `lsmod` is what the guest reports, and nothing is
    // reported at all when no module was loaded.
    if !request.module {
        script.push_str(&format!("echo {COMPLETE} $token\n"));
        script.push_str("/bin/poweroff -f\n");
        return script;
    }
    script.push_str("if [ $loaded -eq 1 ]; then\n");
    script.push_str(&format!("/bin/rmmod {module} &\n"));
    script.push_str("waited=0\n");
    script.push_str(&format!(
        "while [ $waited -lt {UNLOAD_SECONDS} ] && \
         /bin/lsmod | /bin/grep -q '^{module} '; do\n"
    ));
    script.push_str("/bin/sleep 1\n");
    script.push_str("waited=$((waited+1))\n");
    script.push_str("done\n");
    script.push_str(&format!(
        "if /bin/lsmod | /bin/grep -q '^{module} '; then echo MODULE_UNLOAD_REFUSED; \
         else echo {UNLOADED} $token; fi\n"
    ));
    script.push_str("fi\n");
    script.push_str(&format!("echo {COMPLETE} $token\n"));
    script.push_str("/bin/poweroff -f\n");
    script
}

/// Every shared library one binary loads.
fn libraries(binary: &Path, search: &[String]) -> Outcome<Vec<String>> {
    let variables = if search.is_empty() {
        Vec::new()
    } else {
        vec![("LD_LIBRARY_PATH".to_owned(), search.join(":"))]
    };
    let listing = crate::capture(
        Path::new("ldd"),
        &[binary.display().to_string()],
        None,
        &variables,
    );
    let listing = match listing {
        Ok(listing) => listing,
        // A static binary answers `not a dynamic executable` with a non-zero
        // status, which names no library rather than a failure.
        Err(_) => return Ok(Vec::new()),
    };
    let mut found = Vec::new();
    for line in listing.lines() {
        if line.contains("not found") {
            return Err(Refusal::new(format!(
                "{}: {}, and a guest cannot resolve what this host cannot",
                binary.display(),
                line.trim()
            )));
        }
        for field in line.split_whitespace() {
            if field.starts_with('/') && Path::new(field).is_file() {
                found.push(field.to_owned());
            }
        }
    }
    found.sort();
    found.dedup();
    Ok(found)
}

/// Writes one file per command's output and answers what each command did.
///
/// A marker is one of this run's markers only when it carries this run's
/// token. A line that spells one without the token is ordinary output and
/// is collected as such, so a command that prints `GUEST_COMMAND_END` out
/// of its own text closes nothing and one that prints
/// `GUEST_COMMAND_BEGIN` opens nothing. A command that first reads the
/// token out of `/proc/1/mem` closes the record, as the module doc states
/// and the run it names shows.
fn split(
    log: &str,
    commands: &[String],
    run_directory: &Path,
    token: &str,
) -> Outcome<Vec<Answer>> {
    let mut answers = Vec::new();
    for (index, command) in commands.iter().enumerate() {
        let index = index + 1;
        let mut collected = String::new();
        let mut status = None;
        let mut inside = false;
        for line in log.lines() {
            let line = line.trim_end_matches(['\r', '\n']);
            if line == format!("{COMMAND_BEGIN} {token} {index}") {
                inside = true;
                collected.clear();
                continue;
            }
            if !inside {
                continue;
            }
            if let Some(rest) =
                line.strip_prefix(&format!("{COMMAND_END} {token} {index} rc="))
            {
                status = rest.trim().parse::<i32>().ok();
                break;
            }
            collected.push_str(line);
            collected.push('\n');
        }
        let output = run_directory.join(format!("command-{index}.log"));
        write_file(&output, &collected)?;
        answers.push(Answer {
            index,
            command: command.clone(),
            status,
            output,
        });
    }
    Ok(answers)
}

/// Prints one row per command with the status the guest reported.
fn report(answers: &[Answer]) {
    if answers.is_empty() {
        return;
    }
    println!();
    println!("{:<4} {:<4} {:<44} output", "n", "rc", "command");
    for answer in answers {
        let status = match answer.status {
            Some(status) => status.to_string(),
            None => "-".to_owned(),
        };
        println!(
            "{:<4} {status:<4} {:<44} {}",
            answer.index,
            answer.command,
            answer.output.display()
        );
    }
    println!();
}

/// Marks a file executable for everyone.
fn set_executable(path: &Path) -> Outcome<()> {
    use std::os::unix::fs::PermissionsExt;
    let permissions = std::fs::Permissions::from_mode(0o755);
    std::fs::set_permissions(path, permissions)
        .map_err(|source| Refusal::new(format!("{}: {source}", path.display())))
}

/// Packs a directory as a newc cpio image.
fn pack(root: &Path) -> Outcome<Vec<u8>> {
    let mut archive = Vec::new();
    let mut entries = Vec::new();
    collect_all(root, &mut entries)?;
    entries.sort();
    for path in entries {
        let name = match path.strip_prefix(root) {
            Ok(name) => name.display().to_string(),
            Err(_) => continue,
        };
        let metadata = std::fs::symlink_metadata(&path).map_err(|source| {
            Refusal::new(format!("{}: {source}", path.display()))
        })?;
        let contents = if metadata.file_type().is_symlink() {
            let target = std::fs::read_link(&path).map_err(|source| {
                Refusal::new(format!("{}: {source}", path.display()))
            })?;
            target.display().to_string().into_bytes()
        } else if metadata.is_dir() {
            Vec::new()
        } else {
            std::fs::read(&path).map_err(|source| {
                Refusal::new(format!("{}: {source}", path.display()))
            })?
        };
        use std::os::unix::fs::MetadataExt;
        append(&mut archive, &name, metadata.mode(), &contents);
    }
    append(&mut archive, "TRAILER!!!", 0, &[]);
    Ok(archive)
}

/// Every path under a directory, directories included.
fn collect_all(directory: &Path, into: &mut Vec<PathBuf>) -> Outcome<()> {
    let entries = std::fs::read_dir(directory).map_err(|source| {
        Refusal::new(format!("{}: {source}", directory.display()))
    })?;
    for entry in entries.flatten() {
        let path = entry.path();
        into.push(path.clone());
        let metadata = std::fs::symlink_metadata(&path).map_err(|source| {
            Refusal::new(format!("{}: {source}", path.display()))
        })?;
        if metadata.is_dir() && !metadata.file_type().is_symlink() {
            collect_all(&path, into)?;
        }
    }
    Ok(())
}

/// Every regular file under a directory.
fn collect(directory: &Path, into: &mut Vec<PathBuf>) -> Outcome<()> {
    if !directory.is_dir() {
        return Ok(());
    }
    let entries = std::fs::read_dir(directory).map_err(|source| {
        Refusal::new(format!("{}: {source}", directory.display()))
    })?;
    for entry in entries.flatten() {
        let path = entry.path();
        let metadata = std::fs::symlink_metadata(&path).map_err(|source| {
            Refusal::new(format!("{}: {source}", path.display()))
        })?;
        if metadata.file_type().is_symlink() {
            continue;
        }
        if metadata.is_dir() {
            collect(&path, into)?;
        } else {
            into.push(path);
        }
    }
    Ok(())
}

/// Appends one newc entry.
fn append(archive: &mut Vec<u8>, name: &str, mode: u32, contents: &[u8]) {
    let fields: [u64; 13] = [
        1,
        u64::from(mode),
        0,
        0,
        1,
        0,
        width(contents.len()),
        0,
        0,
        0,
        0,
        width(name.len() + 1),
        0,
    ];
    archive.extend_from_slice(b"070701");
    for field in fields {
        archive.extend_from_slice(format!("{field:08x}").as_bytes());
    }
    archive.extend_from_slice(name.as_bytes());
    archive.push(0);
    pad(archive);
    archive.extend_from_slice(contents);
    pad(archive);
}

/// One count as the archive header spells it.
fn width(value: usize) -> u64 {
    u64::try_from(value).unwrap_or_default()
}

/// Pads an archive to a four-byte boundary.
fn pad(archive: &mut Vec<u8>) {
    while !archive.len().is_multiple_of(4) {
        archive.push(0);
    }
}
