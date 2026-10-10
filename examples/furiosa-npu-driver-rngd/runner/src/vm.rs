//! Boots the QEMU guest with the built module and requested commands.

use std::path::{Path, PathBuf};

use crate::{
    Fault, Layout, Outcome,
    consts::{
        kbuild::MODULE,
        vm::{
            COMMAND_BEGIN, COMMAND_END, COMPLETE, LOADED, TOKEN_FILE,
            UNLOAD_SECONDS, UNLOADED,
        },
    },
    copy_file, make_directory, tolerate, write_file,
};

/// What one guest run is asked to do.
#[derive(Clone, Debug)]
pub struct Request {
    /// The kernel image the guest boots.
    pub kernel: PathBuf,
    /// The static shell the guest root carries.
    pub busybox: PathBuf,
    /// The seconds the whole run takes before it stops.
    pub timeout: u64,
    /// The seconds one command takes before it is killed.
    pub command_timeout: u64,
    /// Guest RAM in MiB; the initramfs archive sizes it when absent.
    pub guest_memory_mib: Option<usize>,
    /// The commands the guest runs, in order, after the module load.
    pub commands: Vec<String>,
    /// The extra files the initramfs carries, each `HOST` or `HOST:GUEST`.
    pub files: Vec<String>,
    /// RNGD PCI functions the host binds to vfio-pci.
    pub vfio_pci: Vec<String>,
    /// Whether the initramfs carries the module and the guest loads it.
    pub module: bool,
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
    /// The status the guest reported, absent while the end marker is
    /// absent.
    pub status: Option<i32>,
    /// The file this command's output lands in.
    pub output: PathBuf,
}

/// Boots the guest, loads the module there and answers the console log.
pub fn boot(layout: &Layout, request: &Request) -> Outcome<String> {
    let module = layout.object();
    let load = load_line(request);
    let shell = examine(&request.busybox)?;
    let mappings = mappings(&request.files)?;
    let named = resolve(&mappings)?;
    let token = token()?;

    let run_directory = layout.guest_run();
    make_directory(&run_directory)?;
    clear(&run_directory)?;
    ::wasm_direct_core::tracing::info!(
        module = request.module,
        load,
        "the guest boots",
    );
    let root = run_directory.join("root");
    if root.exists()
        && let Err(source) = std::fs::remove_dir_all(&root)
    {
        return Err(Fault::new(format!("{}: {source}", root.display())));
    }
    for directory in ["bin", "proc", "sys", "dev", "commands"] {
        make_directory(&root.join(directory))?;
    }
    place(&root, &request.busybox, &shell)?;
    if request.module {
        copy_file(&module, &root.join(format!("{MODULE}.ko")))?;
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
        Fault::new(format!("{}: {source}", archive.display()))
    })?;

    let memory = request
        .guest_memory_mib
        .unwrap_or(1024 + packed.len() / (1024 * 1024) * 3);
    let passed = &request.vfio_pci;
    // `timeout` bounds the run, so a guest that hangs answers with a fault
    // and this command ends.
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
        // A passed-through PCI function takes a guest IOMMU group, through
        // which wasm-direct-core reaches it over virt-pci and vfio-pci. The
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
    // The module's `pr_info` lines reach `ttyS0` and land in the captured
    // log. The token stays out of /proc/cmdline.
    arguments.push("-append".to_owned());
    arguments.push(if passed.is_empty() {
        "console=ttyS0 panic=-1 rdinit=/init".to_owned()
    } else {
        "console=ttyS0 panic=-1 rdinit=/init intel_iommu=on".to_owned()
    });
    // The console log lands whatever the status was, because the log of a
    // guest that hung until the bound expired is the one worth reading.
    let (finished, log) =
        tolerate(Path::new("timeout"), &arguments, Some(&run_directory), &[])?;
    let recorded = run_directory.join("boot.log");
    write_file(&recorded, &log)?;
    let answers = split(&log, &request.commands, &run_directory, &token)?;
    report(&answers);
    ::wasm_direct_core::tracing::info!(
        log = %recorded.display(),
        finished,
        "the guest ended",
    );
    let complete = format!("{COMPLETE} {token}");
    if !log.lines().any(|line| line.trim() == complete) {
        return Err(Fault::new(format!(
            "{}: the guest stopped before `{complete}`, so every record here \
             is partial",
            recorded.display()
        )));
    }
    if request.module {
        let loaded = format!("{LOADED} {token}");
        if !log.lines().any(|line| line.trim() == loaded) {
            return Err(Fault::new(format!(
                "{}: `{load}` failed inside the guest before `{loaded}`",
                recorded.display()
            )));
        }
    }
    let failed = answers
        .iter()
        .filter(|answer| answer.status != Some(0))
        .collect::<Vec<_>>();
    if !failed.is_empty() {
        let mut named = String::new();
        for answer in &failed {
            named.push_str(&format!(
                "\n  command {} answered rc={} : {}\n    {}",
                answer.index,
                answer.status.unwrap_or(-1),
                answer.command,
                answer.output.display()
            ));
        }
        return Err(Fault::new(format!(
            "{} of {} guest commands answered a non-zero status:{named}",
            failed.len(),
            answers.len()
        )));
    }
    if request.module {
        let unloaded = format!("{UNLOADED} {token}");
        if !log.lines().any(|line| line.trim() == unloaded) {
            return Err(Fault::new(format!(
                "{}: {MODULE} stood in the guest's module list \
                 {UNLOAD_SECONDS} seconds after its removal",
                recorded.display()
            )));
        }
    }
    Ok(log)
}

/// One run's token, drawn from this host's random source.
fn token() -> Outcome<String> {
    use std::io::Read;

    let mut source = std::fs::File::open("/dev/urandom")
        .map_err(|source| Fault::new(format!("/dev/urandom: {source}")))?;
    let mut bytes = [0u8; 16];
    source
        .read_exact(&mut bytes)
        .map_err(|source| Fault::new(format!("/dev/urandom: {source}")))?;
    let mut text = String::new();
    for byte in bytes {
        text.push_str(&format!("{byte:02x}"));
    }
    Ok(text)
}

/// Removes the records an earlier run left in this directory: the console
/// log and every command log.
fn clear(run_directory: &Path) -> Outcome<()> {
    let Ok(entries) = std::fs::read_dir(run_directory) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let stale = name == "boot.log"
            || (name.starts_with("command-") && name.ends_with(".log"));
        if !stale {
            continue;
        }
        let path = entry.path();
        std::fs::remove_file(&path).map_err(|source| {
            Fault::new(format!("{}: {source}", path.display()))
        })?;
    }
    Ok(())
}

/// What the shell this run was given carries.
#[derive(Clone, Debug)]
struct Shell {
    /// Every applet the binary carries, sorted, each once.
    applets: Vec<String>,
    /// Every shared library the binary loads, as paths on this host.
    libraries: Vec<String>,
}

/// Reads the static shell and answers what it carries.
fn examine(busybox: &Path) -> Outcome<Shell> {
    let libraries = libraries(busybox, &[])?;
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
            Fault::new(format!("{}: {source}", link.display()))
        })?;
    }
    Ok(())
}

/// The host path and the guest path of every file this run carries, each
/// mapping `HOST` or `HOST:GUEST`.
fn mappings(files: &[String]) -> Outcome<Vec<(PathBuf, String)>> {
    files.iter().map(|mapping| divide(mapping)).collect()
}

/// Every shared library the named files load, resolved on this host.
///
/// `ldd` reads each ELF file the mappings name with every directory those
/// mappings occupy on its search path, which are the directories the same
/// trees occupy inside the guest.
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
    Ok(named)
}

/// Every regular file one mapping names: the file itself for a file and
/// every file under it for a directory.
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
/// A host directory lands whole, symbolic links kept as links, so a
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
        }
        if let Some(parent) = Path::new(&guest).parent() {
            remember(&mut inside, parent.display().to_string());
        }
    }
    Ok(inside)
}

/// Adds one entry to a list that keeps its order and each entry once.
fn remember(list: &mut Vec<String>, entry: String) {
    if !list.contains(&entry) {
        list.push(entry);
    }
}

/// The host path and the guest path one mapping names.
///
/// A mapping is `HOST:GUEST` when an absolute path follows its last colon,
/// and `HOST` alone otherwise, in which case the file lands at the same
/// absolute path it has on the host.
fn divide(mapping: &str) -> Outcome<(PathBuf, String)> {
    if let Some((left, right)) = mapping.rsplit_once(':')
        && right.starts_with('/')
        && !left.is_empty()
    {
        return Ok((PathBuf::from(left), right.to_owned()));
    }
    let from = PathBuf::from(mapping);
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
        let Some(name) = entry.file_name() else {
            continue;
        };
        if !name.to_string_lossy().contains(".so") {
            continue;
        }
        let Ok(rest) = entry.strip_prefix(target) else {
            continue;
        };
        let mut directory =
            format!("{}/{}", guest.trim_end_matches('/'), rest.display());
        if let Some(parent) = Path::new(&directory).parent() {
            directory = parent.display().to_string();
        }
        remember(&mut found, directory);
    }
    Ok(found)
}

/// Whether one file opens with the ELF signature.
fn elf(path: &Path) -> bool {
    std::fs::read(path).is_ok_and(|contents| contents.starts_with(b"\x7fELF"))
}

/// Copies a directory tree, keeping symbolic links as links.
fn copy_tree(from: &Path, to: &Path) -> Outcome<()> {
    make_directory(to)?;
    let entries = std::fs::read_dir(from).map_err(|source| {
        Fault::new(format!("{}: {source}", from.display()))
    })?;
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let target = to.join(&name);
        let metadata = std::fs::symlink_metadata(&path).map_err(|source| {
            Fault::new(format!("{}: {source}", path.display()))
        })?;
        if metadata.file_type().is_symlink() {
            let points = std::fs::read_link(&path).map_err(|source| {
                Fault::new(format!("{}: {source}", path.display()))
            })?;
            if target.exists() {
                continue;
            }
            std::os::unix::fs::symlink(&points, &target).map_err(|source| {
                Fault::new(format!("{}: {source}", target.display()))
            })?;
        } else if metadata.is_dir() {
            copy_tree(&path, &target)?;
        } else {
            copy_file(&path, &target)?;
            if executable(&metadata) {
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

/// The `insmod` line the guest runs, carrying every module parameter as one
/// word of `init`.
fn load_line(request: &Request) -> String {
    let mut line = format!("/bin/insmod /{MODULE}.ko");
    for parameter in &request.parameters {
        line.push(' ');
        line.push_str(parameter);
    }
    line
}

/// The guest's first process.
///
/// The token travels in its file, which `init` reads and removes before any
/// command runs. It lives in an unexported variable of this shell, so a
/// command's own shell inherits it neither in its environment nor on a
/// command line, and every marker a command spells out of its own text
/// stays ordinary output.
fn init(request: &Request, libraries: &[String], load: &str) -> String {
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
    script.push_str("/bin/cat /proc/version\n");
    if request.module {
        script.push_str("loaded=0\n");
        script.push_str(&format!(
            "if {load}; then echo {LOADED} $token; \
             loaded=1; else echo MODULE_LOAD_FAILED; fi\n"
        ));
        script.push_str("/bin/lsmod\n");
        script.push_str(&format!("/bin/dmesg | /bin/grep {MODULE}\n"));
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
    // The unload starts in the background and the module list is watched,
    // so a removal that hangs leaves the completion marker and the power-off
    // standing.
    if !request.module {
        script.push_str(&format!("echo {COMPLETE} $token\n"));
        script.push_str("/bin/poweroff -f\n");
        return script;
    }
    script.push_str("if [ $loaded -eq 1 ]; then\n");
    script.push_str(&format!("/bin/rmmod {MODULE} &\n"));
    script.push_str("waited=0\n");
    script.push_str(&format!(
        "while [ $waited -lt {UNLOAD_SECONDS} ] && \
         /bin/lsmod | /bin/grep -q '^{MODULE} '; do\n"
    ));
    script.push_str("/bin/sleep 1\n");
    script.push_str("waited=$((waited+1))\n");
    script.push_str("done\n");
    script.push_str(&format!(
        "if /bin/lsmod | /bin/grep -q '^{MODULE} '; then echo MODULE_UNLOAD_STALLED; \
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
    // A static binary answers `ldd` with a non-zero status and zero
    // libraries.
    let Ok(listing) = crate::capture(
        Path::new("ldd"),
        &[binary.display().to_string()],
        None,
        &variables,
    ) else {
        return Ok(Vec::new());
    };
    let mut found = Vec::new();
    for line in listing.lines() {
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
/// A marker belongs to this run when it carries this run's token, so a
/// command that prints `GUEST_COMMAND_END` out of its own text closes
/// nothing and one that prints `GUEST_COMMAND_BEGIN` opens nothing.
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

/// Logs one event per command with the status the guest reported.
fn report(answers: &[Answer]) {
    for answer in answers {
        ::wasm_direct_core::tracing::info!(
            index = answer.index,
            status = ?answer.status,
            command = answer.command,
            output = %answer.output.display(),
            "the guest command answered",
        );
    }
}

/// Marks a file executable for everyone.
pub(crate) fn set_executable(path: &Path) -> Outcome<()> {
    use std::os::unix::fs::PermissionsExt;
    let permissions = std::fs::Permissions::from_mode(0o755);
    std::fs::set_permissions(path, permissions)
        .map_err(|source| Fault::new(format!("{}: {source}", path.display())))
}

/// Marks a file readable for everyone.
pub(crate) fn set_readable(path: &Path) -> Outcome<()> {
    use std::os::unix::fs::PermissionsExt;
    let permissions = std::fs::Permissions::from_mode(0o644);
    std::fs::set_permissions(path, permissions)
        .map_err(|source| Fault::new(format!("{}: {source}", path.display())))
}

/// Packs a directory as a newc cpio image.
pub(crate) fn pack(root: &Path) -> Outcome<Vec<u8>> {
    use std::os::unix::fs::MetadataExt;

    let mut archive = Vec::new();
    let mut entries = Vec::new();
    collect_all(root, &mut entries)?;
    entries.sort();
    for path in entries {
        let Ok(name) = path.strip_prefix(root) else {
            continue;
        };
        let name = name.display().to_string();
        let metadata = std::fs::symlink_metadata(&path).map_err(|source| {
            Fault::new(format!("{}: {source}", path.display()))
        })?;
        let contents = if metadata.file_type().is_symlink() {
            let target = std::fs::read_link(&path).map_err(|source| {
                Fault::new(format!("{}: {source}", path.display()))
            })?;
            target.display().to_string().into_bytes()
        } else if metadata.is_dir() {
            Vec::new()
        } else {
            std::fs::read(&path).map_err(|source| {
                Fault::new(format!("{}: {source}", path.display()))
            })?
        };
        append(&mut archive, &name, metadata.mode(), &contents);
    }
    append(&mut archive, "TRAILER!!!", 0, &[]);
    Ok(archive)
}

/// Every path under a directory, directories included.
fn collect_all(directory: &Path, into: &mut Vec<PathBuf>) -> Outcome<()> {
    let entries = std::fs::read_dir(directory).map_err(|source| {
        Fault::new(format!("{}: {source}", directory.display()))
    })?;
    for entry in entries.flatten() {
        let path = entry.path();
        into.push(path.clone());
        let metadata = std::fs::symlink_metadata(&path).map_err(|source| {
            Fault::new(format!("{}: {source}", path.display()))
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
        Fault::new(format!("{}: {source}", directory.display()))
    })?;
    for entry in entries.flatten() {
        let path = entry.path();
        let metadata = std::fs::symlink_metadata(&path).map_err(|source| {
            Fault::new(format!("{}: {source}", path.display()))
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
