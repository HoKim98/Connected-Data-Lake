use std::{
    env,
    ffi::CString,
    fs,
    fs::{File, OpenOptions},
    io::{Read, Write},
    mem::size_of,
    os::unix::process::CommandExt,
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::ffi::OsStrExt,
    },
    process::{Child, Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};

use super::guest::GuestArguments;
use super::{optional_environment_u64, required_environment, required_path};

const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
const LANDLOCK_RULE_SHA256: &str =
    "9f876b70d54aeb94025599650f90ee799b1b40d007cd551210c6b6b04480200e";
const PROFILE_F_GETFD: i32 = 1;
const PROFILE_F_GETFL: i32 = 3;
const PROFILE_F_SETFD: i32 = 2;
const PROFILE_FD_CLOEXEC: i32 = 1;
const PROFILE_O_ACCMODE: i32 = 3;
const PROFILE_O_CLOEXEC: i32 = 0o2_000_000;
const PROFILE_O_PATH: i32 = 0o10_000_000;
const PROFILE_O_RDWR: i32 = 2;
const PROFILE_O_WRONLY: i32 = 1;
const PROFILE_PR_SET_NO_NEW_PRIVS: i32 = 38;
const PROFILE_SYS_LANDLOCK_ADD_RULE: isize = 445;
const PROFILE_SYS_LANDLOCK_CREATE_RULESET: isize = 444;
const PROFILE_SYS_LANDLOCK_RESTRICT_SELF: isize = 446;

unsafe extern "C" {
    fn fcntl(fd: i32, command: i32, ...) -> i32;
    fn geteuid() -> u32;
    fn kill(pid: i32, signal: i32) -> i32;
    fn open(path: *const i8, flags: i32, ...) -> i32;
    fn prctl(option: i32, ...) -> i32;
    fn syscall(number: isize, ...) -> isize;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
}

unsafe fn profile_fcntl(fd: i32, command: i32, argument: i32) -> i32 {
    unsafe { fcntl(fd, command, argument) }
}

unsafe fn profile_geteuid() -> u32 {
    unsafe { geteuid() }
}

unsafe fn profile_open(path: *const i8, flags: i32) -> i32 {
    unsafe { open(path, flags) }
}

unsafe fn profile_prctl(
    option: i32,
    first: usize,
    second: usize,
    third: usize,
    fourth: usize,
) -> i32 {
    unsafe { prctl(option, first, second, third, fourth) }
}

unsafe fn profile_syscall(
    number: isize,
    first: isize,
    second: isize,
    third: isize,
    fourth: isize,
) -> isize {
    unsafe { syscall(number, first, second, third, fourth) }
}

struct ProfileChild {
    child: Child,
    stderr: thread::JoinHandle<::std::io::Result<Vec<u8>>>,
    stdout: thread::JoinHandle<::std::io::Result<Vec<u8>>>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct ProcessIdentity {
    pid: u32,
    start_ticks: u64,
}

#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
}

#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

impl ProfileChild {
    fn spawn(command: &mut Command, cpus: Vec<usize>) -> Result<Self, String> {
        const PR_SET_PDEATHSIG: i32 = 1;
        const SIGKILL: usize = 9;
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        unsafe {
            command.pre_exec(move || {
                if profile_prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) != 0 {
                    return Err(::std::io::Error::last_os_error());
                }
                apply_current_affinity(&cpus)
            });
        }
        let mut child = command
            .spawn()
            .map_err(|error| format!("spawn profile child: {error}"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| String::from("profile child stdout is not piped"))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| String::from("profile child stderr is not piped"))?;
        let stdout = thread::spawn(move || read_all(stdout));
        let stderr = thread::spawn(move || read_all(stderr));
        Ok(Self {
            child,
            stderr,
            stdout,
        })
    }

    fn id(&self) -> u32 {
        self.child.id()
    }

    fn terminate(&mut self) -> Result<(), String> {
        terminate_child(&mut self.child, "profile child")
    }

    fn wait(
        mut self,
        deadline: Instant,
        label: &str,
    ) -> Result<(ExitStatus, Vec<u8>, Vec<u8>), String> {
        let mut timed_out = false;
        let status = loop {
            match self.child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(1));
                }
                Ok(None) => {
                    timed_out = true;
                    self.terminate()?;
                    break self.child.wait().map_err(|error| {
                        format!("reap timed-out {label}: {error}")
                    })?;
                }
                Err(error) => {
                    self.terminate()?;
                    return Err(format!("inspect {label}: {error}"));
                }
            }
        };
        let stdout = self
            .stdout
            .join()
            .map_err(|_| String::from("profile stdout reader panicked"))?
            .map_err(|error| format!("read profile stdout: {error}"))?;
        let stderr = self
            .stderr
            .join()
            .map_err(|_| String::from("profile stderr reader panicked"))?
            .map_err(|error| format!("read profile stderr: {error}"))?;
        if timed_out {
            return Err(format!(
                "{label} exceeded the protected peer deadline"
            ));
        }
        Ok((status, stdout, stderr))
    }
}

pub(super) fn run_profile_supervisor() -> Result<(), String> {
    enable_child_subreaper()?;
    let runner = required_path("POLYASM_EPIPE_RUNNER");
    let input = required_path("POLYASM_EPIPE_INPUT");
    let module = required_path("POLYASM_EPIPE_GUEST_MODULE");
    let region = required_path("POLYASM_EPIPE_REGION");
    for (label, path) in [
        ("runner", &runner),
        ("input", &input),
        ("module", &module),
        ("region", &region),
    ] {
        let metadata = fs::symlink_metadata(path)
            .map_err(|error| format!("inspect profile {label}: {error}"))?;
        if !metadata.file_type().is_file() || metadata.file_type().is_symlink()
        {
            return Err(format!("profile {label} is not a regular file"));
        }
    }
    let producer_cpus = profile_cpu_set("POLYASM_EPIPE_PRODUCER_CPUS")?;
    let consumer_cpus = profile_cpu_set("POLYASM_EPIPE_CONSUMER_CPUS")?;
    let completion = required_path("POLYASM_EPIPE_PROFILE_COMPLETION");
    let release = required_path("POLYASM_EPIPE_PROFILE_RELEASE");
    let ready = required_path("POLYASM_EPIPE_PROFILE_READY");
    let start = required_path("POLYASM_EPIPE_PROFILE_START");
    let barriers = [&completion, &release, &ready, &start];
    if barriers.iter().any(|path| path.exists()) {
        return Err(String::from("profile barrier already exists"));
    }
    let token = required_environment("POLYASM_EPIPE_PROFILE_BARRIER_TOKEN");
    if token.len() != 64
        || !token
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(String::from(
            "profile barrier token is not lowercase SHA-256",
        ));
    }
    let timeout_ms =
        optional_environment_u64("POLYASM_EPIPE_PROFILE_BARRIER_TIMEOUT_MS")
            .ok_or_else(|| {
                String::from("profile barrier timeout is required")
            })?;
    if timeout_ms == 0 {
        return Err(String::from("profile barrier timeout must be positive"));
    }
    let timeout = Duration::from_millis(timeout_ms);
    let ready_record = format!(
        "POLYASM_EPIPE_PROFILE_READY v=1 token={token} terminal=ready\n"
    );
    let start_record = format!(
        "POLYASM_EPIPE_PROFILE_START v=1 token={token} terminal=start\n"
    );
    let completion_record = format!(
        "POLYASM_EPIPE_PROFILE_COMPLETION v=1 token={token} terminal=ready\n"
    );
    let release_record = format!(
        "POLYASM_EPIPE_PROFILE_RELEASE v=1 token={token} terminal=release\n"
    );

    let landlock = restrict_profile_writes(&token)?;
    publish_profile_barrier(&ready, ready_record.as_bytes())?;
    wait_profile_barrier(&start, start_record.as_bytes(), timeout)?;
    let child_deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| String::from("profile child deadline overflow"))?;
    let group = current_process_group(::std::process::id())?;
    if group <= 0 {
        return Err(String::from("profile process group is not positive"));
    }
    let baseline = process_group_identities(group)?;
    let baseline_descendants = descendant_identities(::std::process::id())?;
    if !baseline_descendants.is_empty() {
        return Err(format!(
            "profile supervisor began with descendants: {baseline_descendants:?}"
        ));
    }

    let arguments = GuestArguments::from_environment();
    let geometry = [
        "--path".to_owned(),
        region.display().to_string(),
        "--size".to_owned(),
        arguments.region_bytes.to_string(),
        "--chunk-size".to_owned(),
        arguments.chunk_bytes.to_string(),
        "--ring-capacity".to_owned(),
        arguments.ring_capacity.to_string(),
        "--pool-min-chunks".to_owned(),
        arguments.pool_min_chunks.to_string(),
        "--timeout-ms".to_owned(),
        arguments.timeout_ms.to_string(),
        "--fold".to_owned(),
        arguments.fold.to_owned(),
    ];
    let mut producer_command = Command::new(&runner);
    producer_command
        .arg("produce")
        .arg("--input")
        .arg(&input)
        .args(&geometry);
    let mut producer =
        ProfileChild::spawn(&mut producer_command, producer_cpus)?;

    let executable = env::current_exe()
        .map_err(|error| format!("locate profile adapter: {error}"))?;
    let mut consumer_command = Command::new(executable);
    consumer_command.env("POLYASM_EPIPE_EXACT_MODE", "consume");
    let consumer =
        match ProfileChild::spawn(&mut consumer_command, consumer_cpus) {
            Ok(consumer) => consumer,
            Err(error) => {
                producer.terminate()?;
                terminate_descendants(
                    ::std::process::id(),
                    Duration::from_secs(1),
                )?;
                return Err(error);
            }
        };
    if current_process_group(producer.id())? != group
        || current_process_group(consumer.id())? != group
    {
        producer.terminate()?;
        let mut consumer = consumer;
        consumer.terminate()?;
        terminate_descendants(::std::process::id(), Duration::from_secs(1))?;
        return Err(String::from(
            "profile leader, producer, and consumer do not share one isolated PGID",
        ));
    }

    let (consumer_status, consumer_stdout, consumer_stderr) =
        match consumer.wait(child_deadline, "profile consumer") {
            Ok(value) => value,
            Err(error) => {
                producer.terminate()?;
                terminate_descendants(
                    ::std::process::id(),
                    Duration::from_secs(1),
                )?;
                return Err(error);
            }
        };
    let (producer_status, producer_stdout, producer_stderr) =
        match producer.wait(child_deadline, "profile producer") {
            Ok(value) => value,
            Err(error) => {
                terminate_descendants(
                    ::std::process::id(),
                    Duration::from_secs(1),
                )?;
                return Err(error);
            }
        };
    if !producer_status.success() || !consumer_status.success() {
        write_profile_output(
            &producer_stdout,
            &consumer_stdout,
            &producer_stderr,
            &consumer_stderr,
        )?;
        terminate_descendants(::std::process::id(), Duration::from_secs(1))?;
        return Err(format!(
            "profile children failed: producer={producer_status} consumer={consumer_status}"
        ));
    }

    publish_profile_barrier(&completion, completion_record.as_bytes())?;
    wait_profile_barrier(&release, release_record.as_bytes(), timeout)?;
    let final_group = process_group_identities(group)?;
    reap_adopted_children()?;
    let descendants = descendant_identities(::std::process::id())?;
    if final_group != baseline || !descendants.is_empty() {
        return Err(format!(
            "profile process tree leaked or reused identities: baseline={baseline:?} final={final_group:?} descendants={descendants:?}"
        ));
    }
    println!(
        "POLYASM_EPIPE_PROFILE_LANDLOCK v=1 abi={} \
         rule_sha256={LANDLOCK_RULE_SHA256} allowed_write=1 \
         app_slice_cgroup_write_denied=1 \
         own_scope_cgroup_write_denied=1 \
         inherited_writable_cgroup_fds=0 terminal=pass",
        landlock,
    );
    write_profile_output(
        &producer_stdout,
        &consumer_stdout,
        &producer_stderr,
        &consumer_stderr,
    )
}

fn restrict_profile_writes(token: &str) -> Result<i32, String> {
    validate_no_inherited_writable_cgroup_fd()?;
    let write_root = required_path("POLYASM_EPIPE_PROFILE_WRITE_ROOT");
    let canonical = write_root
        .canonicalize()
        .map_err(|error| format!("canonicalize profile write root: {error}"))?;
    if canonical != write_root || !canonical.is_dir() {
        return Err(String::from(
            "profile write root is not an existing canonical directory",
        ));
    }
    let allowed_probe = required_path("POLYASM_EPIPE_PROFILE_ALLOWED_PROBE");
    if allowed_probe
        .parent()
        .is_none_or(|parent| parent != canonical)
        || fs::symlink_metadata(&allowed_probe)
            .map(|metadata| {
                !metadata.file_type().is_file()
                    || metadata.file_type().is_symlink()
            })
            .map_err(|error| {
                format!("inspect profile allowed probe: {error}")
            })?
    {
        return Err(String::from(
            "profile allowed probe is not a direct regular child of the write root",
        ));
    }
    let abi = landlock_abi()?;
    if abi < 1 {
        return Err(format!("Landlock ABI {abi} is below one"));
    }
    let ruleset = prepare_landlock_write_ruleset(&canonical)?;
    unsafe {
        if profile_prctl(PROFILE_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(format!(
                "set no-new-privileges: {}",
                ::std::io::Error::last_os_error()
            ));
        }
        if profile_syscall(
            PROFILE_SYS_LANDLOCK_RESTRICT_SELF,
            isize::try_from(ruleset.as_raw_fd()).unwrap(),
            0,
            0,
            0,
        ) != 0
        {
            return Err(format!(
                "restrict profile with Landlock: {}",
                ::std::io::Error::last_os_error()
            ));
        }
    }
    drop(ruleset);

    let allowed_record =
        format!("POLYASM_EPIPE_PROFILE_LANDLOCK_ALLOWED v=1 token={token}\n");
    let mut allowed = OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(&allowed_probe)
        .map_err(|error| {
            format!("Landlock denied profile allowed probe: {error}")
        })?;
    allowed
        .write_all(allowed_record.as_bytes())
        .and_then(|()| allowed.flush())
        .and_then(|()| allowed.sync_all())
        .map_err(|error| format!("persist profile allowed probe: {error}"))?;

    let scope = unified_cgroup_path()?;
    let uid = unsafe { profile_geteuid() };
    let root = ::std::path::Path::new("/sys/fs/cgroup");
    expect_landlock_write_denied(&root.join(format!(
        "user.slice/user-{uid}.slice/user@{uid}.service/app.slice/cgroup.procs"
    )))?;
    expect_landlock_write_denied(&root.join(scope).join("cgroup.procs"))?;
    Ok(abi)
}

fn landlock_abi() -> Result<i32, String> {
    let result = unsafe {
        profile_syscall(
            PROFILE_SYS_LANDLOCK_CREATE_RULESET,
            0,
            0,
            isize::try_from(LANDLOCK_CREATE_RULESET_VERSION).unwrap(),
            0,
        )
    };
    if result < 0 {
        return Err(format!(
            "query Landlock ABI: {}",
            ::std::io::Error::last_os_error()
        ));
    }
    i32::try_from(result).map_err(|_| String::from("Landlock ABI exceeds i32"))
}

fn prepare_landlock_write_ruleset(
    root: &::std::path::Path,
) -> Result<File, String> {
    let attributes = LandlockRulesetAttr {
        handled_access_fs: LANDLOCK_ACCESS_FS_WRITE_FILE,
    };
    let descriptor = unsafe {
        profile_syscall(
            PROFILE_SYS_LANDLOCK_CREATE_RULESET,
            (&raw const attributes).cast::<u8>() as isize,
            isize::try_from(size_of::<LandlockRulesetAttr>()).unwrap(),
            0,
            0,
        )
    };
    if descriptor < 0 {
        return Err(format!(
            "create Landlock ruleset: {}",
            ::std::io::Error::last_os_error()
        ));
    }
    let descriptor = i32::try_from(descriptor)
        .map_err(|_| String::from("Landlock ruleset descriptor exceeds i32"))?;
    let ruleset = unsafe { File::from_raw_fd(descriptor) };
    if unsafe {
        profile_fcntl(ruleset.as_raw_fd(), PROFILE_F_SETFD, PROFILE_FD_CLOEXEC)
    } != 0
    {
        return Err(format!(
            "mark Landlock ruleset close-on-exec: {}",
            ::std::io::Error::last_os_error()
        ));
    }
    add_landlock_write_rule(ruleset.as_raw_fd(), root)?;
    add_landlock_write_rule(
        ruleset.as_raw_fd(),
        ::std::path::Path::new("/dev/null"),
    )?;
    Ok(ruleset)
}

fn add_landlock_write_rule(
    ruleset: RawFd,
    path: &::std::path::Path,
) -> Result<(), String> {
    let path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| String::from("Landlock path contains NUL"))?;
    let parent = unsafe {
        profile_open(path.as_ptr(), PROFILE_O_PATH | PROFILE_O_CLOEXEC)
    };
    if parent < 0 {
        return Err(format!(
            "open Landlock rule path: {}",
            ::std::io::Error::last_os_error()
        ));
    }
    let parent = unsafe { File::from_raw_fd(parent) };
    let rule = LandlockPathBeneathAttr {
        allowed_access: LANDLOCK_ACCESS_FS_WRITE_FILE,
        parent_fd: parent.as_raw_fd(),
    };
    let result = unsafe {
        profile_syscall(
            PROFILE_SYS_LANDLOCK_ADD_RULE,
            isize::try_from(ruleset).unwrap(),
            isize::try_from(LANDLOCK_RULE_PATH_BENEATH).unwrap(),
            (&raw const rule).cast::<u8>() as isize,
            0,
        )
    };
    if result != 0 {
        return Err(format!(
            "add Landlock write rule: {}",
            ::std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn validate_no_inherited_writable_cgroup_fd() -> Result<(), String> {
    for entry in fs::read_dir("/proc/self/fd")
        .map_err(|error| format!("enumerate inherited descriptors: {error}"))?
    {
        let entry = entry
            .map_err(|error| format!("read inherited descriptor: {error}"))?;
        let fd = entry
            .file_name()
            .to_str()
            .and_then(|value| value.parse::<RawFd>().ok())
            .ok_or_else(|| String::from("noncanonical descriptor entry"))?;
        let descriptor_flags = unsafe { profile_fcntl(fd, PROFILE_F_GETFD, 0) };
        let status_flags = unsafe { profile_fcntl(fd, PROFILE_F_GETFL, 0) };
        if descriptor_flags < 0 || status_flags < 0 {
            let error = ::std::io::Error::last_os_error();
            if matches!(error.raw_os_error(), Some(2 | 9)) {
                continue;
            }
            return Err(format!("inspect inherited descriptor {fd}: {error}"));
        }
        let target = match fs::read_link(format!("/proc/self/fd/{fd}")) {
            Ok(target) => target,
            Err(error)
                if error.kind() == ::std::io::ErrorKind::NotFound
                    || error.raw_os_error() == Some(9) =>
            {
                continue;
            }
            Err(error) => {
                return Err(format!(
                    "resolve inherited descriptor {fd}: {error}"
                ));
            }
        };
        let inherited = fd <= 2 || descriptor_flags & PROFILE_FD_CLOEXEC == 0;
        let writable = matches!(
            status_flags & PROFILE_O_ACCMODE,
            PROFILE_O_WRONLY | PROFILE_O_RDWR
        );
        if inherited
            && writable
            && (target == ::std::path::Path::new("/sys/fs/cgroup")
                || target.starts_with("/sys/fs/cgroup"))
        {
            return Err(format!(
                "inherited writable cgroup descriptor is forbidden: fd={fd} target={}",
                target.display()
            ));
        }
    }
    Ok(())
}

fn unified_cgroup_path() -> Result<::std::path::PathBuf, String> {
    let text = fs::read_to_string("/proc/self/cgroup")
        .map_err(|error| format!("read profile cgroup: {error}"))?;
    let line = text
        .strip_suffix('\n')
        .filter(|line| !line.contains('\n'))
        .and_then(|line| line.strip_prefix("0::/"))
        .ok_or_else(|| {
            String::from("profile has no canonical unified cgroup")
        })?;
    let path = ::std::path::PathBuf::from(line);
    if path.as_os_str().is_empty()
        || path.is_absolute()
        || path.components().any(|component| {
            !matches!(component, ::std::path::Component::Normal(_))
        })
    {
        return Err(String::from(
            "profile unified cgroup path is noncanonical",
        ));
    }
    Ok(path)
}

fn expect_landlock_write_denied(
    path: &::std::path::Path,
) -> Result<(), String> {
    match OpenOptions::new().write(true).open(path) {
        Err(error) if error.raw_os_error() == Some(13) => Ok(()),
        Err(error) => Err(format!(
            "Landlock cgroup denial returned {error}, expected EACCES"
        )),
        Ok(_) => Err(String::from(
            "Landlock unexpectedly allowed cgroup write-open",
        )),
    }
}

pub(super) fn apply_current_affinity(cpus: &[usize]) -> ::std::io::Result<()> {
    const MAX_CPUS: usize = 1024;
    let mut mask = [0_u8; MAX_CPUS / 8];
    for &cpu in cpus {
        if cpu >= MAX_CPUS {
            return Err(::std::io::Error::new(
                ::std::io::ErrorKind::InvalidInput,
                "profile CPU exceeds the 1024-CPU affinity ABI",
            ));
        }
        mask[cpu / 8] |= 1 << (cpu % 8);
    }
    unsafe extern "C" {
        fn sched_setaffinity(
            pid: i32,
            cpusetsize: usize,
            mask: *const u8,
        ) -> i32;
    }
    if unsafe { sched_setaffinity(0, mask.len(), mask.as_ptr()) } != 0 {
        return Err(::std::io::Error::last_os_error());
    }
    Ok(())
}

pub(super) fn current_process_group(pid: u32) -> Result<i32, String> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))
        .map_err(|error| format!("read /proc/{pid}/stat: {error}"))?;
    let (_, fields) = stat
        .rsplit_once(") ")
        .ok_or_else(|| format!("malformed /proc/{pid}/stat"))?;
    fields
        .split_ascii_whitespace()
        .nth(2)
        .ok_or_else(|| format!("short /proc/{pid}/stat"))?
        .parse()
        .map_err(|error| format!("invalid /proc/{pid}/stat PGID: {error}"))
}

pub(super) fn enable_child_subreaper() -> Result<(), String> {
    const PR_SET_CHILD_SUBREAPER: i32 = 36;
    unsafe {
        if profile_prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0 {
            return Err(format!(
                "enable child subreaper: {}",
                ::std::io::Error::last_os_error()
            ));
        }
    }
    Ok(())
}

pub(super) fn process_group_identities(
    group: i32,
) -> Result<Vec<ProcessIdentity>, String> {
    let self_pid = ::std::process::id();
    let mut identities = Vec::new();
    for entry in fs::read_dir("/proc")
        .map_err(|error| format!("enumerate process group: {error}"))?
    {
        let entry = entry
            .map_err(|error| format!("read process directory: {error}"))?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        if pid == self_pid {
            continue;
        }
        match process_identity_in_group(pid, group) {
            Ok(Some(identity)) => identities.push(identity),
            Ok(None) => {}
            Err(error) if error.contains("No such file or directory") => {}
            Err(error) => return Err(error),
        }
    }
    identities.sort_unstable();
    if identities.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(String::from("duplicate process identity in group census"));
    }
    Ok(identities)
}

pub(super) fn descendant_identities(
    root: u32,
) -> Result<Vec<ProcessIdentity>, String> {
    let mut records = Vec::new();
    for entry in fs::read_dir("/proc")
        .map_err(|error| format!("enumerate process descendants: {error}"))?
    {
        let entry = entry
            .map_err(|error| format!("read process directory: {error}"))?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        let stat = match fs::read_to_string(format!("/proc/{pid}/stat")) {
            Ok(stat) => stat,
            Err(error) if error.kind() == ::std::io::ErrorKind::NotFound => {
                continue;
            }
            Err(error) => {
                return Err(format!("read /proc/{pid}/stat: {error}"));
            }
        };
        let (_, fields) = stat
            .rsplit_once(") ")
            .ok_or_else(|| format!("malformed /proc/{pid}/stat"))?;
        let fields = fields.split_ascii_whitespace().collect::<Vec<_>>();
        if fields.len() <= 19 {
            return Err(format!("short /proc/{pid}/stat"));
        }
        let parent = fields[1].parse::<u32>().map_err(|error| {
            format!("invalid /proc/{pid}/stat PPID: {error}")
        })?;
        let start_ticks = fields[19].parse::<u64>().map_err(|error| {
            format!("invalid /proc/{pid}/stat starttime: {error}")
        })?;
        records.push((pid, parent, start_ticks));
    }
    let mut descendants = Vec::new();
    let mut parents = vec![root];
    while let Some(parent) = parents.pop() {
        for &(pid, observed_parent, start_ticks) in &records {
            if observed_parent == parent
                && pid != root
                && !descendants
                    .iter()
                    .any(|identity: &ProcessIdentity| identity.pid == pid)
            {
                descendants.push(ProcessIdentity { pid, start_ticks });
                parents.push(pid);
            }
        }
    }
    descendants.sort_unstable();
    Ok(descendants)
}

pub(super) fn reap_adopted_children() -> Result<(), String> {
    const WNOHANG: i32 = 1;
    loop {
        let mut status = 0_i32;
        let result = unsafe { waitpid(-1, &mut status, WNOHANG) };
        if result > 0 {
            continue;
        }
        if result == 0 {
            return Ok(());
        }
        let error = ::std::io::Error::last_os_error();
        if error.raw_os_error() == Some(10) {
            return Ok(());
        }
        return Err(format!("reap adopted profile child: {error}"));
    }
}

pub(super) fn terminate_descendants(
    root: u32,
    timeout: Duration,
) -> Result<(), String> {
    const SIGKILL: i32 = 9;
    const SIGTERM: i32 = 15;
    for signal in [SIGTERM, SIGKILL] {
        let deadline =
            Instant::now().checked_add(timeout).ok_or_else(|| {
                String::from("descendant cleanup deadline overflow")
            })?;
        loop {
            reap_adopted_children()?;
            let descendants = descendant_identities(root)?;
            if descendants.is_empty() {
                return Ok(());
            }
            for identity in descendants {
                let pid = i32::try_from(identity.pid)
                    .map_err(|_| String::from("descendant PID exceeds i32"))?;
                if unsafe { kill(pid, signal) } != 0 {
                    let error = ::std::io::Error::last_os_error();
                    if error.raw_os_error() != Some(3) {
                        return Err(format!(
                            "signal descendant {identity:?}: {error}"
                        ));
                    }
                }
            }
            if Instant::now() >= deadline {
                break;
            }
            thread::sleep(Duration::from_millis(1));
        }
    }
    reap_adopted_children()?;
    let survivors = descendant_identities(root)?;
    if !survivors.is_empty() {
        return Err(format!(
            "descendants survived bounded TERM/KILL cleanup: {survivors:?}"
        ));
    }
    Ok(())
}

fn process_identity_in_group(
    pid: u32,
    expected_group: i32,
) -> Result<Option<ProcessIdentity>, String> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))
        .map_err(|error| format!("read /proc/{pid}/stat: {error}"))?;
    let (_, fields) = stat
        .rsplit_once(") ")
        .ok_or_else(|| format!("malformed /proc/{pid}/stat"))?;
    let fields = fields.split_ascii_whitespace().collect::<Vec<_>>();
    if fields.len() <= 19 {
        return Err(format!("short /proc/{pid}/stat"));
    }
    let group = fields[2]
        .parse::<i32>()
        .map_err(|error| format!("invalid /proc/{pid}/stat PGID: {error}"))?;
    if group != expected_group {
        return Ok(None);
    }
    let start_ticks = fields[19].parse::<u64>().map_err(|error| {
        format!("invalid /proc/{pid}/stat starttime: {error}")
    })?;
    Ok(Some(ProcessIdentity { pid, start_ticks }))
}

pub(super) fn profile_cpu_set(name: &str) -> Result<Vec<usize>, String> {
    let value = required_environment(name);
    let mut cpus = Vec::new();
    for field in value.split(',') {
        let cpu = field
            .parse::<usize>()
            .map_err(|error| format!("{name} is not a CPU list: {error}"))?;
        if field != cpu.to_string() || cpus.contains(&cpu) {
            return Err(format!("{name} is not a canonical unique CPU list"));
        }
        cpus.push(cpu);
    }
    if cpus.is_empty() {
        return Err(format!("{name} is empty"));
    }
    Ok(cpus)
}

fn publish_profile_barrier(
    path: &::std::path::Path,
    body: &[u8],
) -> Result<(), String> {
    let mut stream = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)
        .map_err(|error| format!("create profile barrier: {error}"))?;
    stream
        .write_all(body)
        .and_then(|()| stream.flush())
        .and_then(|()| stream.sync_all())
        .map_err(|error| format!("persist profile barrier: {error}"))?;
    let parent = path
        .parent()
        .ok_or_else(|| String::from("profile barrier lacks a parent"))?;
    File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| format!("persist profile barrier directory: {error}"))
}

fn wait_profile_barrier(
    path: &::std::path::Path,
    expected: &[u8],
    timeout: Duration,
) -> Result<(), String> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| String::from("profile barrier deadline overflow"))?;
    loop {
        match fs::read(path) {
            Ok(observed) if observed == expected => return Ok(()),
            Ok(observed) => {
                return Err(format!(
                    "profile barrier is noncanonical: {observed:?}"
                ));
            }
            Err(error) if error.kind() == ::std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(format!("read profile barrier: {error}"));
            }
        }
        if Instant::now() >= deadline {
            return Err(String::from("profile barrier timed out"));
        }
        thread::sleep(Duration::from_millis(1));
    }
}

fn read_all(mut stream: impl Read) -> ::std::io::Result<Vec<u8>> {
    let mut output = Vec::new();
    stream.read_to_end(&mut output)?;
    Ok(output)
}

fn write_profile_output(
    producer_stdout: &[u8],
    consumer_stdout: &[u8],
    producer_stderr: &[u8],
    consumer_stderr: &[u8],
) -> Result<(), String> {
    let mut stdout = ::std::io::stdout().lock();
    stdout
        .write_all(producer_stdout)
        .and_then(|()| stdout.write_all(consumer_stdout))
        .and_then(|()| stdout.flush())
        .map_err(|error| format!("forward profile stdout: {error}"))?;
    let mut stderr = ::std::io::stderr().lock();
    stderr
        .write_all(producer_stderr)
        .and_then(|()| stderr.write_all(consumer_stderr))
        .and_then(|()| stderr.flush())
        .map_err(|error| format!("forward profile stderr: {error}"))
}

pub(super) fn spawn_inherited_child(
    command: &mut Command,
    cpus: Vec<usize>,
    label: &str,
) -> Result<Child, String> {
    const PR_SET_PDEATHSIG: i32 = 1;
    const SIGKILL: usize = 9;
    command
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    unsafe {
        command.pre_exec(move || {
            if profile_prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) != 0 {
                return Err(::std::io::Error::last_os_error());
            }
            apply_current_affinity(&cpus)
        });
    }
    command
        .spawn()
        .map_err(|error| format!("spawn {label}: {error}"))
}

pub(super) fn terminate_child(
    child: &mut Child,
    label: &str,
) -> Result<(), String> {
    match child.try_wait() {
        Ok(Some(_)) => return Ok(()),
        Ok(None) => {}
        Err(error) => return Err(format!("inspect {label}: {error}")),
    }
    let pid = i32::try_from(child.id())
        .map_err(|_| format!("{label} PID exceeds i32"))?;
    const SIGTERM: i32 = 15;
    if unsafe { kill(pid, SIGTERM) } != 0 {
        return Err(format!(
            "terminate {label}: {}",
            ::std::io::Error::last_os_error()
        ));
    }
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(1))
        .ok_or_else(|| format!("{label} termination deadline overflow"))?;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return Ok(()),
            Ok(None) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(1));
            }
            Ok(None) => break,
            Err(error) => return Err(format!("wait for {label}: {error}")),
        }
    }
    child
        .kill()
        .map_err(|error| format!("kill {label}: {error}"))?;
    child
        .wait()
        .map_err(|error| format!("reap {label}: {error}"))?;
    Ok(())
}

pub(super) fn wait_child_until(
    child: &mut Child,
    deadline: Instant,
    label: &str,
) -> Result<ExitStatus, String> {
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(1));
            }
            Ok(None) => {
                terminate_child(child, label)?;
                return Err(format!(
                    "{label} exceeded the protected peer deadline"
                ));
            }
            Err(error) => {
                terminate_child(child, label)?;
                return Err(format!("inspect {label}: {error}"));
            }
        }
    }
}
