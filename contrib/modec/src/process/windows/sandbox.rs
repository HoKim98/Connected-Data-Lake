//! Windows scoped execution using the OS process sandbox and the existing
//! eDMA process lifecycle. The Host owns the kill-on-close job before Spawn;
//! the helper joins it before the OS creates the sandboxed child.

use flatbuffers::FlatBufferBuilder;
use wasm_direct_core::fd::AsRawFd;
use wasm_direct_core::futures::TryStreamExt;
use windows_sys::Win32::{
    Foundation::{ERROR_FILE_NOT_FOUND, FreeLibrary, WAIT_TIMEOUT},
    Security::Isolation::DeleteAppContainerProfile,
    System::{
        Environment::GetEnvironmentVariableW,
        JobObjects::{AssignProcessToJobObject, OpenJobObjectW},
        LibraryLoader::{
            GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
        },
        SystemInformation::GetSystemDirectoryW,
        Threading::{
            CREATE_UNICODE_ENVIRONMENT, GetCurrentProcess, OpenProcess,
            PROCESS_SYNCHRONIZE, WaitForSingleObject,
        },
    },
};

use super::*;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::process) struct Scope {
    pub read_only: Vec<String>,
    pub read_write: Vec<String>,
    pub network: bool,
}

fn identity(directory: &str) -> String {
    let mut directory = directory.replace('\\', "/");
    if directory.as_bytes().get(1) == Some(&b':') {
        let drive = directory[..1].to_ascii_uppercase();
        directory.replace_range(..1, &drive);
    }
    format!(
        "CDL.Modec.{:.48}",
        crate::request::digest(directory.as_bytes())
    )
}

pub(in crate::process) async fn prepare(
    command: &Command,
    scope: &Scope,
    scratch: &Scratch,
) -> Result<Command> {
    let owner = ownership(&scratch.file(".modec-owner")?, true)
        .await?
        .context("Process scratch is already owned")?;
    scratch.owner.replace(Some(owner));
    scratch.sandbox.replace(Some(scope.clone()));
    // Publish only after the lease is held. A concurrent Manager must not
    // recover a newly created directory between file open and lock completion.
    scratch.write(".modec-ready", b"modec-sandbox-v1").await?;
    let name = wide(&identity(&scratch.directory.to_string()));
    scratch
        .sandbox_job
        .replace(Some(create_job(name.as_ptr())?));
    let work = scratch.file("work")?;
    builtins::fs::mkdir(&work, 0o700, false).await?;
    let mut command = command.clone();
    command.directory = work.to_string();
    Ok(command)
}

// The core file lock is nonblocking and closes with the owning process.
// Recovery opens an existing lease; it never creates one for an unknown tree.
async fn ownership(path: &PathBuf, create: bool) -> Result<Option<File>> {
    let options = FileOptions::default().read_write();
    let file =
        match File::open(path, if create { options.create() } else { options })
            .await
        {
            Ok(file) => file,
            Err(error) if !create && *error.kind() == ErrorKind::NotFound => {
                return Ok(None);
            }
            Err(error) => return Err(error.into()),
        };
    match builtins::fs::flock(file.as_raw_fd(), 6 /* LOCK_EX | LOCK_NB */).await
    {
        Ok(()) => Ok(Some(file)),
        Err(error) => {
            file.close().await?;
            if *error.kind() == ErrorKind::WouldBlock {
                Ok(None)
            } else {
                Err(error.into())
            }
        }
    }
}

/// Recover only the request directories left by this adapter. Other Managers
/// may share the parent: their live leases and another recovery are skipped.
pub(in crate::process) async fn recover(base: &str) -> Result<()> {
    let base = PathBuf::try_from(base)?;
    let mut listing = match builtins::fs_stream::listdir(&base).await {
        Ok(listing) => listing,
        Err(error) if *error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    let mut failed = Vec::new();
    while let Some(entry) = listing.try_next().await? {
        let name = entry.name()?.to_str()?;
        if !entry.is_dir()
            || name.len() != 32
            || !name.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            continue;
        }
        let scratch = Scratch::at(base.join(name))?;
        if let Err(error) = recover_request(&scratch).await {
            failed.push(error.to_string());
        }
    }
    ensure!(
        failed.is_empty(),
        "Process recovery failed: {}",
        failed.join("; ")
    );
    Ok(())
}

async fn recover_request(scratch: &Scratch) -> Result<()> {
    // Directory streams distinguish reparse points; neither a linked request
    // nor a linked lease is an owned recovery candidate.
    let mut listing =
        match builtins::fs_stream::listdir(&scratch.directory).await {
            Ok(listing) => listing,
            Err(error) if *error.kind() == ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
        };
    let mut owned = false;
    let mut published = false;
    while let Some(entry) = listing.try_next().await? {
        match Marker::of(entry.name()?.to_str()?) {
            Some(Marker::Owner) => owned = entry.is_file(),
            Some(Marker::Ready) => published = entry.is_file(),
            None => {}
        }
    }
    drop(listing);
    if !owned || !published {
        return Ok(());
    }
    let Some(owner) = ownership(&scratch.file(".modec-owner")?, false).await?
    else {
        return Ok(());
    };
    // Another recovery can unlink the directory after this scan but before
    // our lock completes. A descriptor to its removed lease owns no request.
    let marker = frame(&scratch.file(".modec-ready")?).await;
    if !matches!(&marker, Ok(bytes) if bytes == b"modec-sandbox-v1") {
        owner.close().await?;
        return match marker {
            Err(error) if missing(&error) => Ok(()),
            Err(error) => Err(error),
            Ok(_) => Err(anyhow::anyhow!("Unknown process recovery record")),
        };
    }
    scratch.owner.replace(Some(owner));
    // The cleanup helper validates the saved sandbox scope and root before
    // removing any OS policy or working file. A partial preparation with no
    // launch can only have an empty working directory.
    scratch.sandbox.replace(Some(Scope {
        read_only: Vec::new(),
        read_write: Vec::new(),
        network: false,
    }));
    scratch.remove().await
}

fn missing(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<wasm_direct_core::error::Error>()
        .is_some_and(|error| *error.kind() == ErrorKind::NotFound)
}

pub(super) fn parent(pid: u32) -> Result<Handle> {
    let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
    if handle.is_null() {
        return Err(last_error());
    }
    Ok(Handle(handle))
}

pub(super) fn check_parent(parent: &Handle) -> Result<()> {
    ensure!(
        unsafe { WaitForSingleObject(parent.0, 0) } == WAIT_TIMEOUT,
        "Process owner has ended"
    );
    Ok(())
}

pub(super) fn join_job(launch: &Launch) -> Result<()> {
    let root = launch
        .input
        .rsplit_once('/')
        .context("Sandbox root is absent")?
        .0;
    let name = wide(&identity(root));
    let job = unsafe {
        OpenJobObjectW(1 /* JOB_OBJECT_ASSIGN_PROCESS */, 0, name.as_ptr())
    };
    if job.is_null() {
        return Err(last_error());
    }
    let job = Handle(job);
    if unsafe { AssignProcessToJobObject(job.0, GetCurrentProcess()) } == 0 {
        return Err(last_error());
    }
    // The Host remains the sole job-handle owner. Even its abrupt termination
    // therefore ends this helper and every child, including during Spawn.
    Ok(())
}

fn environment(work: &str) -> Result<Vec<u16>> {
    let mut block = Vec::new();
    for key in [
        "APPDATA",
        "LOCALAPPDATA",
        "PROGRAMDATA",
        "SYSTEMDRIVE",
        "SYSTEMROOT",
        "TEMP",
        "TMP",
        "USERPROFILE",
        "WINDIR",
    ] {
        if matches!(key, "TEMP" | "TMP") {
            block.extend(key.encode_utf16());
            block.push(b'=' as u16);
            block.extend(work.encode_utf16());
            block.push(0);
            continue;
        }
        let name = wide(key);
        let mut value = vec![0u16; 32768];
        let count = unsafe {
            GetEnvironmentVariableW(
                name.as_ptr(),
                value.as_mut_ptr(),
                value.len() as u32,
            )
        } as usize;
        ensure!(
            count > 0 && count < value.len(),
            "Sandbox environment entry is absent: {key}"
        );
        block.extend(key.encode_utf16());
        block.push(b'=' as u16);
        block.extend_from_slice(&value[..count]);
        block.push(0);
    }
    block.push(0);
    Ok(block)
}

// SBOX field slots follow Microsoft's v0.8.0 BaseContainerSpecification.fbs.
// Keep the deprecated integrity_level slot (2); fields must not be renumbered.
fn specification(scope: &Scope, work: &str) -> Vec<u8> {
    let mut builder = FlatBufferBuilder::with_capacity(2048);
    let version = builder.create_string("0.1.0");
    let capabilities = builder.create_string(if scope.network {
        "internetClient,internetClientServer,privateNetworkClientServer,networkLoopback"
    } else { "" });
    let read_only: Vec<_> = scope
        .read_only
        .iter()
        .map(|path| builder.create_string(path))
        .collect();
    let read_only = builder.create_vector(&read_only);
    let read_write: Vec<_> = scope
        .read_write
        .iter()
        .map(String::as_str)
        .chain(Some(work))
        .map(|path| builder.create_string(path))
        .collect();
    let read_write = builder.create_vector(&read_write);
    let egress = builder.start_table();
    builder.push_slot::<u8>(4, u8::from(scope.network), 0);
    let egress = builder.end_table(egress);
    let network = builder.start_table();
    builder.push_slot_always(6, egress);
    let network = builder.end_table(network);
    let table = builder.start_table();
    builder.push_slot_always(4, version);
    builder.push_slot::<bool>(6, true, false); // AppContainer
    builder.push_slot::<bool>(10, true, false); // Win32k disabled
    builder.push_slot::<bool>(14, true, false); // LPAC: no ALL APPLICATION PACKAGES grants
    builder.push_slot_always(16, capabilities);
    builder.push_slot_always(18, read_write);
    builder.push_slot_always(20, read_only);
    builder.push_slot_always(22, network);
    let table = builder.end_table(table);
    builder.finish(table, Some("SBOX"));
    builder.finished_data().to_vec()
}

type CreateSandbox = unsafe extern "system" fn(
    *const u16,
    *mut u16,
    *const core::ffi::c_void,
    *const core::ffi::c_void,
    i32,
    u32,
    *const core::ffi::c_void,
    *const u16,
    *const STARTUPINFOW,
    *const u16,
    *const u8,
    u32,
    *mut PROCESS_INFORMATION,
) -> i32;

pub(super) fn spawn(
    launch: &Launch,
    program: &[u16],
    command: &mut [u16],
    cwd: &[u16],
    handles: &[HANDLE],
) -> Result<Handle> {
    let scope = launch.sandbox.as_ref().context("Sandbox scope is absent")?;
    ensure!(
        scope
            .read_only
            .iter()
            .chain(&scope.read_write)
            .all(|path| crate::policy::windows::scoped(path)),
        "Sandbox scope must contain absolute paths"
    );
    let module = unsafe {
        LoadLibraryExW(
            wide("processmodel.dll").as_ptr(),
            ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if module.is_null() {
        return Err(last_error());
    }
    let result = (|| {
        let function = unsafe {
            GetProcAddress(
                module,
                c"Experimental_CreateProcessInSandbox".as_ptr().cast(),
            )
        }
        .context("Windows process sandbox API is unavailable")?;
        let function: CreateSandbox = unsafe { core::mem::transmute(function) };
        let root = launch
            .input
            .rsplit_once('/')
            .context("Sandbox root is absent")?
            .0;
        let identity = wide(&identity(root));
        let spec = specification(scope, &launch.directory);
        let environment = environment(&launch.directory)?;
        let startup = STARTUPINFOW {
            cb: size_of::<STARTUPINFOW>() as u32,
            dwFlags: STARTF_USESTDHANDLES,
            hStdInput: handles[0],
            hStdOutput: handles[1],
            hStdError: handles[2],
            ..unsafe { core::mem::zeroed() }
        };
        let mut child: PROCESS_INFORMATION = unsafe { core::mem::zeroed() };
        let result = unsafe {
            function(
                program.as_ptr(),
                command.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                0,
                CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
                environment.as_ptr().cast(),
                cwd.as_ptr(),
                &startup,
                identity.as_ptr(),
                spec.as_ptr(),
                spec.len() as u32,
                &mut child,
            )
        };
        if result == 0 {
            return Err(last_error());
        }
        unsafe { CloseHandle(child.hThread) };
        Ok(Handle(child.hProcess))
    })();
    unsafe { FreeLibrary(module) };
    result
}

pub(in crate::process) async fn cleanup(scratch: &Scratch) -> Result<()> {
    // Close the job before profile/policy removal: no descendant may retain it.
    scratch.sandbox_job.borrow_mut().take();
    let helper = executable()?;
    let handle = builtins::process::spawn(
        &helper,
        &["modec-sandbox-cleanup", "--root", &scratch.directory],
        &scratch.directory,
        &scratch.file("cleanup.stdout")?,
        &scratch.file("cleanup.stderr")?,
    )
    .await?;
    let result = async {
        for _ in 0..2000 {
            let code = builtins::process::status(handle).await?;
            if code != RUNNING {
                ensure!(
                    code == 0,
                    "Sandbox cleanup failed: {}",
                    String::from_utf8_lossy(
                        &frame(&scratch.file("cleanup.stderr")?).await?
                    )
                );
                return Ok::<_, anyhow::Error>(());
            }
            builtins::time::sleep(Duration::from_millis(5)).await?;
        }
        Err(anyhow::anyhow!("Sandbox cleanup deadline exhausted"))
    }
    .await;
    let terminated = builtins::process::terminate(handle).await;
    let released = builtins::process::release(handle).await;
    terminated?;
    released?;
    result
}

/// Called by the windowless Host helper after its sandbox process job closes.
pub async fn remove(root: &str) -> Result<i32> {
    ensure!(
        crate::policy::windows::scoped(root)
            && root
                .rsplit(['/', '\\'])
                .next()
                .is_some_and(|name| name.len() == 32
                    && name.bytes().all(|byte| byte.is_ascii_hexdigit())),
        "Sandbox cleanup requires an owned request directory"
    );
    let record =
        frame(&PathBuf::try_from(format!("{root}/launch").as_str())?).await;
    let record: Launch = match record {
        Ok(record) => serde_json::from_slice(&record)?,
        Err(error)
            if error
                .downcast_ref::<wasm_direct_core::error::Error>()
                .is_some_and(|error| *error.kind() == ErrorKind::NotFound) =>
        {
            // No launch record means no child was submitted. Only remove
            // the empty working directory created during preparation.
            if let Err(error) = builtins::fs::rmdir(&PathBuf::try_from(
                format!("{root}/work").as_str(),
            )?)
            .await
                && *error.kind() != ErrorKind::NotFound
            {
                return Err(error.into());
            }
            return Ok(0);
        }
        Err(error) => return Err(error),
    };
    ensure!(
        record.sandbox.is_some()
            && record
                .input
                .rsplit_once(['/', '\\'])
                .is_some_and(|(directory, file)| file == "stdin"
                    && identity(directory) == identity(root)),
        "Sandbox cleanup does not match the recorded request"
    );
    let identity = identity(root);
    let mut system = vec![0u16; 32768];
    let count = unsafe {
        GetSystemDirectoryW(system.as_mut_ptr(), system.len() as u32)
    } as usize;
    ensure!(
        count > 0 && count < system.len(),
        "Windows system directory is absent"
    );
    let system = String::from_utf16(&system[..count])?;
    let launch = Launch {
        program: format!("{system}/bfscfg.exe"),
        arguments: vec![
            "--clearpolicy".into(),
            "--appid".into(),
            identity.clone(),
        ],
        directory: root.into(),
        input: format!("{root}/stdin"),
        stdout: format!("{root}/cleanup.stdout"),
        stderr: format!("{root}/cleanup.stderr"),
        parent: unsafe { GetCurrentProcessId() },
        poll_ns: 5_000_000,
        sandbox: None,
    };
    let removed = run_launch(&launch).await?;
    // bfscfg returns the Win32 status. A previous cleanup may have removed
    // the policy before file removal failed or the owning process ended.
    ensure!(
        removed == 0 || removed == ERROR_FILE_NOT_FOUND as i32,
        "Sandbox filesystem policy cleanup failed: {removed}"
    );
    let profile =
        unsafe { DeleteAppContainerProfile(wide(&identity).as_ptr()) };
    ensure!(profile >= 0, "Sandbox profile cleanup failed: {profile:#x}");
    // The same core directory stream/remove sequence as controller::files.
    // Do not traverse reparse points created by the sandboxed program.
    let work = PathBuf::try_from(format!("{root}/work").as_str())?;
    let mut directory = false;
    let mut parent =
        builtins::fs_stream::listdir(&PathBuf::try_from(root)?).await?;
    while let Some(entry) = parent.try_next().await? {
        if entry.name()?.to_str()? != "work" {
            continue;
        }
        directory = entry.is_dir();
        if !directory && builtins::fs::rmdir(&work).await.is_err() {
            builtins::fs::unlink(&work).await?;
        }
        break;
    }
    drop(parent);
    if !directory {
        return Ok(0);
    }
    let mut pending = vec![(work, false)];
    while let Some((directory, visited)) = pending.pop() {
        if visited {
            builtins::fs::rmdir(&directory).await?;
            continue;
        }
        pending.push((directory.clone(), true));
        let mut listing = match builtins::fs_stream::listdir(&directory).await {
            Ok(listing) => listing,
            Err(error) if *error.kind() == ErrorKind::NotFound => {
                pending.pop();
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        while let Some(entry) = listing.try_next().await? {
            let name = entry.name()?.to_str()?;
            if matches!(name, "." | "..") {
                continue;
            }
            let path = directory.join(name);
            if entry.is_dir() {
                pending.push((path, false));
            } else if entry.is_symlink() {
                if builtins::fs::rmdir(&path).await.is_err() {
                    builtins::fs::unlink(&path).await?;
                }
            } else {
                builtins::fs::unlink(&path).await?;
            }
        }
    }
    Ok(0)
}

/// A marker file of a sandbox directory.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Marker {
    Owner,
    Ready,
}

impl Marker {
    /// The marker a file `name` names.
    fn of(name: &str) -> Option<Self> {
        match name {
            ".modec-owner" => Some(Self::Owner),
            ".modec-ready" => Some(Self::Ready),
            _ => None,
        }
    }
}
