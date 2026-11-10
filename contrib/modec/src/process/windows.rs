//! The core Windows Process Spawn argv/handle-list sequence, with explicit
//! stdin and pipe endpoints for the modec Host adapter. The outer eDMA process
//! handle owns the windowless helper; its job terminates every descendant.
//! Reads, stream delivery, cancellation and timers remain core operations.

use core::{mem::size_of_val, ptr};

use serde::{Deserialize, Serialize};
use wasm_direct_core::{
    fd::{IntoRawFd, RawFd},
    primitive::{Primitive, ShortPrimitive},
};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_PIPE_CONNECTED, ERROR_PIPE_LISTENING, GENERIC_READ,
        GENERIC_WRITE, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
        WAIT_OBJECT_0, WAIT_TIMEOUT,
    },
    Security::SECURITY_ATTRIBUTES,
    Storage::FileSystem::{
        CREATE_ALWAYS, CreateFileW, FILE_ATTRIBUTE_NORMAL,
        FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, OPEN_EXISTING, PIPE_ACCESS_OUTBOUND,
    },
    System::{
        JobObjects::{
            CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JobObjectExtendedLimitInformation, SetInformationJobObject,
        },
        LibraryLoader::GetModuleFileNameW,
        Pipes::{
            ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId,
            PIPE_NOWAIT, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
            SetNamedPipeHandleState,
        },
        Threading::{
            CREATE_NO_WINDOW, CreateProcessW, DeleteProcThreadAttributeList,
            EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcessId,
            GetExitCodeProcess, InitializeProcThreadAttributeList,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_JOB_LIST,
            PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOEXW,
            STARTUPINFOW, UpdateProcThreadAttribute, WaitForSingleObject,
        },
    },
};

use super::*;

pub(super) mod sandbox;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Launch {
    program: String,
    arguments: Vec<String>,
    directory: String,
    input: String,
    stdout: String,
    stderr: String,
    poll_ns: u64,
    parent: u32,
    #[serde(default)]
    sandbox: Option<sandbox::Scope>,
}

pub(super) struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

fn last_error() -> anyhow::Error {
    anyhow::anyhow!("Windows process adapter error {}", unsafe {
        GetLastError()
    })
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
}

pub(crate) fn absolute(value: &str) -> bool {
    let bytes = value.as_bytes();
    !value.contains('\0')
        && ((bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && matches!(bytes[2], b'/' | b'\\'))
            || value.strip_prefix("\\\\").is_some_and(|tail| {
                !tail.starts_with(['.', '?'])
                    && tail
                        .split(['/', '\\'])
                        .filter(|part| !part.is_empty())
                        .count()
                        >= 2
            }))
}

fn executable() -> Result<String> {
    let mut path = vec![0u16; 32768];
    let count = unsafe {
        GetModuleFileNameW(
            ptr::null_mut(),
            path.as_mut_ptr(),
            path.len().try_to_u32().unwrap(),
        )
    }
    .to_usize();
    ensure!(
        count > 0 && count < path.len(),
        "Unable to locate the modec Host executable"
    );
    path.truncate(count);
    let path = String::from_utf16(&path)?;
    let (directory, _) = path.rsplit_once(['/', '\\']).ok_or_else(|| {
        anyhow::anyhow!("Host executable directory is absent")
    })?;
    Ok(format!("{directory}/wasm-direct-modec-host.exe"))
}

pub(super) fn pipe(scratch: &Scratch, name: &str) -> Result<PathBuf> {
    Ok(PathBuf::try_from(
        format!(
            "\\\\.\\pipe\\modec-{}-{name}",
            crate::request::digest(scratch.directory.as_bytes())
        )
        .as_str(),
    )?)
}

pub(super) async fn spawn(
    command: &Command,
    scratch: &Scratch,
    stdout: &wasm_direct_core::path::Path,
    stderr: &wasm_direct_core::path::Path,
    poll: Duration,
) -> Result<u64> {
    // Original GUI adapters can be relative to the service working directory.
    // Resolve that explicit path before passing it to the native helper.
    let program = if absolute(&command.program) {
        command.program.clone()
    } else {
        ensure!(
            !command.program.is_empty()
                && !command.program.starts_with(['/', '\\'])
                && !command.program.contains([':', '\0']),
            "Native adapter requires an explicit executable path"
        );
        PathBuf::try_from(command.directory.as_str())?
            .join(&command.program)
            .to_string()
    };
    let launch = Launch {
        program,
        arguments: command.arguments.clone(),
        directory: command.directory.clone(),
        input: scratch.input.to_string(),
        stdout: stdout.to_string(),
        stderr: stderr.to_string(),
        poll_ns: poll.as_nanos().try_into()?,
        parent: unsafe { GetCurrentProcessId() },
        sandbox: scratch.sandbox.borrow().clone(),
    };
    validate(&launch)?;
    if !launch.stdout.starts_with("\\\\.\\pipe\\") {
        scratch.write("stdout", &[]).await?;
        scratch.write("stderr", &[]).await?;
    }
    scratch
        .write("launch", &serde_json::to_vec(&launch)?)
        .await?;
    Ok(builtins::process::spawn(
        &executable()?,
        &["modec-process", "--launch", &scratch.file("launch")?],
        &command.directory,
        &scratch.file("setup.stdout")?,
        &scratch.file("setup.stderr")?,
    )
    .await?)
}

// 교시: "컨트롤러도 마찬가지로 내 화면에 터미널 따위를 띄우는 일이
// 없게 하라." Resident workers use the same GUI helper and child job as
// one-shot commands. Their caller owns the eDMA process handle and logs.
pub async fn resident(
    command: &Command,
    stdout: &wasm_direct_core::path::Path,
    stderr: &wasm_direct_core::path::Path,
    poll: Duration,
) -> Result<u64> {
    let directory =
        PathBuf::try_from(format!("{}.process", stdout.to_string()).as_str())?;
    builtins::fs::mkdir(&directory, 0o700, true).await?;
    let scratch = Scratch::at(directory)?;
    scratch.write("stdin", &command.input).await?;
    spawn(command, &scratch, stdout, stderr, poll).await
}

pub(super) async fn reader(
    scratch: &Scratch,
    name: &str,
    job: &Job,
    handle: u64,
    poll: Duration,
) -> Result<RawFd> {
    let path = pipe(scratch, name)?;
    loop {
        let remaining = job.check().await?;
        match builtins::fs::open_file(&path, FileOptions::default().read_only())
            .await
        {
            Ok(fd) => return Ok(fd.into_raw_fd()),
            Err(error) if *error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        ensure!(
            builtins::process::status(handle).await? == RUNNING,
            "Process adapter failed: {}",
            String::from_utf8_lossy(
                &frame(&scratch.file("setup.stderr")?).await?
            )
        );
        let timer = pin!(builtins::time::sleep(poll.min(remaining)));
        let cancelled = pin!(job.signal.changed(job.signal.generation()));
        if let Either::Left((result, _)) = select(timer, cancelled).await {
            result?;
        }
    }
}

fn validate(launch: &Launch) -> Result<()> {
    ensure!(
        absolute(&launch.program)
            && absolute(&launch.directory)
            && absolute(&launch.input),
        "Native process paths must be absolute"
    );
    ensure!(
        launch.parent != 0
            && launch.poll_ns > 0
            && launch.arguments.len() <= 128,
        "Invalid process limits"
    );
    ensure!(
        launch
            .arguments
            .iter()
            .all(|value| value.len() <= 16384 && !value.contains('\0')),
        "Invalid process argument"
    );
    ensure!(
        launch
            .arguments
            .iter()
            .map(|value| value.len() + 1)
            .sum::<usize>()
            <= 65536,
        "Process argument vector exceeds its limit"
    );
    for path in [
        &launch.program,
        &launch.directory,
        &launch.input,
        &launch.stdout,
        &launch.stderr,
    ] {
        ensure!(
            !path.is_empty() && !path.contains('\0') && path.len() <= 4096,
            "Invalid process path"
        );
    }
    Ok(())
}

/// Called by the Host's `modec-process --launch` command. This helper is owned
/// by the existing eDMA Process Spawn/Status/End/Release lifecycle.
pub async fn bridge(path: &str) -> Result<i32> {
    let launch: Launch =
        serde_json::from_slice(&frame(&PathBuf::try_from(path)?).await?)?;
    validate(&launch)?;
    run_launch(&launch).await
}

pub async fn cleanup(root: &str) -> Result<i32> {
    sandbox::remove(root).await
}

/// Native form of works/commands.rs::serve. The CLI supplies the saved
/// wasm-direct-fs session and immutable caller binding as file arguments;
/// stdin/stdout retain the original interactive MCP framing.
pub async fn safe_server(session: &str, binding: &str) -> Result<i32> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Store {
        root: String,
        subject: String,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Session {
        store: Store,
        #[serde(rename = "directory")]
        _directory: String,
        scratch: String,
        concurrency: usize,
        poll_ms: u64,
    }
    let session: Session =
        serde_json::from_slice(&frame(&PathBuf::try_from(session)?).await?)?;
    let binding =
        serde_json::from_slice(&frame(&PathBuf::try_from(binding)?).await?)?;
    let fs = wasm_direct_fs::Filesystem::new(session.store.root.leak());
    let config = crate::settings::Settings::read(fs, &session.store.subject)
        .await?
        .config
        .context("Saved response configuration required")?;
    let policy = crate::policy::Policy::compile(&config).await?;
    let (manager, client) = Manager::new(
        session.scratch,
        session.concurrency,
        Duration::from_millis(session.poll_ms),
    )?;
    let (result, cleanup) = wasm_direct_core::futures::future::join(
        async {
            let result =
                crate::safe_tools::serve(&policy, &binding, &client, 0, 1)
                    .await;
            client.close();
            result
        },
        manager.serve(),
    )
    .await;
    fs.flush().await?;
    result.and(cleanup)?;
    Ok(0)
}

async fn run_launch(launch: &Launch) -> Result<i32> {
    let parent = sandbox::parent(launch.parent)?;
    let handles = endpoints(&launch)?;
    for (index, path) in
        [&launch.stdout, &launch.stderr].into_iter().enumerate()
    {
        if path.starts_with("\\\\.\\pipe\\") {
            loop {
                sandbox::check_parent(&parent)?;
                let ret = unsafe {
                    ConnectNamedPipe(handles[index + 1].0, ptr::null_mut())
                };
                let code = unsafe { GetLastError() };
                if ret == 0 && code == ERROR_PIPE_CONNECTED {
                    break;
                }
                ensure!(
                    ret != 0 || code == ERROR_PIPE_LISTENING,
                    "Process pipe connection error {code}"
                );
                builtins::time::sleep(Duration::from_nanos(launch.poll_ns))
                    .await?;
            }
            let mode = PIPE_WAIT;
            let mut peer = 0;
            if unsafe {
                GetNamedPipeClientProcessId(handles[index + 1].0, &mut peer)
            } == 0
            {
                return Err(last_error());
            }
            ensure!(
                peer == launch.parent,
                "Process pipe belongs to a different Host"
            );
            if unsafe {
                SetNamedPipeHandleState(
                    handles[index + 1].0,
                    &mode,
                    ptr::null(),
                    ptr::null(),
                )
            } == 0
            {
                return Err(last_error());
            }
        }
    }
    let job = if launch.sandbox.is_some() {
        sandbox::join_job(launch)?;
        None
    } else {
        Some(create_job(ptr::null())?)
    };
    let child = child(&launch, &handles, job.as_ref())?;
    // Only the child retains stream writers, so its close is visible as EOF.
    drop(handles);
    loop {
        sandbox::check_parent(&parent)?;
        // edma/windows/process.rs::status: observe termination before taking
        // the exit code and releasing the child-owning job.
        match unsafe { WaitForSingleObject(child.0, 0) } {
            WAIT_TIMEOUT => {}
            WAIT_OBJECT_0 => {
                let mut code = 0;
                if unsafe { GetExitCodeProcess(child.0, &mut code) } == 0 {
                    return Err(last_error());
                }
                return Ok(code.cast_signed());
            }
            _ => return Err(last_error()),
        }
        builtins::time::sleep(Duration::from_nanos(launch.poll_ns)).await?;
    }
}

fn create_job(name: *const u16) -> Result<Handle> {
    let job = unsafe { CreateJobObjectW(ptr::null(), name) };
    if job.is_null() {
        return Err(last_error());
    }
    let job = Handle(job);
    ensure!(
        name.is_null()
            || unsafe { GetLastError() }
                != windows_sys::Win32::Foundation::ERROR_ALREADY_EXISTS,
        "Process job identity already exists"
    );
    let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION =
        unsafe { core::mem::zeroed() };
    limits.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if unsafe {
        SetInformationJobObject(
            job.0,
            JobObjectExtendedLimitInformation,
            ptr::from_ref(&limits).cast(),
            size_of_val(&limits).try_to_u32().unwrap(),
        )
    } == 0
    {
        return Err(last_error());
    }
    Ok(job)
}

fn endpoints(launch: &Launch) -> Result<Vec<Handle>> {
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>().try_to_u32().unwrap(),
        lpSecurityDescriptor: ptr::null_mut(),
        bInheritHandle: 1,
    };
    let mut handles = Vec::with_capacity(3);
    for (index, path) in [&launch.input, &launch.stdout, &launch.stderr]
        .into_iter()
        .enumerate()
    {
        let name = wide(path);
        let handle = if index > 0 && path.starts_with("\\\\.\\pipe\\") {
            unsafe {
                CreateNamedPipeW(
                    name.as_ptr(),
                    PIPE_ACCESS_OUTBOUND | FILE_FLAG_FIRST_PIPE_INSTANCE,
                    PIPE_TYPE_BYTE | PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    1,
                    65536,
                    65536,
                    0,
                    &attributes,
                )
            }
        } else {
            unsafe {
                CreateFileW(
                    name.as_ptr(),
                    if index == 0 {
                        GENERIC_READ
                    } else {
                        GENERIC_WRITE
                    },
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    &attributes,
                    if index == 0 {
                        OPEN_EXISTING
                    } else {
                        CREATE_ALWAYS
                    },
                    FILE_ATTRIBUTE_NORMAL,
                    ptr::null_mut(),
                )
            }
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(last_error());
        }
        handles.push(Handle(handle));
    }
    Ok(handles)
}

fn child(
    launch: &Launch,
    handles: &[Handle],
    job: Option<&Handle>,
) -> Result<Handle> {
    let program = launch.program.as_str();
    let cwd = launch.directory.as_str();
    let mut command = Vec::new();
    for arg in core::iter::once(program)
        .chain(launch.arguments.iter().map(String::as_str))
    {
        if !command.is_empty() {
            command.push(32);
        }
        // 교시: "모든 기능이 바로 수행되고"
        // WSL parses its option tokens before applying CRT argument quoting.
        if !arg.is_empty()
            && !arg.chars().any(|unit| unit.is_whitespace() || unit == '"')
        {
            command.extend(arg.encode_utf16());
            continue;
        }
        command.push(34);
        let mut slashes = 0;
        for unit in arg.encode_utf16() {
            if unit == 92 {
                slashes += 1;
                continue;
            }
            let count = if unit == 34 { slashes * 2 + 1 } else { slashes };
            command.extend(core::iter::repeat_n(92, count));
            command.push(unit);
            slashes = 0;
        }
        command.extend(core::iter::repeat_n(92, slashes * 2));
        command.push(34);
    }
    command.push(0);
    ensure!(
        command.len() <= 32_767,
        "Process argument vector exceeds its limit"
    );
    let program: Vec<u16> = program.encode_utf16().chain(Some(0)).collect();
    let cwd: Vec<u16> = cwd.encode_utf16().chain(Some(0)).collect();
    let native: Vec<_> = handles.iter().map(|handle| handle.0).collect();
    if launch.sandbox.is_some() {
        return sandbox::spawn(launch, &program, &mut command, &cwd, &native);
    }
    let job = job.context("Process job is absent")?;
    let mut size = 0;
    unsafe {
        InitializeProcThreadAttributeList(ptr::null_mut(), 2, 0, &mut size)
    };
    if size == 0 {
        return Err(last_error());
    }
    let mut attributes = alloc::vec![0usize; size.div_ceil(size_of::<usize>())];
    let attributes = attributes.as_mut_ptr().cast();
    if unsafe { InitializeProcThreadAttributeList(attributes, 2, 0, &mut size) }
        == 0
    {
        return Err(last_error());
    }
    if unsafe {
        UpdateProcThreadAttribute(
            attributes,
            0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST.to_usize(),
            native.as_ptr().cast(),
            core::mem::size_of_val(native.as_slice()),
            ptr::null_mut(),
            ptr::null(),
        )
    } == 0
    {
        let error = last_error();
        unsafe { DeleteProcThreadAttributeList(attributes) };
        return Err(error);
    }

    if unsafe {
        UpdateProcThreadAttribute(
            attributes,
            0,
            PROC_THREAD_ATTRIBUTE_JOB_LIST.to_usize(),
            ptr::from_ref(&job.0).cast(),
            size_of::<HANDLE>(),
            ptr::null_mut(),
            ptr::null(),
        )
    } == 0
    {
        let error = last_error();
        unsafe { DeleteProcThreadAttributeList(attributes) };
        return Err(error);
    }
    let startup = STARTUPINFOEXW {
        StartupInfo: STARTUPINFOW {
            cb: size_of::<STARTUPINFOEXW>().try_to_u32().unwrap(),
            dwFlags: STARTF_USESTDHANDLES,
            hStdInput: native[0],
            hStdOutput: native[1],
            hStdError: native[2],
            ..unsafe { core::mem::zeroed() }
        },
        lpAttributeList: attributes,
    };
    let mut child: PROCESS_INFORMATION = unsafe { core::mem::zeroed() };
    let ret = unsafe {
        CreateProcessW(
            program.as_ptr(),
            command.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            1,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW,
            ptr::null(),
            cwd.as_ptr(),
            &startup.StartupInfo,
            &mut child,
        )
    };
    let result = if ret == 0 {
        Err(last_error())
    } else {
        unsafe { CloseHandle(child.hThread) };
        Ok(Handle(child.hProcess))
    };
    unsafe { DeleteProcThreadAttributeList(attributes) };
    result
}
