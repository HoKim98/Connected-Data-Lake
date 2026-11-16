//! Native handles retain their eDMA owner across implementation changes.

#[cfg(windows)]
use alloc::{
    string::{String, ToString},
    vec::Vec,
};
use core::fmt;
#[cfg(windows)]
use wasm_direct_controller_engine::process::{
    Batch, Completion, Exit, Request,
};
#[cfg(not(windows))]
use wasm_direct_core::builtins;
use wasm_direct_core::result::Result;
#[cfg(all(target_os = "linux", feature = "lifecycle"))]
use wasm_direct_core::{
    error::{Error, ErrorKind},
    fd::{AsRawFd, FromRawFd, OwnedFd},
};

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
// 끊기지 않게 하는 것을 포함한다."
#[derive(Clone, Default)]
pub struct Processes {
    #[cfg(windows)]
    diagnostics: Option<crate::platform::Diagnostics>,
    #[cfg(all(windows, feature = "lifecycle"))]
    updates: Option<crate::update::Updates>,
}

impl fmt::Debug for Processes {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Processes")
    }
}

impl Processes {
    // 교시: "컨트롤러 파생을 포함해 모든 컨트롤러 생애주기에서
    // 로그 파일은 하나 뿐이다."
    #[cfg(windows)]
    pub(crate) fn set_diagnostics(
        &mut self,
        diagnostics: Option<crate::platform::Diagnostics>,
    ) {
        self.diagnostics = diagnostics;
    }

    #[cfg(all(windows, feature = "lifecycle", feature = "relay"))]
    pub(crate) async fn generations(
        &self,
    ) -> Result<Option<crate::update::Generations>> {
        match &self.updates {
            Some(updates) => updates.follow().await.map(Some),
            None => Ok(None),
        }
    }

    #[cfg(all(windows, feature = "lifecycle"))]
    pub(crate) async fn generation(
        &self,
    ) -> Result<Option<alloc::sync::Arc<crate::engine::Generation>>> {
        match &self.updates {
            Some(updates) => updates.acquire().await.map(Some),
            None => Ok(None),
        }
    }

    #[cfg(all(windows, feature = "lifecycle"))]
    pub(crate) fn follow(&mut self, updates: Option<crate::update::Updates>) {
        self.updates = updates;
    }

    // 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
    // wasm-direct-core task spawn + pipe2 로"
    // The release task selects the module. This call retains that selection
    // until its future and result have both left the module.
    #[cfg(windows)]
    async fn call<T: serde::de::DeserializeOwned>(
        &self,
        request: Request,
    ) -> Result<T> {
        let request = serde_json::to_vec(&request)?;
        #[cfg(feature = "lifecycle")]
        if let Some(updates) = &self.updates {
            let generation = updates.acquire().await?;
            let response = generation.process(request).await?;
            return Ok(serde_json::from_slice(&response)?);
        }
        let response =
            wasm_direct_controller_engine::wasm_direct_controller_process(
                request,
            )
            .await?;
        Ok(serde_json::from_slice(&response)?)
    }

    #[cfg(windows)]
    pub(crate) async fn batch(&self, batch: Batch) -> Result<Vec<Exit>> {
        self.call(Request::Batch(batch)).await
    }

    // 교시: "그 어떤 경우에도 내 화면에 터미널 창 따위를 띄우는 일이
    // 없어야 한다." Every controller child starts through the core eDMA
    // spawn, which creates it windowless with CREATE_NO_WINDOW on Windows.
    // The eDMA interface fixes this disposition for every caller here.
    pub(crate) async fn spawn(
        &self,
        program: &str,
        arguments: &[&str],
        directory: &str,
        stdout: &str,
        stderr: &str,
    ) -> Result<u64> {
        cfg_select! {
            windows => {
                self.call(Request::Spawn {
                    program: program.to_string(),
                    arguments: arguments.iter().map(ToString::to_string).collect(),
                    directory: directory.to_string(),
                    stdout: stdout.to_string(),
                    stderr: stderr.to_string(),
                })
                .await
            }
            all(target_os = "linux", feature = "host") => {
                // 교시: "모든 I/O 와 프로세스 관리는 eDMA 를 통해서만
                // 가능하며, OS 의존성이 극도로 높은 경우 외엔 예외는 없다."
                // A child receives its standard streams alone. Every other
                // descriptor of this resident closes at the child's exec, so
                // an ended connection or tunnel socket leaves with its owner.
                // SAFETY: The flag call changes descriptor flags alone.
                if unsafe {
                    libc::syscall(
                        libc::SYS_close_range,
                        3 as libc::c_uint,
                        libc::c_uint::MAX,
                        libc::CLOSE_RANGE_CLOEXEC,
                    )
                } != 0
                {
                    return Err(wasm_direct_core::error::Error::last_os_error());
                }
                builtins::process::spawn(program, arguments, directory, stdout, stderr)
                    .await
            }
            _ => builtins::process::spawn(program, arguments, directory, stdout, stderr)
                .await,
        }
    }

    pub(crate) async fn status(&self, process: u64) -> Result<i32> {
        cfg_select! {
            windows => {
                self.call(Request::Status(process)).await
            }
            _ => builtins::process::status(process).await,
        }
    }

    pub(crate) async fn terminate(&self, process: u64) -> Result<()> {
        cfg_select! {
            windows => {
                self.call(Request::Terminate(process)).await
            }
            _ => builtins::process::terminate(process).await,
        }
    }

    // 교시: "오류 등 중요 진단 정보만 포함해야 한다."
    #[cfg(windows)]
    pub(crate) async fn completion(&self, process: u64) -> Result<Completion> {
        self.call(Request::Release(process)).await
    }

    pub(crate) async fn release(&self, process: u64) -> Result<()> {
        cfg_select! {
            windows => {
                // 교시: "오류 등 중요 진단 정보만 포함해야 한다."
                let completion = self.completion(process).await?;
                if completion.code != 0 {
                    if let Some(diagnostics) = &self.diagnostics {
                        diagnostics
                            .write(
                                crate::platform::DiagnosticLevel::Error,
                                format_args!(
                                    "process exits {}: {}",
                                    completion.code,
                                    String::from_utf8_lossy(&completion.error)
                                ),
                            )
                            .await?;
                    }
                    return Err(
                        wasm_direct_core::error::ErrorKind::ConnectionAborted
                            .into(),
                    );
                }
                Ok(())
            }
            _ => builtins::process::release(process).await,
        }
    }
}

// 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트 기능으로 컨트롤러를
// 무중단 배포하라."
// The service manager follows the successor as the main process of the
// service through its notification socket, so a resident that fails after
// its handover starts the service again. The native socket bootstrap
// transfers one descriptor to the eDMA owner.
#[cfg(all(target_os = "linux", feature = "lifecycle"))]
pub(crate) async fn follow(socket: &str, program: &str) -> Result<()> {
    let process = successor(program).await?;
    // SAFETY: Unix datagram socket construction has no borrowed memory.
    let raw = unsafe {
        libc::socket(libc::AF_UNIX, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0)
    };
    if raw < 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: The new descriptor has one owner until its eDMA close.
    let descriptor: OwnedFd = unsafe { FromRawFd::from_raw_fd(raw)? };
    let result = async {
        // SAFETY: Zero initializes the complete native socket address.
        let mut address: libc::sockaddr_un = unsafe { core::mem::zeroed() };
        address.sun_family = libc::AF_UNIX as libc::sa_family_t;
        let path = socket.as_bytes();
        if path.len() >= address.sun_path.len() {
            return Err(ErrorKind::InvalidInput.into());
        }
        for (slot, byte) in address.sun_path.iter_mut().zip(path) {
            *slot = *byte as libc::c_char;
        }
        // An abstract socket name starts with '@'.
        if path.first() == Some(&b'@') {
            address.sun_path[0] = 0;
        }
        let length =
            core::mem::offset_of!(libc::sockaddr_un, sun_path) + path.len();
        // SAFETY: The address remains live for the native socket bootstrap.
        if unsafe {
            libc::connect(
                raw,
                (&raw const address).cast(),
                length as libc::socklen_t,
            )
        } != 0
        {
            return Err(Error::last_os_error());
        }
        let message =
            alloc::format!("{}{process}", crate::consts::NOTIFY_MAIN_PROCESS);
        builtins::socket::send_exact(message.as_bytes(), descriptor.as_raw_fd())
            .await
            .map(|_| ())
    }
    .await;
    let closed = descriptor.close().await;
    result?;
    closed
}

// 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트 기능으로 컨트롤러를
// 무중단 배포하라."
// The service manager takes the operating system id of the successor: the
// child of this resident whose executable is the staged program. Every
// runtime thread spawns children, so each task lists its own. A procfs file
// reports a size of zero, so each children list reads to its first empty
// answer, and each executable link reads whole as /proc/self/exe does.
#[cfg(all(target_os = "linux", feature = "lifecycle"))]
pub(crate) async fn successor(program: &str) -> Result<u32> {
    let (tasks, children) = crate::consts::PROCESS_CHILDREN;
    let (processes, executable) = crate::consts::PROCESS_EXECUTABLE;
    for task in polylogy_probe::sysfs::list(tasks).await? {
        let Some(listed) = polylogy_probe::sysfs::proc_text(&alloc::format!(
            "{tasks}{}{children}",
            task.name
        ))
        .await
        else {
            continue;
        };
        for child in listed.split_ascii_whitespace() {
            let link = alloc::format!("{processes}{child}{executable}");
            let target = crate::platform::link(
                &wasm_direct_core::path::PathBuf::try_from(link.as_str())?,
            )
            .await;
            if target.is_ok_and(|target| target == program) {
                return child
                    .parse()
                    .map_err(|_| ErrorKind::InvalidData.into());
            }
        }
    }
    Err(ErrorKind::NotFound.into())
}

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
// 하는 것을 포함한다."
// The successor holds the handed tunnel namespace from its start. Each round
// reads the successor's descriptor links as /proc/self/exe reads whole, and
// the round ends at the first link naming the same namespace.
#[cfg(all(
    target_os = "linux",
    feature = "lifecycle",
    feature = "filesystem",
    feature = "vpn"
))]
pub(crate) async fn holds(program: &str, descriptor: &str) -> Result<()> {
    use wasm_direct_core::path::PathBuf;

    let namespace =
        crate::platform::link(&PathBuf::try_from(descriptor)?).await?;
    let (processes, descriptors) = crate::consts::PROCESS_DESCRIPTORS;
    for _ in 0..crate::consts::HOLD_ROUNDS {
        if let Ok(process) = successor(program).await {
            let directory = alloc::format!("{processes}{process}{descriptors}");
            for entry in polylogy_probe::sysfs::list(&directory)
                .await
                .unwrap_or_default()
            {
                let link = alloc::format!("{directory}{}", entry.name);
                let target =
                    crate::platform::link(&PathBuf::try_from(link.as_str())?)
                        .await;
                if target.is_ok_and(|target| target == namespace) {
                    return Ok(());
                }
            }
        }
        crate::time::sleep(core::time::Duration::from_millis(
            crate::consts::HOLD_INTERVAL_MILLISECONDS,
        ))
        .await?;
    }
    Err(ErrorKind::TimedOut.into())
}

// 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트 기능으로 컨트롤러를
// 무중단 배포하라."
// launchd follows the process it started, so the successor takes this
// resident's process in place and the job keeps it: a successor that fails
// starts the job again. The standard streams stay; every other descriptor
// of this resident closes at that exec.
#[cfg(all(target_os = "macos", feature = "lifecycle"))]
pub(crate) fn replace(
    program: &str,
    arguments: &[&str],
) -> wasm_direct_core::error::Error {
    use alloc::{ffi::CString, vec::Vec};
    use wasm_direct_core::error::{Error, ErrorKind};

    let Ok(program) = CString::new(program) else {
        return ErrorKind::InvalidInput.into();
    };
    let Ok(arguments) = arguments
        .iter()
        .map(|argument| CString::new(*argument))
        .collect::<core::result::Result<Vec<_>, _>>()
    else {
        return ErrorKind::InvalidInput.into();
    };
    let mut vector: Vec<*mut libc::c_char> =
        Vec::with_capacity(arguments.len() + 2);
    vector.push(program.as_ptr().cast_mut());
    vector.extend(
        arguments
            .iter()
            .map(|argument| argument.as_ptr().cast_mut()),
    );
    vector.push(core::ptr::null_mut());
    // SAFETY: Zero initializes the opaque spawn attribute and action
    // handles before their native initialization.
    let mut attributes: libc::posix_spawnattr_t =
        unsafe { core::mem::zeroed() };
    // SAFETY: As above.
    let mut actions: libc::posix_spawn_file_actions_t =
        unsafe { core::mem::zeroed() };
    // SAFETY: Every pointer names a live handle, string or vector of this
    // frame; a successful call replaces the process image and never returns.
    let code = unsafe {
        libc::posix_spawnattr_init(&raw mut attributes);
        libc::posix_spawnattr_setflags(
            &raw mut attributes,
            (libc::POSIX_SPAWN_SETEXEC | libc::POSIX_SPAWN_CLOEXEC_DEFAULT)
                as libc::c_short,
        );
        libc::posix_spawn_file_actions_init(&raw mut actions);
        for descriptor in
            [libc::STDIN_FILENO, libc::STDOUT_FILENO, libc::STDERR_FILENO]
        {
            libc::posix_spawn_file_actions_adddup2(
                &raw mut actions,
                descriptor,
                descriptor,
            );
        }
        let code = libc::posix_spawn(
            core::ptr::null_mut(),
            program.as_ptr(),
            &raw const actions,
            &raw const attributes,
            vector.as_ptr(),
            *libc::_NSGetEnviron(),
        );
        libc::posix_spawn_file_actions_destroy(&raw mut actions);
        libc::posix_spawnattr_destroy(&raw mut attributes);
        code
    };
    Error::from_raw_os_error(code)
}
