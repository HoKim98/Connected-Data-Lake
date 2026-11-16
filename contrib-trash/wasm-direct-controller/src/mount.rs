//! OS mount procedures run as core process operations, retaining long-lived
//! helpers.
mod consts;
#[cfg(target_os = "linux")]
pub(crate) mod linux;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::snapshot;

// 교시: "각 서브시스템은 반드시 cfg feature 로 gated 되어야 한다."
use crate::{
    Settings, driver,
    platform::{machine_id, native_path},
    tool::Job,
};
use alloc::{
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use serde::{Deserialize, Serialize};
use wasm_direct_console::{Resource, ResourceKind, model::Mount};
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    futures::TryStreamExt,
    path::PathBuf,
    result::Result,
};

#[cfg(any(feature = "filesystem", feature = "desktop"))]
#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Request {
    pub resource: String,
    // 교시: "파일시스템에서 마운트가능한 디렉토리 및 장치는 우측 탭에
    // '열기' 뿐만 아니라 '마운트' 버튼도 추가한다."
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub read_only: bool,
    // 교시: "모든 마운트 버튼은 현재 로컬 컨트롤러에 대한 마운트여야 한다."
    #[serde(default)]
    pub source: Option<Resource>,
    #[serde(default)]
    pub connections: Vec<wasm_direct_fs_websocket::host::Connection>,
}

// 교시: "Windows 에서는 D: 와 같이 드라이브로, Linux 에서는 gvfs 를
// 우선 사용하되 없으면 /run (root) 혹은 /run/user/<uid> (user) 등에서
// 적절한 하위 디렉토리 구성을 하여 마운트하라."
pub async fn locations() -> Result<Vec<String>> {
    cfg_select! {
        windows => windows::locations(),
        target_os = "linux" => Ok(vec![linux::directory().await?]),
        target_os = "macos" => Ok(vec!["/Volumes".to_string()]),
    }
}

pub async fn destination(resource: &Resource, path: &str) -> Result<String> {
    let locations = locations().await?;
    let base = locations.first().ok_or(ErrorKind::AlreadyExists)?;
    cfg_select! {
        windows => Ok(base.clone()),
        _ => {{
            // 교시: "이 UUID 는 마운트 시의 디렉토리명 등 충돌이 발생하지 않아야
            // 하는 모든 곳에 사용하되, 별칭이나 human-readable UI/UX 등 표현법과는
            // 구분하라."
            let uuid = cfg_select! {
                target_os = "linux" => if path.is_empty() {
                    resource.uuid.clone()
                } else {
                    wasm_direct_console::identity::hardware(
                        consts::DIRECTORY_IDENTITY,
                        &[&resource.uuid, path],
                    )
                },
                _ => resource.uuid.clone(),
            };
            Ok(format!("{base}/{uuid}"))
        }}
    }
}

#[cfg(any(feature = "filesystem", feature = "desktop"))]
pub struct Live {
    pub record: Mount,
    pub process: Option<u64>,
    pub control: String,
}

// 교시: "컨트롤러가 생성하는 파일은 단일 JSON 설정 파일과 작은 로그
// 파일밖에 없어야 한다."
// One directory per mount holds its driver stop control and diagnostic, and
// both leave with it when the driver releases the mount.
pub(crate) fn directory(settings: &Settings, id: &str) -> Result<PathBuf> {
    cfg_select! {
        windows => {
            let root = settings
                .environment
                .temporary
                .as_deref()
                .ok_or(ErrorKind::NotFound)?;
            Ok(PathBuf::try_from(root)?
                .join(&format!("{}{id}", consts::TEMPORARY_PREFIX)))
        }
        _ => {
            native_path(&settings.state.join(consts::MOUNTS_DIRECTORY).join(id))
        }
    }
}

pub fn check_target(target: &str) -> Result<()> {
    // 교시: "std crate 는 그 어떤 경우에도 절대 사용할 수 없다."
    if target.contains('\0')
        || target
            .split(|ch| ch == '/' || cfg_select! { windows => ch == '\\', _ => false })
            .any(|part| part == "..")
    {
        bail!(InvalidInput, "invalid mount target");
    }
    let absolute = cfg_select! {
        windows => {{
            let bytes = target.as_bytes();
            (bytes.len() >= consts::DRIVE_LENGTH
                && bytes[0].is_ascii_alphabetic()
                && bytes[1] == b':'
                && (bytes.len() == consts::DRIVE_LENGTH
                    || matches!(bytes[2], b'/' | b'\\')))
                || target.starts_with("\\\\")
                || target.starts_with("//")
        }}
        _ => target.starts_with('/'),
    };
    if !absolute {
        bail!(
            InvalidInput,
            "mount target requires an absolute path or drive letter"
        );
    }
    Ok(())
}

#[cfg(any(feature = "filesystem", feature = "desktop"))]
async fn prepare_target(target: &wasm_direct_core::path::Path) -> Result<()> {
    #[cfg(target_os = "linux")]
    linux::enter().await?;
    builtins::fs::mkdir(target, consts::DIRECTORY_PERMISSIONS, true).await?;
    let mut listing = builtins::fs_stream::listdir(target).await?;
    while let Some(entry) = listing.try_next().await? {
        let name = entry.name().map_err(|_| ErrorKind::InvalidData)?;
        if !matches!(name.to_bytes(), b"." | b"..") {
            bail!(AlreadyExists, "mount directory must be empty");
        }
    }
    Ok(())
}

// 교시: "\"Unsupported\" 예외 처리는 macOS 지원에 한해서 허용한다."
// macOS filesystem mounts run on the system-installed macFUSE MFMount
// framework at the locations the filesystem driver loads.
#[cfg(target_os = "macos")]
#[cfg(any(feature = "filesystem", feature = "desktop"))]
async fn macfuse() -> Result<bool> {
    for path in consts::MFMOUNT {
        match builtins::fs::statx(&PathBuf::try_from(path)?).await {
            Ok(_) => return Ok(true),
            Err(error) if *error.kind() == ErrorKind::NotFound => (),
            Err(error) => return Err(error),
        }
    }
    Ok(false)
}

#[cfg(any(feature = "filesystem", feature = "desktop"))]
pub async fn start(
    settings: &Settings,
    resource: &Resource,
    request: &Request,
    connection_file: &str,
) -> Result<Live> {
    start_with(settings, resource, request, Some(connection_file)).await
}

/// An internal read-only projection uses the ordinary mount lifecycle.
#[cfg(any(target_os = "linux", windows))]
#[cfg(any(feature = "filesystem", feature = "desktop"))]
pub(crate) async fn project(
    settings: &Settings,
    resource: &Resource,
    request: &Request,
    connection_file: Option<&str>,
) -> Result<Live> {
    if !request.read_only || resource.kind != ResourceKind::WasmDirectFs {
        bail!(PermissionDenied, "a desktop projection must be read only");
    }
    start_with(settings, resource, request, connection_file).await
}

#[cfg(any(feature = "filesystem", feature = "desktop"))]
async fn start_with(
    settings: &Settings,
    resource: &Resource,
    request: &Request,
    connection_file: Option<&str>,
) -> Result<Live> {
    if !resource.kind.mountable() {
        bail!(InvalidInput, "mount requires a filesystem resource");
    }
    check_target(&request.target)?;
    // 교시: "파일 마운트, VPN 등 일체는 컨트롤러 종료 시 자동으로 제거되도록
    // 하라."
    // A FUSE volume at a target outside the controller mounts lost its
    // driver; its connection and mount entry leave before the new mount
    // takes the target.
    #[cfg(target_os = "linux")]
    linux::release(&request.target).await?;
    if mounted(settings, &request.target).await? {
        bail!(AlreadyExists, "target already has an OS mount");
    }
    let target = PathBuf::try_from(request.target.as_str())?;
    if !(cfg!(windows) && request.target.len() == consts::DRIVE_LENGTH) {
        prepare_target(&target).await?;
    }
    let id = wasm_direct_console::identity::hardware(
        "mount",
        &[
            &machine_id().await,
            &resource.uuid,
            &request.path,
            &request.target,
        ],
    );
    let cache = directory(settings, &id)?;
    let control = cache.join(consts::STOP_FILE).to_string();
    let control_path = PathBuf::try_from(control.as_str())?;
    // 교시: "마운트 드라이버는 NVMe-over-WebSocket, FS-over-WebSocket 만
    // 허용하고, 예외는 없다." Native mount callbacks submit every file
    // operation to the existing FS-over-WebSocket queues, including a
    // filesystem on this same host.
    let connection_file = connection_file.ok_or(ErrorKind::InvalidInput)?;
    let block = request
        .connections
        .first()
        .is_some_and(|connection| connection.namespace.is_some());
    if cfg!(windows)
        && !block
        && settings
            .config
            .drivers
            .iter()
            .any(|d| driver::matches(d, "winfsp"))
    {
        driver::ensure(settings, "winfsp").await?;
    }
    if cfg!(target_os = "macos")
        && settings
            .config
            .drivers
            .iter()
            .any(|d| driver::matches(d, "macfuse"))
    {
        driver::ensure(settings, "macfuse").await?;
    }
    // 교시: "\"Unsupported\" 예외 처리는 macOS 지원에 한해서 허용한다."
    // The macOS NVMe mount frontend and a host without MFMount answer the
    // mount support state before a driver starts.
    cfg_select! {
        target_os = "macos" => {
            if block || !macfuse().await? {
                bail!(Unsupported, "macOS mounts run on macFUSE MFMount");
            }
        }
        _ => {}
    }
    // 교시: "컨트롤러가 생성하는 파일은 단일 JSON 설정 파일과 작은 로그
    // 파일밖에 없어야 한다."
    // The mount cache exists from the supported mount onward, and a failed
    // mount removes it on every OS.
    builtins::fs::mkdir(&cache, consts::CACHE_PERMISSIONS, true).await?;
    match builtins::fs::unlink(&control_path).await {
        Ok(()) => (),
        Err(error) if *error.kind() == ErrorKind::NotFound => (),
        Err(error) => return Err(error),
    }
    if cfg!(windows) && block {
        driver::ensure(settings, "winspd").await?;
    }
    let program = driver::program(
        settings,
        if block {
            "wasm-direct-nvme-driver"
        } else {
            "wasm-direct-fs-driver"
        },
    )
    .await?;
    let mut args = vec![
        format!("--root={}", cache.to_string()),
        format!("--mountpoint={}", request.target),
        format!("--control={control}"),
        format!("--remote-config={connection_file}"),
    ];
    if request.read_only {
        args.push("--read-only".to_string());
    }
    // 교시: "컨트롤러 파생을 포함해 모든 컨트롤러 생애주기에서 로그
    // 파일은 하나 뿐이다."
    cfg_select! {
        target_os = "linux" => {
            if block {
                args.push(format!("--controller={}", settings.listen));
            }
        }
        // 교시: "파일 마운트, VPN 등 일체는 컨트롤러 종료 시 자동으로
        // 제거되도록 하라."
        windows => {
            args.push(format!("--owner={}", unsafe {
                windows_sys::Win32::System::Threading::GetCurrentProcessId()
            }));
        }
        _ => {}
    }
    let argv: Vec<_> = args.iter().map(String::as_str).collect();
    // WinFsp creates its own directory junction. Its mountpoint must be
    // absent; rmdir accepts only the empty directory checked above and
    // refuses any files arriving between the check and this operation.
    let junction =
        cfg!(windows) && !block && request.target.len() != consts::DRIVE_LENGTH;
    if junction {
        builtins::fs::rmdir(&target).await?;
    }
    // 교시: "모든 기능이 정상 작동하고, 모두 즉각 반응하고"
    // 교시: "마운트를 했더니 터미널 창이 켜지는 형편없는 일이 없도록 하라."
    // Native mount drivers have a Windows GUI subsystem. Their core process
    // handle does not bind the volume to a parent-monitored tool helper.
    // 교시: "탐색기에서 꺼내기 작동 되지도 않네?"
    // 교시: "컨트롤러가 생성하는 파일은 단일 JSON 설정 파일과 작은 로그
    // 파일밖에 없어야 한다."
    // The process owner retains stderr in memory and publishes failures to
    // the controller's existing lifecycle log when the driver exits.
    // 교시: "오류 등 중요 진단 정보만 포함해야 한다."
    // A named capture gives the driver's exit code and stderr to that log
    // when the driver ends before its volume appears.
    let capture = cfg_select! {
        windows => consts::DRIVER_CAPTURE,
        _ => "",
    };
    let process = settings
        .processes
        .spawn(&program, &argv, &settings.state, capture, capture)
        .await;
    let process = match process {
        Ok(process) => process,
        Err(error) => {
            let _ = crate::files::remove_tree(cache.clone()).await;
            if junction {
                let _ = builtins::fs::mkdir(
                    &target,
                    consts::DIRECTORY_PERMISSIONS,
                    true,
                )
                .await;
            }
            return Err(error);
        }
    };
    let answer = async {
        for _ in 0..consts::APPEARANCE_POLLS {
            if mounted(settings, &request.target).await? {
                // 교시: "Linux 에서는 gvfs 를 우선 사용하되 없으면 /run
                // (root) 혹은 /run/user/<uid> (user) 등에서 적절한 하위
                // 디렉토리 구성을 하여 마운트하라."
                #[cfg(target_os = "linux")]
                if !block {
                    linux::desktop(resource, &request.path, &request.target)
                        .await?;
                }
                return Ok(());
            }
            let exit = settings.processes.status(process).await?;
            if exit != consts::RUNNING {
                // 교시: "Unsupported, Other 같은 코드는 STATUS.md 에서 각각
                // 부재/구현중 상태가 아니라면 사용할 수 없다."
                bail!(
                    BrokenPipe,
                    "filesystem driver exited before mounting: {exit}"
                );
            }
            crate::time::delay(consts::INTERVAL).await?;
        }
        bail!(TimedOut, "filesystem did not appear in the OS mount table")
    }
    .await;
    if let Err(error) = answer {
        let _ = settings.processes.terminate(process).await;
        let _ = settings.processes.release(process).await;
        let _ = crate::files::remove_tree(cache).await;
        if junction {
            let _ = builtins::fs::mkdir(
                &target,
                consts::DIRECTORY_PERMISSIONS,
                true,
            )
            .await;
        }
        return Err(error);
    }
    Ok(Live {
        record: Mount {
            id,
            resource: resource.id.clone(),
            path: request.path.clone(),
            target: request.target.clone(),
            machine: machine_id().await,
            read_only: request.read_only,
            block,
            state: consts::MOUNTED.to_string(),
            error: None,
        },
        process: Some(process),
        control,
    })
}

pub async fn mounted(settings: &Settings, target: &str) -> Result<bool> {
    cfg_select! {
        windows => {
            // 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱
            // 환경에서는 트레이 아이콘을 가져야 한다."
            let _ = settings;
            windows::snapshot(target)
        }
        target_os = "macos" => {
            let _ = settings;
            let path = alloc::ffi::CString::new(target)?;
            let mut info = core::mem::MaybeUninit::<libc::statfs>::uninit();
            // statfs reports the canonical mounted-on path, without localized
            // diskutil output or parsing escaped mount(8) text.
            if unsafe { libc::statfs(path.as_ptr(), info.as_mut_ptr()) } != 0 {
                return Ok(false);
            }
            let info = unsafe { info.assume_init() };
            let mounted =
                unsafe { core::ffi::CStr::from_ptr(info.f_mntonname.as_ptr()) };
            let path = crate::platform::path::within(
                &PathBuf::try_from(target)?,
                "",
                false,
            )
            .await;
            Ok(path
                .ok()
                .is_some_and(|path| path.target.as_bytes() == mounted.to_bytes()))
        }
        target_os = "linux" => {
            let _ = settings;
            linux::mounted(target).await
        }
    }
}

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
// 끊기지 않게 하는 것을 포함한다."
// An adopted volume serves while its target answers. A FUSE target whose
// driver ended answers NotConnected, so a new driver takes its place.
#[cfg(any(feature = "filesystem", feature = "desktop"))]
pub async fn serving(target: &str) -> Result<bool> {
    cfg_select! {
        target_os = "linux" => {
            match builtins::fs::statx(&PathBuf::try_from(target)?).await {
                Ok(_) => Ok(true),
                Err(error) if *error.kind() == ErrorKind::NotConnected => {
                    Ok(false)
                }
                Err(error) => Err(error),
            }
        }
        _ => {
            let _ = target;
            Ok(true)
        }
    }
}

#[cfg(any(feature = "filesystem", feature = "desktop"))]
pub async fn stop(
    settings: &Settings,
    live: &mut Live,
    kind: &ResourceKind,
) -> Result<()> {
    let target = &live.record.target.clone();
    // 교시: "마운트 드라이버는 NVMe-over-WebSocket, FS-over-WebSocket 만
    // 허용하고, 예외는 없다."
    let _ = kind;
    let job: Option<Job> = cfg_select! {
        target_os = "linux" => if live.record.block {
            wasm_direct_console::io::write(&live.control, consts::STOP).await?;
            None
        } else {
            // The driver ends on STOP, so every waiting FUSE request
            // receives its answer before the mount leaves the table.
            wasm_direct_console::io::write(&live.control, consts::STOP).await?;
            settings
                .tools()
                .probe(crate::tool::Probe::Unmount(target.clone()))
                .await?;
            None
        },
        windows => {{
            wasm_direct_console::io::write(&live.control, consts::STOP).await?;
            None
        }}
        target_os = "macos" => if live.record.block {
            wasm_direct_console::io::write(&live.control, consts::STOP).await?;
            None
        } else {
            Some(Job::new("diskutil", &["unmount", target]))
        },
        _ => if live.record.block {
            wasm_direct_console::io::write(&live.control, consts::STOP).await?;
            None
        } else {
            None
        },
    };
    if let Some(job) = job {
        let exit = settings.tools().run(job, consts::UNMOUNT_TIMEOUT).await;
        if !exit.ok() {
            bail!(Other, "unmount helper: {}", exit.reason());
        }
    }
    for _ in 0..consts::POLLS {
        if !mounted(settings, target).await? {
            // 교시: "마운트 해제 등 관리는 모두 이 대시보드에서 할 수
            // 있어야 한다." A removed volume can precede its worker's exit.
            // Retain the process handle until the worker has finished.
            if let Some(process) = live.process {
                if settings.processes.status(process).await? == consts::RUNNING
                {
                    crate::time::delay(consts::INTERVAL).await?;
                    continue;
                }
                release(settings, live, process).await?;
            } else if !released(settings, live).await? {
                crate::time::delay(consts::INTERVAL).await?;
                continue;
            }
            if cfg!(windows) && target.len() != consts::DRIVE_LENGTH {
                builtins::fs::mkdir(
                    &PathBuf::try_from(target.as_str())?,
                    consts::DIRECTORY_PERMISSIONS,
                    true,
                )
                .await?;
            }
            live.record.state = consts::UNMOUNTED.to_string();
            live.record.error = None;
            return Ok(());
        }
        crate::time::delay(consts::INTERVAL).await?;
    }
    bail!(TimedOut, "mount removal has not finished")
}

// 교시: "탐색기에서 꺼내기 작동 되지도 않네?"
// 교시: "파일 마운트, VPN 등 일체는 컨트롤러 종료 시 자동으로 제거되도록
// 하라."
// The exited driver's handle and stop file end with its mount.
#[cfg(any(feature = "filesystem", feature = "desktop"))]
pub async fn release(
    settings: &Settings,
    live: &mut Live,
    process: u64,
) -> Result<()> {
    let released = settings.processes.release(process).await;
    live.process = None;
    let removed =
        crate::files::remove_tree(directory(settings, &live.record.id)?).await;
    released?;
    match removed {
        Err(error) if *error.kind() == ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
// 하는 것을 포함한다."
// 교시: "컨트롤러가 생성하는 파일은 단일 JSON 설정 파일과 작은 로그
// 파일밖에 없어야 한다."
// An adopted driver started under the previous resident. Its cache leaves
// once that exited driver releases it.
#[cfg(any(feature = "filesystem", feature = "desktop"))]
pub async fn released(settings: &Settings, live: &Live) -> Result<bool> {
    match crate::files::remove_tree(directory(settings, &live.record.id)?).await
    {
        Ok(()) => Ok(true),
        Err(error) if *error.kind() == ErrorKind::NotFound => Ok(true),
        Err(_) => Ok(false),
    }
}

// 교시: "모든 wasm-direct-fs 는 콘솔에서든 탐색기에서든 명령어로든
// 언마운트가능한 상태로 하라."
#[cfg(windows)]
pub async fn stop_volume(settings: &Settings, target: &str) -> Result<()> {
    check_target(target)?;
    let program = driver::program(settings, "wasm-direct-fs-driver").await?;
    let result = settings
        .tools()
        .run(
            Job::new(&program, &["--unmount", target]),
            consts::UNMOUNT_TIMEOUT,
        )
        .await;
    if !result.ok() {
        bail!(InvalidData, "volume removal: {}", result.reason());
    }
    for _ in 0..consts::POLLS {
        if !mounted(settings, target).await? {
            return Ok(());
        }
        crate::time::delay(consts::INTERVAL).await?;
    }
    bail!(TimedOut, "volume removal has not finished")
}
