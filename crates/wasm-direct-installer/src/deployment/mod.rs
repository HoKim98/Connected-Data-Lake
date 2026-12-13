//! The deployment of an MSIX package through the package manager of Windows
//! with packages without a signature allowed, its end awaited on one eDMA
//! pipe read.

mod consts;

use alloc::{boxed::Box, format, string::String, vec, vec::Vec};
use core::{
    ffi::c_void,
    net::{SocketAddr, SocketAddrV4},
    ptr, slice,
};

use serde::Deserialize;
use wasm_direct_core::{
    builtins::{self, pipe, process},
    digest::{SHA256, digest},
    error::{ErrorKind, bail, error},
    fd::AsRawFd,
    fs::{self, DIR_MODE, File, FileOptions},
    futures::TryStreamExt,
    path::{Path, PathBuf},
    pipe::TypedPipe2,
    primitive::{Primitive, ShortPrimitive, U64Primitive},
    result::Result,
    serde::BytesDeserialize,
    tracing::warn,
};
use wasm_direct_dns::resolver::Resolver;
use wasm_direct_http::wire::{HttpRequest, ResponseDecoder};
use wasm_direct_tls::{response::Response, trust::Trust};

use crate::{
    driver::Driver,
    os::windows::{
        AddPackageOptions, AsyncOperation, Completion, DeploymentResult,
        DeploymentResult2, ERROR_INSUFFICIENT_BUFFER, GetModuleFileNameW,
        GetPackagesByPackageFamily, Guid, MOVEFILE_DELAY_UNTIL_REBOOT,
        MoveFileExW, PackageManager, PackageManager2, REMOVE_FOR_ALL_USERS,
        RoActivateInstance, RoGetActivationFactory, RoInitialize, Unknown,
        UriFactory, WindowsCreateString, WindowsDeleteString,
        WindowsGetStringRawBuffer, package_directory, program_files,
        system_directory, windows_home,
    },
    package::Package,
};

use self::consts::{
    APPLICATION, APPS, BODY, CLOSED, COMPLETED, COMPLETION_IDS, CONTROLLER,
    CREATE, DEFINITION, DELETE, DOWNLOADS, ENDING, EXPLORER, EXTENSION, FILTER,
    FORMAT, FORMAT_KEPT, GET, GRANT, HOME, HOST, HTTPS, ICACLS, INSTALLATION,
    KEPT, KEPT_DOWNLOAD, KEPT_PROGRAM, KEPT_REMOVED, KEPT_TASK, KIND, LOCATION,
    MANAGER, MANAGER_ID, MANIFEST, MULTITHREADED, OK, OPTIONS, OPTIONS_ID,
    OWNER, PLATFORM, PORT, PROGRAM, REMOVAL_ID, RESULT_ID, RIGHTS, SCHEME,
    SCHTASKS, START, STEP_DEPLOY, STEP_DRIVERS, STEP_HOME, STEP_KEEP,
    STEP_PAYLOAD, STEP_ROW, STEP_START, STEP_UNLINK, TASKKILL, TASKS,
    TEMPORARY_REDIRECT, URI, URI_ID,
};

/// One row of the manifest of the releases at `get.mobilex.kr`: the kind,
/// the platform, the architecture and the format of its file, the SHA-256
/// of its bytes in lowercase hex and the URL of those bytes, each one empty
/// where the row leaves it out, so a row of another kind or of a later field
/// keeps the read of the whole manifest.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Row {
    arch: String,
    format: String,
    kind: String,
    platform: String,
    sha256: String,
    url: String,
}

/// One string of the Windows Runtime, ended on drop.
struct Text(*mut c_void);

impl Text {
    /// The string of the Windows Runtime holding `text`.
    fn new(text: &str) -> Result<Self> {
        let units: Vec<u16> = text.encode_utf16().collect();
        let Some(length) = units.len().try_to_u32() else {
            bail!(InvalidInput, "a text of {} units", units.len());
        };
        let mut string = ptr::null_mut();
        answer(unsafe {
            WindowsCreateString(units.as_ptr(), length, &mut string)
        })?;
        Ok(Self(string))
    }
}

impl Drop for Text {
    fn drop(&mut self) {
        unsafe { WindowsDeleteString(self.0) };
    }
}

/// The table of the interface `this` of an object of the Windows Runtime.
///
/// # Safety
///
/// `this` points at an interface whose table opens with the layout `T`.
unsafe fn table<'a, T>(this: *mut c_void) -> &'a T {
    unsafe { &**this.cast::<*const T>() }
}

/// Counts the holder `this` of an object of the Windows Runtime less.
fn release(this: *mut c_void) {
    if !this.is_null() {
        let unknown: &Unknown = unsafe { table(this) };
        unsafe { (unknown.release)(this) };
    }
}

/// Answers the fault of the call of the Windows Runtime that answered
/// `hresult`.
fn answer(hresult: i32) -> Result<()> {
    if hresult < 0 {
        bail!(Other, "the Windows Runtime answers {hresult:#010x}");
    }
    Ok(())
}

/// The interface `id` of a new object of the Windows Runtime class `class`.
fn activate(class: &str, id: &Guid) -> Result<*mut c_void> {
    let class = Text::new(class)?;
    let mut instance = ptr::null_mut();
    answer(unsafe { RoActivateInstance(class.0, &mut instance) })?;
    let unknown: &Unknown = unsafe { table(instance) };
    let mut object = ptr::null_mut();
    let found = unsafe { (unknown.query_interface)(instance, id, &mut object) };
    release(instance);
    answer(found)?;
    Ok(object)
}

// 교시: "Windows 설치의 경우, Winget 으로 패키징하라. 서명은 추후 교시할
// 때까지 사용하지 않는다. Winget 은 Microsoft 공식 MSIX 설치/삭제 절차를
// 따르는 것을 원칙으로 한다. 즉, 설치 프로그램은 .msix 프로그램이다. 로컬엔
// 서명 없는 Winget 패키지를 강제로 설치해 로컬엔 반드시 컨트롤러가 설치되어야
// 한다."
/// The package manager of Windows with the options of a package without a
/// signature, each held as one interface of the Windows Runtime.
pub struct Deployment {
    factory: *mut c_void,
    manager: *mut c_void,
    options: *mut c_void,
}

impl Deployment {
    /// Enters the Windows Runtime and opens the package manager, the URI
    /// factory and the options that allow a package without a signature and
    /// register it once the running processes of the package end.
    pub fn open() -> Result<Self> {
        answer(unsafe { RoInitialize(MULTITHREADED) })?;
        let mut deployment = Self {
            factory: ptr::null_mut(),
            manager: ptr::null_mut(),
            options: ptr::null_mut(),
        };
        let class = Text::new(URI)?;
        answer(unsafe {
            RoGetActivationFactory(class.0, &URI_ID, &mut deployment.factory)
        })?;
        deployment.manager = activate(MANAGER, &MANAGER_ID)?;
        deployment.options = activate(OPTIONS, &OPTIONS_ID)?;
        let options: &AddPackageOptions = unsafe { table(deployment.options) };
        answer(unsafe {
            (options.set_allow_unsigned)(deployment.options, true)
        })?;
        // 교시: "컨트롤러가 죽어있는 등 무중단 배포가 불가능한 경우에만 수동
        // 업데이트를 허가한다." A package that the processes of a running
        // controller hold registers once they end, and the deployment answers
        // it registered all the same (DataPond-VM, the 390 resident running),
        // so the install command ends them ahead of its deployment. The
        // package manager still counts the application running with zero
        // processes of the controller left (DataPond-VM, release 401), so
        // the deployment ends what it counts of the package it updates, and
        // the deferred registration stands beside it.
        answer(unsafe {
            (options.set_force_target_shutdown)(deployment.options, true)
        })?;
        answer(unsafe {
            (options.set_defer_registration)(deployment.options, true)
        })?;
        Ok(deployment)
    }

    /// Deploys the package file at the full path `path` and answers whether
    /// the package stands registered once the package manager ends the
    /// deployment, the end awaited on one eDMA read of a pipe that the
    /// delegate of the operation writes; a package that running processes
    /// hold registers once they end.
    pub async fn add(&self, path: &Path) -> Result<bool> {
        // Locate
        let path = path.replace('\\', "/");
        let mut location = String::from(SCHEME);
        location.push_str(&path);
        let location = Text::new(&location)?;
        let factory: &UriFactory = unsafe { table(self.factory) };
        let mut uri = ptr::null_mut();
        answer(unsafe {
            (factory.create_uri)(self.factory, location.0, &mut uri)
        })?;

        // Deploy
        let manager: &PackageManager = unsafe { table(self.manager) };
        let mut operation = ptr::null_mut();
        let started = answer(unsafe {
            (manager.add_package_by_uri_async)(
                self.manager,
                uri,
                self.options,
                &mut operation,
            )
        });
        release(uri);
        started?;

        // Await
        let ended = Self::end(operation).await;
        let functions: &AsyncOperation = unsafe { table(operation) };
        let mut result = ptr::null_mut();
        let answered =
            unsafe { (functions.get_results)(operation, &mut result) };
        release(operation);
        let status = ended?;

        // Answer
        if result.is_null() {
            bail!(
                Other,
                "the deployment of {path} ends in status {status}: {answered:#010x}"
            );
        }
        let functions: &DeploymentResult = unsafe { table(result) };
        let mut code = 0;
        let mut text = Text(ptr::null_mut());
        unsafe { (functions.extended_error_code)(result, &mut code) };
        unsafe { (functions.error_text)(result, &mut text.0) };
        let unknown: &Unknown = unsafe { table(result) };
        let mut second = ptr::null_mut();
        let found = unsafe {
            (unknown.query_interface)(result, &RESULT_ID, &mut second)
        };
        release(result);
        answer(found)?;
        let functions: &DeploymentResult2 = unsafe { table(second) };
        let mut registered = false;
        unsafe { (functions.is_registered)(second, &mut registered) };
        release(second);
        if status == COMPLETED && code >= 0 {
            return Ok(registered);
        }
        let mut length = 0;
        let units = unsafe { WindowsGetStringRawBuffer(text.0, &mut length) };
        let units = unsafe { slice::from_raw_parts(units, length.to_usize()) };
        let text = String::from_utf16_lossy(units);
        bail!(
            Other,
            "the deployment of {path} ends in {code:#010x}: {text}"
        );
    }

    /// Deploys the package the running program carries behind itself: its
    /// payload written beside the program, deployed once it carries the
    /// SHA-256 of its row of the manifest of the releases, then unlinked, a
    /// payload cut short by a fault of its write included,
    /// the drivers it carries installed from the program directory and the
    /// directory of the settings
    /// and log files of the controller made for `user`, the program kept with
    /// its task through `keep`; the processes of the
    /// running controllers of the account `user` end ahead of the one
    /// deployment, since the package manager answers a registration it defers
    /// as registered and a deployment 0.4 s after their end still counts them
    /// running (DataPond-VM, release 400), and the registered package then
    /// starts its application; a registration the package manager defers
    /// lands as this program ends, and the package manager starts the
    /// application it shut down, so the install answers `Ok` there too. Each
    /// stage names itself in `step` ahead of its work, so the log of a fault
    /// names the stage it came from.
    pub async fn install(
        &self,
        user: &str,
        step: &mut &'static str,
    ) -> Result<()> {
        *step = STEP_PAYLOAD;
        let program = Self::program()?;
        let package = Package::open(&program).await?;
        let Some(directory) = program.parent() else {
            bail!(InvalidFilename, "a program without a directory");
        };
        let name = format!("{}{EXTENSION}", package.full_name());
        let path = PathBuf::try_new(directory)?.join(&name);
        *step = STEP_ROW;
        let row = Self::row(FORMAT, &package).await?;
        // 교시: "로컬엔 서명 없는 Winget 패키지를 강제로 설치해 로컬엔 반드시
        // 컨트롤러가 설치되어야 한다."
        *step = STEP_DEPLOY;
        let options: &AddPackageOptions = unsafe { table(self.options) };
        answer(unsafe {
            (options.set_force_update_from_any_version)(self.options, true)
        })?;
        let added = match package.write(&path).await {
            Ok(_) => self.deploy(&path, &row.sha256, user).await,
            Err(error) => Err(error),
        };
        let unlinked = builtins::fs::unlink(&path).await;
        let registered = added?;
        *step = STEP_UNLINK;
        unlinked?;
        *step = STEP_DRIVERS;
        Driver::open(package.full_name())?
            .install(directory)
            .await?;
        *step = STEP_HOME;
        Self::home(user).await?;
        *step = STEP_KEEP;
        Self::keep(&program, user).await?;
        *step = STEP_START;
        // 교시: "로컬엔 서명 없는 Winget 패키지를 강제로 설치해 로컬엔 반드시
        // 컨트롤러가 설치되어야 한다." The WinGet installs of releases 513 and
        // 514 in DataPond-VM: each registration stood deferred through 30
        // asks over 30 s, landed as the installer ended, and the controller
        // of the package ran within that second.
        if !registered {
            return Ok(());
        }
        Self::start(package.full_name()).await
    }

    // 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트 기능으로 컨트롤러를
    // 무중단 배포하라."
    /// Deploys the package of the row the manifest of the releases names for
    /// the machine, run as the kept installer by the task `TASK` that the
    /// update owner of a controller run from its temporary directory starts:
    /// the package downloaded into the directory of the program, deployed
    /// once it carries the SHA-256 of its row, then unlinked, a package cut
    /// short by a fault of its download included, its application started,
    /// which hands the stop to the controller that started the task, the
    /// GStreamer runtime of the package read once (`Driver::warm`, whose
    /// fault writes one warning line), its
    /// installer kept through `renew` whatever the start answers, then the
    /// earlier releases of its family removed through `clear`;
    /// a package that another process still holds answers `ResourceBusy`.
    pub async fn update(&self, user: &str) -> Result<()> {
        let program = Self::program()?;
        let package = Package::open(&program).await?;
        let Some(directory) = program.parent() else {
            bail!(InvalidFilename, "a program without a directory");
        };
        let name = format!("{}{EXTENSION}", package.full_name());
        let path = PathBuf::try_new(directory)?.join(&name);
        // The row of a release rolled back names an older version than the
        // one deployed (windows-arm64 at 2026-12-09T17:41:59Z: 626 over 628
        // ended in 0x80073D06 and left the machine without a controller),
        // so the update deploys from any version as the install does.
        let options: &AddPackageOptions = unsafe { table(self.options) };
        answer(unsafe {
            (options.set_force_update_from_any_version)(self.options, true)
        })?;
        // 교시: "결함은 늘 우리 코드 탓" The task of DataPond-VM ended in 1 at
        // 2026-12-11 08:31 KST with no deployment of the package: the
        // releases rolled out 642 from 08:30:48 to 08:31:51 KST, the pod of
        // 641 and the one of 642 answering side by side, and the row and
        // the package each took one read of the front, so a row of one pod
        // met a package the other pod lacked. The row and the package are
        // read again together, up to `DOWNLOADS` times.
        let mut tries = DOWNLOADS;
        let read = loop {
            let read = async {
                let row = Self::row(FORMAT, &package).await?;
                Self::download(&row, &path).await?;
                Result::Ok(row)
            };
            match read.await {
                Ok(row) => break Ok(row),
                Err(error) if tries <= 1 => break Err(error),
                Err(error) => {
                    warn!(
                        "failed to read the package: {error}; it reads again"
                    );
                    tries -= 1;
                }
            }
        };
        let added = match read {
            Ok(row) => self.deploy(&path, &row.sha256, user).await,
            Err(error) => Err(error),
        };
        let unlinked = builtins::fs::unlink(&path).await;
        let registered = added?;
        unlinked?;
        // The application starts at once after the deployment, ahead of the
        // renewal (DataPond-VM at release 519: the renewal ahead of it held
        // the start 21 s), and the installer of the deployed release stands
        // kept whatever the start answers, so the next update runs it
        // (DataPond-ARM kept the installer of 11-26 through every later
        // update, each of which answered `ResourceBusy` ahead of `renew`).
        let started = if registered {
            let started = Self::start(package.full_name()).await;
            if started.is_ok() {
                let driver = Driver::open(package.full_name());
                let warmed = match driver {
                    Ok(driver) => match driver.rules().await {
                        Ok(()) => driver.warm().await,
                        Err(error) => Err(error),
                    },
                    Err(error) => Err(error),
                };
                if let Err(error) = warmed {
                    warn!("failed to read the runtime of the package: {error}");
                }
            }
            started
        } else {
            Err(error!(
                ResourceBusy,
                "a process past the controller holds the package"
            ))
        };
        Self::renew(&package).await?;
        started?;
        self.clear(package.full_name()).await
    }

    // 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트 기능으로 컨트롤러를
    // 무중단 배포하라." The task runs the installer its last install kept
    // (DataPond-VM: the installer of 17:25Z at the updates to 448 up to 451,
    // which holds no `clear`), so each update keeps the installer of the
    // release it deploys.
    /// Puts the installer of the row of `FORMAT_KEPT` at `KEPT_PROGRAM` once
    /// its bytes, read whole through one eDMA work, carry the SHA-256 of its
    /// row: the download lands at `KEPT_DOWNLOAD`, the running image moves
    /// aside to `KEPT_REMOVED`, the download takes its name, and Windows ends
    /// `KEPT_REMOVED` at its next start; an installer of another SHA-256
    /// answers `InvalidData` and leaves the kept one in place.
    async fn renew(package: &Package) -> Result<()> {
        let row = Self::row(FORMAT_KEPT, package).await?;
        let directory = Self::kept_directory()?;
        let download = directory.join(KEPT_DOWNLOAD);
        Self::download(&row, &download).await?;
        if Self::hex(&fs::read(&download).await?) != row.sha256 {
            builtins::fs::unlink(&download).await?;
            bail!(InvalidData, "an installer of another SHA-256 than its row");
        }
        let kept = directory.join(KEPT_PROGRAM);
        let removed = directory.join(KEPT_REMOVED);
        builtins::fs::rename(&kept, &removed).await?;
        builtins::fs::rename(&download, &kept).await?;
        Self::remove_at_reboot(&removed)
    }

    fn kept_directory() -> Result<PathBuf> {
        Ok(program_files()?.join(INSTALLATION).join(KEPT))
    }

    fn remove_at_reboot(path: &Path) -> Result<()> {
        let path = path.replace('/', "\\");
        let units: Vec<u16> = path.encode_utf16().chain([0]).collect();
        // SAFETY: The source is NUL-terminated and the null destination
        // requests removal.
        if unsafe {
            MoveFileExW(
                units.as_ptr(),
                ptr::null(),
                MOVEFILE_DELAY_UNTIL_REBOOT,
            )
        } == 0
        {
            bail!(PermissionDenied, "the end of {path} at the next start");
        }
        Ok(())
    }

    // 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트 기능으로 컨트롤러를
    // 무중단 배포하라." The package manager deploys a package without a
    // signature that holds Executable activations for an elevated caller
    // alone (DataPond-ARM, release 445, events 796 and 401), so the
    // installer, elevated at its install, leaves the deployment of each
    // later release to a task of that same run level.
    /// Keeps a copy of the program `program` at `KEPT_PROGRAM`, in a
    /// directory under Program Files that the account `user` reads and never
    /// writes, and registers each hidden task of `TASKS` of `user` at its
    /// highest run level, whose action runs that copy with the switch of the
    /// task, through `schtasks`.
    async fn keep(program: &PathBuf, user: &str) -> Result<()> {
        let directory = Self::kept_directory()?;
        builtins::fs::mkdir(&directory, DIR_MODE, true).await?;
        let kept = directory.join(KEPT_PROGRAM);
        Self::write(&kept, &fs::read(program).await?).await?;
        let [head, principal, command, arguments, silent, end] = DEFINITION;
        let copy = kept
            .replace('/', "\\")
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;");
        let path = directory.join(KEPT_TASK);
        let [create, force, name, xml] = CREATE;
        let file = path.replace('/', "\\");
        for (task, switch, triggers) in TASKS {
            let text = [
                head, triggers, principal, user, command, &copy, arguments,
                switch, silent, user, end,
            ];
            let text = text.concat();
            let definition = text.encode_utf16().flat_map(u16::to_le_bytes);
            let definition: Vec<u8> = definition.collect();
            Self::write(&path, &definition).await?;
            let registered =
                Self::schtasks(&[create, force, name, task, xml, &file]).await;
            builtins::fs::unlink(&path).await?;
            registered?;
        }
        Ok(())
    }

    // 교시: "Winget 은 Microsoft 공식 MSIX 설치/삭제 절차를 따르는 것을
    // 원칙으로 한다." Windows removes the package through its own procedure,
    // which runs no program of the package, so the task `REMOVAL` of the
    // installer follows each removal of a package of the machine.
    /// Ends the tasks of `TASKS` and the kept installer once the package of
    /// Data Pond leaves the account of the process, run as the kept installer
    /// by the task `REMOVAL`: while the family of the package it carries
    /// stands registered for that account, it ends at once. Its own running
    /// image moves aside to `KEPT_REMOVED`, which Windows ends at its next
    /// start before `KEPT`, so a program a reinstall keeps meanwhile stays.
    pub async fn removed(&self) -> Result<()> {
        let program = Self::program()?;
        let package = Package::open(&program).await?;
        let full_name = package.full_name();
        let (Some((identity, _)), Some((_, publisher))) =
            (full_name.split_once('_'), full_name.rsplit_once('_'))
        else {
            bail!(InvalidData, "a package named {full_name}");
        };
        let family = format!("{identity}_{publisher}\0");
        let family: Vec<u16> = family.encode_utf16().collect();
        let (mut count, mut length) = (0, 0);
        let status = unsafe {
            GetPackagesByPackageFamily(
                family.as_ptr(),
                &mut count,
                ptr::null_mut(),
                &mut length,
                ptr::null_mut(),
            )
        };
        if status != 0 && status != ERROR_INSUFFICIENT_BUFFER {
            bail!(Other, "the packages of {identity} answer {status}");
        }
        if count > 0 {
            return Ok(());
        }
        let [delete, force, name] = DELETE;
        for (task, _, _) in TASKS {
            Self::schtasks(&[delete, force, name, task]).await?;
        }
        let directory = Self::kept_directory()?;
        let kept = directory.join(KEPT_PROGRAM);
        let removed = directory.join(KEPT_REMOVED);
        builtins::fs::rename(&kept, &removed).await?;
        Self::remove_at_reboot(&removed)?;
        Self::remove_at_reboot(&directory)
    }

    // 교시: "Winget 은 Microsoft 공식 MSIX 설치/삭제 절차를 따르는 것을
    // 원칙으로 한다." Windows keeps the files of each earlier release in
    // the package store once a later one registers (DataPond-VM: 390, 444 and
    // 448 beside 449), so the update removes them through the package manager.
    /// Removes for every account each release of the family of `full_name`
    /// that Windows keeps beside the current package and checks against the
    /// account of the process.
    async fn clear(&self, full_name: &str) -> Result<()> {
        let (Some((identity, _)), Some((_, publisher))) =
            (full_name.split_once('_'), full_name.rsplit_once('_'))
        else {
            bail!(InvalidData, "a package named {full_name}");
        };
        let family = format!("{identity}_{publisher}\0");
        let family: Vec<u16> = family.encode_utf16().collect();
        let (mut count, mut length) = (0, 0);
        let status = unsafe {
            GetPackagesByPackageFamily(
                family.as_ptr(),
                &mut count,
                ptr::null_mut(),
                &mut length,
                ptr::null_mut(),
            )
        };
        if status != 0 && status != ERROR_INSUFFICIENT_BUFFER {
            bail!(Other, "the packages of {identity} answer {status}");
        }
        let mut names = vec![ptr::null_mut(); count.to_usize()];
        let mut buffer = vec![0; length.to_usize()];
        let status = unsafe {
            GetPackagesByPackageFamily(
                family.as_ptr(),
                &mut count,
                names.as_mut_ptr(),
                &mut length,
                buffer.as_mut_ptr(),
            )
        };
        if status != 0 {
            bail!(Other, "the packages of {identity} answer {status}");
        }
        let registered: Vec<String> = buffer
            .split(|unit| *unit == 0)
            .map(String::from_utf16_lossy)
            .collect();
        let current = package_directory(full_name)?;
        let staged = current.parent().ok_or(ErrorKind::InvalidFilename)?;
        let staged = PathBuf::try_new(staged)?;
        let entries = builtins::fs_stream::listdir(&staged).await?;
        let entries: Vec<_> = entries.try_collect().await?;
        let (head, tail) = (format!("{identity}_"), format!("_{publisher}"));
        let earlier = entries
            .iter()
            .filter_map(|entry| entry.name().ok()?.to_str().ok())
            .filter(|name| name.starts_with(&head) && name.ends_with(&tail))
            .filter(|name| !registered.iter().any(|kept| kept == name));
        for name in earlier {
            self.remove(name).await?;
        }
        Ok(())
    }

    /// Removes the package `full_name` for every account through the
    /// package manager, the end awaited on one eDMA read of a pipe that the
    /// delegate of the operation writes.
    async fn remove(&self, full_name: &str) -> Result<()> {
        let name = Text::new(full_name)?;
        let unknown: &Unknown = unsafe { table(self.manager) };
        let mut remover = ptr::null_mut();
        answer(unsafe {
            (unknown.query_interface)(self.manager, &REMOVAL_ID, &mut remover)
        })?;
        let functions: &PackageManager2 = unsafe { table(remover) };
        let mut operation = ptr::null_mut();
        let started = answer(unsafe {
            (functions.remove_package_with_options_async)(
                remover,
                name.0,
                REMOVE_FOR_ALL_USERS,
                &mut operation,
            )
        });
        release(remover);
        started?;
        let ended = Self::end(operation).await;
        release(operation);
        let status = ended?;
        if status != COMPLETED {
            bail!(Other, "the removal of {full_name} ends in status {status}");
        }
        Ok(())
    }

    /// Runs the `schtasks` of Windows with `arguments` through the eDMA
    /// process start of wasm-direct-core; a status other than 0 answers a
    /// fault.
    async fn schtasks(arguments: &[&str]) -> Result<()> {
        let directory = system_directory()?;
        let program = directory.join(SCHTASKS);
        let id =
            process::spawn(&**program, arguments, &**directory, CLOSED, CLOSED)
                .await?;
        let waited = process::wait(id, START).await;
        process::release(id).await?;
        let status = waited?;
        if status != 0 {
            bail!(Other, "{SCHTASKS} {arguments:?} ends in {status}");
        }
        Ok(())
    }

    // 교시: "서명은 추후 교시할 때까지 사용하지 않는다." The package manager
    // checks no signature of a package without one, so the SHA-256 of its
    // row, read over TLS, stands in its place.
    /// Deploys the package file at the full path `path` once its bytes,
    /// read whole through one eDMA work, carry the SHA-256 `sha256`; a
    /// package of another SHA-256 answers `InvalidData` and never reaches
    /// the package manager; the controllers of the account `user` end
    /// between the two.
    async fn deploy(
        &self,
        path: &Path,
        sha256: &str,
        user: &str,
    ) -> Result<bool> {
        if Self::hex(&fs::read(path).await?) != sha256 {
            bail!(InvalidData, "a package of another SHA-256 than its row");
        }
        Self::close(CONTROLLER, user).await?;
        self.add(path).await
    }

    /// Finds the row matching the embedded Windows package's architecture.
    async fn row(format: &str, package: &Package) -> Result<Row> {
        let arch = package.release_architecture()?;
        let decoder = ResponseDecoder::new();
        let response = Self::fetch(HOST, MANIFEST, decoder).await?;
        let rows: Vec<Row> = response.body.parse_json_bytes().await?;
        let mut rows = rows.into_iter();
        let row = rows.find(|row| {
            let fields = (&*row.kind, &*row.platform, &*row.arch, &*row.format);
            fields == (KIND, PLATFORM, arch, format)
        });
        Ok(row.ok_or(ErrorKind::NotFound)?)
    }

    /// Answers the response of `GET` of `path` on `host` over one TLS
    /// connection to the first IPv4 address the name servers of the machine
    /// name for it, anchored in the certificate authorities of the machine,
    /// its body read into `decoder`.
    async fn fetch(
        host: &str,
        path: &str,
        decoder: ResponseDecoder,
    ) -> Result<Response> {
        let resolver = Resolver::open().await?;
        let trust = Trust::open().await?;
        let addresses = resolver.resolve(host).await?;
        let address = addresses.first().ok_or(ErrorKind::NotFound)?;
        let address = SocketAddr::V4(SocketAddrV4::new(*address, PORT));
        let request = HttpRequest {
            method: GET,
            host,
            path,
            headers: &[],
            body: &[],
        };
        Response::fetch_into(address, &trust, request, decoder).await
    }

    /// Writes the package of `row` into a new file at `path`, its bytes read
    /// from its URL, following the `307` of the release deployment to its
    /// blob on the same host, each response body holding up to `BODY` bytes;
    /// a status other than 200 answers `InvalidData`.
    async fn download(row: &Row, path: &PathBuf) -> Result<()> {
        let url = row.url.strip_prefix(HTTPS);
        let url = url.ok_or(ErrorKind::InvalidInput)?;
        let (host, place) = url.split_at(url.find('/').unwrap_or(url.len()));
        let decoder = || ResponseDecoder::with_body_capacity(BODY);
        let mut response = Self::fetch(host, place, decoder()).await?;
        if response.status == TEMPORARY_REDIRECT {
            let mut headers = response.headers.iter();
            let moved = headers.find(|(name, _)| name == LOCATION);
            let (_, moved) = moved.ok_or(ErrorKind::InvalidData)?.clone();
            let url = moved.strip_prefix(HTTPS);
            let place = url.and_then(|url| url.strip_prefix(host));
            let place = place.unwrap_or(&moved);
            response = Self::fetch(host, place, decoder()).await?;
        }
        if response.status != OK {
            bail!(InvalidData, "the package answers {}", response.status);
        }
        Self::write(path, &response.body).await
    }

    /// Writes `bytes` through one eDMA write into a new file at `path`; a
    /// file of that name leaves first, so the exclusive create makes the
    /// file the installer's own and a link in its place answers a fault.
    async fn write(path: &PathBuf, bytes: &[u8]) -> Result<()> {
        match builtins::fs::unlink(path).await {
            Err(error) if *error.kind() != ErrorKind::NotFound => {
                return Err(error);
            }
            _ => {}
        }
        let options = FileOptions::default().create().exclusive();
        let options = options.no_follow().write_only();
        let file = File::open(path, options).await?;
        let length = bytes.len().to_u64();
        let written = file.write_all(bytes).await;
        let closed = file.close().await;
        if written? != length {
            bail!(WriteZero, "a write of {length} bytes cut short");
        }
        closed
    }

    /// The SHA-256 of `bytes` in lowercase hex.
    fn hex(bytes: &[u8]) -> String {
        let sum = digest(&SHA256, bytes);
        let sum = sum.as_ref().iter();
        sum.map(|byte| format!("{byte:02x}")).collect()
    }

    // 교시: "로컬엔 서명 없는 Winget 패키지를 강제로 설치해 로컬엔 반드시
    // 컨트롤러가 설치되어야 한다." and "물론 난 정식 설치법만 따를 것이다."
    /// Starts the application of the package `full_name` through the shell
    /// started by the eDMA process start of wasm-direct-core: the shell runs
    /// it at the integrity of the desktop user with the parameters of its
    /// manifest, and its handle leaves once the shell ends, which hands the
    /// application to the desktop and answers a status of its own; the wait
    /// takes `START` at most, as each other program the installer starts
    /// (`close`), since a release of the handle of the shell still running
    /// answered `ResourceBusy` (the WinGet install of release 515 in
    /// DataPond-VM, the application started all the same).
    async fn start(full_name: &str) -> Result<()> {
        let (Some((name, _)), Some((_, publisher))) =
            (full_name.split_once('_'), full_name.rsplit_once('_'))
        else {
            bail!(InvalidData, "a package named {full_name}");
        };
        let target = format!("{APPS}{name}_{publisher}!{APPLICATION}");
        let directory = windows_home()?;
        let program = directory.join(EXPLORER);
        let id = process::spawn(
            &**program,
            &[&target],
            &**directory,
            CLOSED,
            CLOSED,
        )
        .await?;
        let waited = process::wait(id, START).await;
        process::release(id).await?;
        waited.map(drop)
    }

    // 교시: "모든 I/O 와 프로세스 관리는 eDMA 를 통해서만 가능하며, OS 의존성이
    // 극도로 높은 경우 외엔 예외는 없다."
    /// Ends every process of the image `image` that the account `user` runs
    /// with the processes it started through the `taskkill` of Windows,
    /// started by the eDMA process start of wasm-direct-core, so a
    /// registration that waits on them runs; the processes of every other
    /// account, which the elevated installer reaches too, keep running, and
    /// an image of no process ends the same way.
    async fn close(image: &str, user: &str) -> Result<()> {
        let [force, tree, name] = ENDING;
        let owner = format!("{OWNER}{user}");
        let arguments = [force, tree, FILTER, &owner, name, image];
        let directory = system_directory()?;
        let program = directory.join(TASKKILL);
        let id = process::spawn(
            &**program,
            &arguments,
            &**directory,
            CLOSED,
            CLOSED,
        )
        .await?;
        let waited = process::wait(id, START).await;
        process::release(id).await?;
        waited.map(drop)
    }

    // 교시: "Windows 에서 컨트롤러는 Program Files/wasm-direct/Data Pond 에
    // 설치된다. 로그 파일, 설정 파일도 모두 여기에 존재하며, 로그 파일의 경우
    // logs 하위 디렉토리에서 관리한다."
    /// Makes the directory of the settings file and the log files of the
    /// controller through one recursive eDMA mkdir and grants the account
    /// `user`, whose controller runs at the integrity of the desktop user,
    /// the change of what it holds through the `icacls` of Windows, started
    /// by the eDMA process start of wasm-direct-core.
    async fn home(user: &str) -> Result<()> {
        let home = program_files()?.join(INSTALLATION).join(HOME);
        builtins::fs::mkdir(&home, DIR_MODE, true).await?;
        let rights = format!("{user}{RIGHTS}");
        let arguments = [&**home, GRANT, &rights];
        let directory = system_directory()?;
        let program = directory.join(ICACLS);
        let id = process::spawn(
            &**program,
            &arguments,
            &**directory,
            CLOSED,
            CLOSED,
        )
        .await?;
        let waited = process::wait(id, START).await;
        process::release(id).await?;
        waited.map(drop)
    }

    /// The full path of the running program with `/` between its parts.
    fn program() -> Result<PathBuf> {
        let mut name = [0; PROGRAM];
        let size = PROGRAM.try_to_u32().unwrap_or(u32::MAX);
        let length = unsafe {
            GetModuleFileNameW(ptr::null_mut(), name.as_mut_ptr(), size)
        };
        let name = name.get(..length.to_usize()).unwrap_or_default();
        if name.is_empty() || name.len() == PROGRAM {
            bail!(InvalidFilename, "a program path of {} units", name.len());
        }
        let Ok(name) = String::from_utf16(name) else {
            bail!(InvalidFilename, "a program path out of UTF-16");
        };
        PathBuf::try_new(name.replace('\\', "/"))
    }

    /// Hands the operation `operation` a delegate that writes its status
    /// into an eDMA pipe and awaits that status on the pipe read.
    async fn end(operation: *mut c_void) -> Result<u8> {
        let TypedPipe2 { rx, tx } = pipe::pipe2::<u8>(1).await?;
        let sender = ptr::without_provenance_mut(
            tx.as_raw_fd().cast_unsigned().to_usize(),
        );
        let completion = Completion::new(COMPLETION_IDS, sender)?;
        let completion = Box::leak(Box::new(completion));
        let functions: &AsyncOperation = unsafe { table(operation) };
        let completion = ptr::from_mut(completion).cast();
        answer(unsafe { (functions.set_completed)(operation, completion) })?;
        rx.next().await
    }
}

impl Drop for Deployment {
    fn drop(&mut self) {
        release(self.options);
        release(self.manager);
        release(self.factory);
    }
}

#[cfg(test)]
mod cases {
    use wasm_direct_core::{
        RuntimeBuilder, builtins,
        default::TryDefault,
        error::ErrorKind,
        fs::{self, File},
        path::PathBuf,
    };

    use super::{Deployment, windows_home};

    /// The name of the package file a case writes beside its program.
    const CHANGED: &str = "data-pond-case.msix";

    /// A file of every Windows that holds no package.
    const FILE: &str = "win.ini";

    /// An image of no process.
    const NOBODY: &str = "data-pond-case.exe";

    /// A path of no file.
    const NOTHING: &str = "data-pond-case.msix";

    /// An account of no process.
    const SOMEONE: &str = "data-pond-case";

    /// The end of an image of no process answers once `taskkill` ends.
    #[test]
    fn close_of_no_process() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            Deployment::close(NOBODY, SOMEONE).await.unwrap()
        });
    }

    #[test]
    fn deployment_of_no_package() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let deployment = Deployment::open().unwrap();
            let windows = windows_home().unwrap();
            for path in [FILE, NOTHING] {
                let path = windows.join(path);
                let fault = deployment.add(&path).await.err().unwrap();
                assert_eq!(*fault.kind(), ErrorKind::Other);
            }
        });
    }

    /// A package file under the SHA-256 of its bytes reaches the package
    /// manager, which answers its fault for a file of no package, and the
    /// same file with one byte changed answers `InvalidData` before it.
    #[test]
    fn package_of_another_digest() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let deployment = Deployment::open().unwrap();
            let file = windows_home().unwrap().join(FILE);
            let mut bytes = fs::read(&file).await.unwrap();
            let sha256 = Deployment::hex(&bytes);
            let program = Deployment::program().unwrap();
            let directory = PathBuf::try_new(program.parent().unwrap());
            let path = directory.unwrap().join(CHANGED);
            for (change, kind) in
                [(0, ErrorKind::Other), (1, ErrorKind::InvalidData)]
            {
                *bytes.first_mut().unwrap() ^= change;
                let file = File::create(&path, false).await.unwrap();
                file.write_all(bytes.clone()).await.unwrap();
                file.close().await.unwrap();
                let fault = deployment.deploy(&path, &sha256, SOMEONE).await;
                assert_eq!(*fault.err().unwrap().kind(), kind);
            }
            builtins::fs::unlink(&path).await.unwrap();
        });
    }
}
