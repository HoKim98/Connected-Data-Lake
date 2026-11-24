//! The deployment of an MSIX package through the package manager of Windows
//! with packages without a signature allowed, its end awaited on one eDMA
//! pipe read.

mod consts;

use alloc::{boxed::Box, format, string::String, vec::Vec};
use core::{
    ffi::c_void,
    net::{SocketAddr, SocketAddrV4},
    ptr, slice,
};

use serde::Deserialize;
use wasm_direct_core::{
    builtins::{self, pipe, process},
    digest::{SHA256, digest},
    error::{ErrorKind, bail},
    fd::AsRawFd,
    fs::{self, DIR_MODE},
    path::{Path, PathBuf},
    pipe::TypedPipe2,
    primitive::{Primitive, ShortPrimitive},
    result::Result,
    serde::BytesDeserialize,
};
use wasm_direct_dns::resolver::Resolver;
use wasm_direct_http::wire::{HttpRequest, ResponseDecoder};
use wasm_direct_tls::{response::Response, trust::Trust};

use crate::{
    driver::Driver,
    os::windows::{
        AddPackageOptions, AsyncOperation, Completion, DeploymentResult,
        DeploymentResult2, GetModuleFileNameW, Guid, PackageManager,
        RoActivateInstance, RoGetActivationFactory, RoInitialize, Unknown,
        UriFactory, WindowsCreateString, WindowsDeleteString,
        WindowsGetStringRawBuffer,
    },
    package::Package,
};

use self::consts::{
    APPLICATION, APPS, ARCH, CLOSED, COMPLETED, COMPLETION_IDS, CONTROLLER,
    ENDING, EXPLORER, EXTENSION, FILTER, FORMAT, GET, GRANT, HOME, HOST,
    ICACLS, KIND, MANAGER, MANAGER_ID, MANIFEST, MULTITHREADED, OPTIONS,
    OPTIONS_ID, OWNER, PLATFORM, PORT, PROGRAM, RESULT_ID, RIGHTS, SCHEME,
    START, TASKKILL, URI, URI_ID, WORKING,
};

/// One row of the manifest of the releases at `get.mobilex.kr`: the kind,
/// the platform, the architecture and the format of its file and the
/// SHA-256 of its bytes in lowercase hex, each one empty where the row
/// leaves it out, so a row of another kind or of a later field keeps the
/// read of the whole manifest.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Row {
    arch: String,
    format: String,
    kind: String,
    platform: String,
    sha256: String,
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
    /// and log files of the controller made for `user`; the processes of the
    /// running controllers of the account `user` end ahead of the one
    /// deployment, since the package manager answers a registration it defers
    /// as registered and a deployment 0.4 s after their end still counts them
    /// running (DataPond-VM, release 400), and the registered package then
    /// starts its application; a package that another process still holds
    /// answers `ResourceBusy`.
    pub async fn install(&self, user: &str) -> Result<()> {
        let program = Self::program()?;
        let package = Package::open(&program).await?;
        let Some(directory) = program.parent() else {
            bail!(InvalidFilename, "a program without a directory");
        };
        let name = format!("{}{EXTENSION}", package.full_name());
        let path = PathBuf::try_new(directory)?.join(&name);
        let sha256 = Self::row().await?;
        // 교시: "로컬엔 서명 없는 Winget 패키지를 강제로 설치해 로컬엔 반드시
        // 컨트롤러가 설치되어야 한다."
        let added = match package.write(&path).await {
            Ok(_) => self.deploy(&path, &sha256, user).await,
            Err(error) => Err(error),
        };
        let unlinked = builtins::fs::unlink(&path).await;
        let registered = added?;
        unlinked?;
        Driver::open(package.full_name())?
            .install(directory)
            .await?;
        Self::home(user).await?;
        if !registered {
            bail!(
                ResourceBusy,
                "a process past the controller holds the package"
            );
        }
        Self::start(package.full_name()).await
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

    /// Answers the SHA-256 of the package of the installer for the
    /// architecture of the machine, its row of the manifest of the releases
    /// at `get.mobilex.kr` read over one TLS connection to the first IPv4
    /// address the name servers of the machine name for it, anchored in the
    /// certificate authorities of the machine.
    async fn row() -> Result<String> {
        let resolver = Resolver::open().await?;
        let trust = Trust::open().await?;
        let addresses = resolver.resolve(HOST).await?;
        let address = addresses.first().ok_or(ErrorKind::NotFound)?;
        let address = SocketAddr::V4(SocketAddrV4::new(*address, PORT));
        let request = HttpRequest {
            method: GET,
            host: HOST,
            path: MANIFEST,
            headers: &[],
            body: &[],
        };
        let decoder = ResponseDecoder::new();
        let response = Response::fetch_into(address, &trust, request, decoder);
        let rows: Vec<Row> = response.await?.body.parse_json_bytes().await?;
        let mut rows = rows.into_iter();
        let row = rows.find(|row| {
            let fields = (&*row.kind, &*row.platform, &*row.arch, &*row.format);
            fields == (KIND, PLATFORM, ARCH, FORMAT)
        });
        Ok(row.ok_or(ErrorKind::NotFound)?.sha256)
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
    /// manifest, and the start ends with the shell.
    pub async fn start(full_name: &str) -> Result<()> {
        let (Some((name, _)), Some((_, publisher))) =
            (full_name.split_once('_'), full_name.rsplit_once('_'))
        else {
            bail!(InvalidData, "a package named {full_name}");
        };
        let target = format!("{APPS}{name}_{publisher}!{APPLICATION}");
        let id = process::spawn(EXPLORER, &[&target], WORKING, CLOSED, CLOSED)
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
        let id = process::spawn(TASKKILL, &arguments, WORKING, CLOSED, CLOSED)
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
        builtins::fs::mkdir(&PathBuf::try_new(HOME)?, DIR_MODE, true).await?;
        let rights = format!("{user}{RIGHTS}");
        let arguments = [HOME, GRANT, &rights];
        let id =
            process::spawn(ICACLS, &arguments, WORKING, CLOSED, CLOSED).await?;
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

    use super::Deployment;

    /// The name of the package file a case writes beside its program.
    const CHANGED: &str = "data-pond-case.msix";

    /// A file of every Windows that holds no package.
    const FILE: &str = "C:/Windows/win.ini";

    /// An image of no process.
    const NOBODY: &str = "data-pond-case.exe";

    /// A path of no file.
    const NOTHING: &str = "C:/Windows/data-pond-case.msix";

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
            for path in [FILE, NOTHING] {
                let path = PathBuf::try_new(path).unwrap();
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
            let file = PathBuf::try_new(FILE).unwrap();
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
