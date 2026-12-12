//! The drivers the package of the controller carries: TAP-Windows6 for the
//! network of the account, installed from the directory of the package
//! through the programs Windows and the driver ship for it.

mod consts;

use alloc::{format, string::String, vec, vec::Vec};
use core::ptr::null_mut;

use wasm_direct_core::{
    RuntimeBuilder,
    builtins::{self, pipe, process},
    default::TryDefault,
    error::bail,
    fs::{self, File, FileType},
    futures::TryStreamExt,
    path::PathBuf,
    pipe::TypedTx,
    primitive::{Primitive, ShortPrimitive},
    result::Result,
    thread::pool::{PoolBuilder, ThreadArgs},
};

use crate::os::windows::{
    ConvertInterfaceAliasToLuid, GetStagedPackagePathByFullName,
    INSTALLUILEVEL_NONE, MsiInstallProductW, MsiSetInternalUI, system_directory,
};

use self::consts::{
    ADAPTER, ADDING, ALLOW, CLOSED, COPIES, CREATING, DELETE, DOTS, DRIVER,
    ENDPOINT, GSTREAMER, INSTALLED, NETSH, PATH, PNPUTIL, REPLIES, RUNNING,
    TAPCTL, THREADS, WAIT, WAITS, WINFSP,
};

// 교시: "사용자 입장에선 패키지 설치 혹은 설치 스크립트 외엔 다른 설치 과정이
// 일절 없어야 한다." and "원격 리소스 간 직접 연결이 불가능한 경우, 반드시
// 홀펀칭해 고성능 VPN 을 뚫어 사용하라고 했다."
/// The directory of a package of the controller with the drivers it carries.
pub struct Driver {
    root: String,
}

impl Driver {
    /// Locates the directory of the package `full_name`, staged or
    /// registered.
    pub fn open(full_name: &str) -> Result<Self> {
        let name = full_name.encode_utf16().chain([0]).collect::<Vec<_>>();
        let mut path = [0; PATH];
        let mut length = PATH.try_to_u32().unwrap_or(u32::MAX);
        // SAFETY: `name` holds the full name with its NUL, `path` the units
        // of `length` the call writes; all live through the call.
        let found = unsafe {
            GetStagedPackagePathByFullName(
                name.as_ptr(),
                &mut length,
                path.as_mut_ptr(),
            )
        };
        if found != 0 {
            bail!(NotFound, "the package {full_name}, status {found}");
        }
        let path = path.get(..length.to_usize().saturating_sub(1));
        let Ok(root) = String::from_utf16(path.unwrap_or_default()) else {
            bail!(InvalidFilename, "a package path out of UTF-16");
        };
        Ok(Self { root })
    }

    /// Installs WinFsp from its package, adds the TAP-Windows6 driver to the
    /// driver store, the inbound rules of the network of the account and of
    /// the endpoint of the VPN owner to the firewall in place of every rule
    /// under their name, and the interface of the network while no
    /// interface carries its name, each ending with
    /// success; the interface comes from copies of tapctl and its runtime in
    /// `directory`, unlinked after its start, since Windows keeps a process
    /// outside the package from starting a program of the package directory
    /// (`Access is denied`, DataPond-ARM, release 409).
    pub async fn install(&self, directory: &str) -> Result<()> {
        let system = system_directory()?;
        let pnputil = system.join(PNPUTIL);
        self.winfsp().await?;
        let driver = format!(r"{}\{DRIVER}", self.root);
        let [add, install] = ADDING;
        Self::run(&pnputil, &[add, &driver, install], &system).await?;
        // 교시: "사용자 입장에선 컨트롤러 설치 때 자동 업데이트에 동의한 것으로
        // 간주하여, 사용자 입장에서 그 어떠한 창도 띄우지 않아야 한다."
        self.rules().await?;
        let alias = ADAPTER.encode_utf16().chain([0]).collect::<Vec<_>>();
        let mut luid = 0;
        // SAFETY: `alias` holds the name with its NUL and `luid` names the
        // slot the call writes; both live through the call.
        if unsafe { ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut luid) }
            == 0
        {
            return Ok(());
        }
        let mut copies = Vec::with_capacity(COPIES.len());
        for name in COPIES {
            let source = PathBuf::try_new(format!(r"{}\{name}", self.root))?;
            let copy = PathBuf::try_new(format!(r"{directory}\{name}"))?;
            let bytes = fs::read(&source).await?;
            let file = File::create(&copy, false).await?;
            let written = file.write_all(bytes).await;
            file.close().await?;
            copies.push(copy);
            written?;
        }
        let tapctl = format!(r"{directory}\{TAPCTL}");
        let created = Self::run(&tapctl, &CREATING, &system).await;
        for copy in copies {
            builtins::fs::unlink(&copy).await?;
        }
        created
    }

    /// Replaces the inbound rules under the name of the network and of the
    /// endpoint of the VPN owner: delete, then allow, so an update of a
    /// machine installed before the rules existed repairs it.
    pub async fn rules(&self) -> Result<()> {
        let system = system_directory()?;
        let netsh = system.join(NETSH);
        Self::code(&netsh, &DELETE, &system).await?;
        Self::run(&netsh, &ALLOW, &system).await?;
        Self::run(&netsh, &ENDPOINT, &system).await
    }

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
    // 않게 하는 것을 포함한다."
    /// Reads each file of `GSTREAMER` in the directory of the package once
    /// through eDMA reads, so the first capture of the application of the
    /// package finds its program and plugins in the cache of the system
    /// (DataPond-VM at release 520: the first capture after its update
    /// started in 14 s, a capture on the package read before in 1 s).
    pub async fn warm(&self) -> Result<()> {
        let mut directories = vec![PathBuf::try_new(format!(
            r"{}\{GSTREAMER}",
            self.root
        ))?];
        while let Some(directory) = directories.pop() {
            let entries = builtins::fs_stream::listdir(&directory).await?;
            let entries: Vec<_> = entries.try_collect().await?;
            for entry in entries {
                let Some(name) = entry.name().ok().and_then(|n| n.to_str().ok())
                else {
                    continue;
                };
                if DOTS.contains(&name) {
                    continue;
                }
                let path = directory.join(name);
                match entry.ty() {
                    FileType::Directory => directories.push(path),
                    FileType::File => drop(fs::read(&path).await?),
                    _ => {}
                }
            }
        }
        Ok(())
    }

    /// Starts `program` with `arguments` through one eDMA process start and
    /// answers the exit code it ends in, waiting again while the status of
    /// its process reads running after a wait that ends unanswered.
    async fn code(
        program: &str,
        arguments: &[&str],
        working: &str,
    ) -> Result<i32> {
        let id =
            process::spawn(program, arguments, working, CLOSED, CLOSED).await?;
        let mut waited = process::wait(id, WAIT).await;
        for _ in 1..WAITS {
            if waited.is_ok() || process::status(id).await? != RUNNING {
                break;
            }
            waited = process::wait(id, WAIT).await;
        }
        process::release(id).await?;
        waited
    }

    /// Starts `program` with `arguments` and answers once it ends with an
    /// exit code of a done installation.
    async fn run(
        program: &str,
        arguments: &[&str],
        working: &str,
    ) -> Result<()> {
        let code = Self::code(program, arguments, working).await?;
        if !INSTALLED.contains(&code) {
            bail!(Other, "{program} ends in {code}");
        }
        Ok(())
    }

    /// Installs the WinFsp package of the directory without its user
    /// interface on one local thread of `PoolBuilder` of wasm-direct-core,
    /// since the Windows Installer holds the thread of the call until the
    /// installation ends, and answers once it ends with a done installation.
    async fn winfsp(&self) -> Result<()> {
        let path = format!(r"{}\{WINFSP}", self.root);
        let path = path.encode_utf16().chain([0]).collect::<Vec<_>>();
        let ends = pipe::pipe2(REPLIES).await?;
        let rt = RuntimeBuilder::try_default()?;
        let pool = PoolBuilder {
            cpu_affinity: false,
            max_local_threads: THREADS,
            rt,
        };
        let pool = pool.build(Self::own).await?;
        let sent = pool
            .send(Owned {
                path,
                ends: ends.tx,
            })
            .await;
        let code = match sent {
            Ok(()) => ends.rx.next().await,
            Err(error) => Err(error),
        };
        let closed = ends.rx.close().await;
        drop(pool);
        let code = code?;
        closed?;
        if !INSTALLED.contains(&code) {
            bail!(Other, "the install of WinFsp ends in {code}");
        }
        Ok(())
    }

    /// The work of the worker: installs the package of its path with the
    /// user interface off and hands the code the installation ends in back.
    async fn own(args: ThreadArgs<Owned>) -> Result<()> {
        let Owned { path, ends } = args.signal.next().await?;
        // SAFETY: the level names no window, and `path` holds the package
        // path with its NUL and the empty command line its NUL; all live
        // through the calls.
        let code = unsafe {
            MsiSetInternalUI(INSTALLUILEVEL_NONE, null_mut());
            MsiInstallProductW(path.as_ptr(), [0].as_ptr())
        };
        let sent = ends.send(code.cast_signed()).await;
        sent.and(ends.close().await)
    }
}

/// What the worker of the WinFsp install takes: the path of its package,
/// UTF-16 with its NUL, and the sending end of the code it ends in.
struct Owned {
    path: Vec<u16>,
    ends: TypedTx<i32>,
}

#[cfg(test)]
mod cases {
    use wasm_direct_core::{
        RuntimeBuilder, default::TryDefault, error::ErrorKind,
    };

    use super::{consts::NAME, *};

    /// The arguments of netsh that show the inbound rules of the network of
    /// the account and of the endpoint of the VPN owner, ending in 0 while a
    /// rule stands.
    const SHOW: [&str; 5] = ["advfirewall", "firewall", "show", "rule", NAME];

    /// The full name of a package that stands nowhere.
    const ABSENT: &str = "DataPond.Case_1.0.0.0_x64__0000000000000";

    /// The directory of the case with the drivers of a package: winfsp.msi,
    /// tap\OemVista.inf with its files, tapctl.exe and its runtime.
    const ROOT: &str = r"C:\Users\controller\AppData\Local\Temp\driver-case";

    /// The directory of the case that takes the copies of tapctl.exe and its
    /// runtime.
    const COPIED: &str = r"C:\Users\controller\AppData\Local\Temp";

    /// A package that stands nowhere answers `NotFound`, and the drivers of
    /// a package install twice with one rule and one interface of the
    /// network of the account, which the first install makes when absent.
    #[test]
    fn drivers_install_once() {
        let absent = Driver::open(ABSENT).err().unwrap();
        assert_eq!(*absent.kind(), ErrorKind::NotFound);
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let driver = Driver {
                root: String::from(ROOT),
            };
            for _ in 0..2 {
                driver.install(COPIED).await.unwrap();
            }
            let system = system_directory().unwrap();
            let netsh = system.join(NETSH);
            assert_eq!(Driver::code(&netsh, &SHOW, &system).await.unwrap(), 0);
        });
        let alias = ADAPTER.encode_utf16().chain([0]).collect::<Vec<_>>();
        let mut luid = 0;
        // SAFETY: `alias` holds the name with its NUL and `luid` names the
        // slot the call writes; both live through the call.
        let named =
            unsafe { ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut luid) };
        assert_eq!(named, 0);
    }
}
