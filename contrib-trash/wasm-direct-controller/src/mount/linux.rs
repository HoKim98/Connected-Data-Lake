//! Linux mount locations share the host's runtime directory lifecycle.
use super::consts;
use alloc::{ffi::CString, format, string::String, vec::Vec};
use core::fmt::Write;
use wasm_direct_console::Resource;
use wasm_direct_core::{
    builtins,
    error::{Error, ErrorKind},
    fd::AsRawFd,
    fs::{File, FileOptions},
    path::PathBuf,
    result::Result,
};

// 교시: "모든 기능은 즉각적으로, 막힘없이, 무제한의 권한으로, 최고의 성능으로,
// 최고의 디자인으로 동작해야 한다."
pub(crate) async fn mounted(target: &str) -> Result<bool> {
    Ok(entry(target).await?.is_some())
}

// 교시: "파일 마운트, VPN 등 일체는 컨트롤러 종료 시 자동으로 제거되도록
// 하라."
// The FUSE control file of the volume ends every request still waiting on
// its ended driver, and the mount entry leaves the target.
pub(super) async fn release(target: &str) -> Result<()> {
    let Some(line) = entry(target).await? else {
        return Ok(());
    };
    let mut fields = line.split_whitespace();
    let device = fields.nth(2).ok_or(ErrorKind::InvalidData)?;
    if fields.skip_while(|field| *field != "-").nth(1)
        != Some(consts::FUSE_KIND)
    {
        return Ok(());
    }
    let (major, minor) =
        device.split_once(':').ok_or(ErrorKind::InvalidData)?;
    let major = major.parse::<u32>().map_err(|_| ErrorKind::InvalidData)?;
    let minor = minor.parse::<u32>().map_err(|_| ErrorKind::InvalidData)?;
    let control = format!(
        "{}/{}/abort",
        consts::FUSE_CONNECTIONS,
        (major << consts::MINOR_BITS) | minor
    );
    match File::open(
        &PathBuf::try_from(control.as_str())?,
        FileOptions::default().write_only(),
    )
    .await
    {
        Ok(file) => {
            let written = file.write_to(0, consts::FUSE_ABORT).await;
            let closed = file.close().await;
            written?;
            closed?;
        }
        Err(error) if *error.kind() == ErrorKind::NotFound => (),
        Err(error) => return Err(error),
    }
    unmount(target).await
}

async fn entry(target: &str) -> Result<Option<String>> {
    let file = builtins::fs::open_file(
        &PathBuf::try_from("/proc/self/mountinfo")?,
        FileOptions::default().read_only(),
    )
    .await?;
    let result = async {
        let mut bytes = Vec::new();
        while builtins::pipe::read(file.as_raw_fd(), &mut bytes, 65_536, false)
            .await?
            != 0
        {}
        let encoded = target
            .replace('\\', "\\134")
            .replace(' ', "\\040")
            .replace('\t', "\\011")
            .replace('\n', "\\012");
        Ok::<_, Error>(
            String::from_utf8(bytes)?
                .lines()
                .find(|line| {
                    line.split_whitespace().nth(4) == Some(encoded.as_str())
                })
                .map(String::from),
        )
    }
    .await;
    let closed = file.close().await;
    let entry = result?;
    closed?;
    Ok(entry)
}

// 교시: "Linux 에서는 gvfs 를 우선 사용하되 없으면 /run (root) 혹은
// /run/user/<uid> (user) 등에서 적절한 하위 디렉토리 구성을 하여 마운트하라."
pub(super) async fn directory() -> Result<String> {
    // SAFETY: the credential query receives no pointers or handles.
    let uid = unsafe { libc::geteuid() };
    let base = if uid == 0 {
        String::from("/run")
    } else {
        format!("/run/user/{uid}")
    };
    Ok(format!(
        "{}/wasm-direct-controller/mounts",
        base.trim_end_matches('/')
    ))
}

// 교시: "마운트 시 드라이브 심볼 \"D:\" 등은 내 입장에서 편리하게 사용할 수
// 있는 형태를 의미한다. 예를 들어, \"C:\" 를 \"D:\" 로 마운트한다면, \"D:\"
// 가 편집기에서 보여야 하는 식이다. Linux, macOS 등에도 마찬가지다."
// The desktop user's editor enters the mounts directory of the root
// controller under any service umask.
pub(super) async fn enter() -> Result<()> {
    let path = PathBuf::try_from(directory().await?.as_str())?;
    builtins::fs::mkdir(&path, consts::DIRECTORY_PERMISSIONS, true).await?;
    let file =
        builtins::fs::open_file(&path, FileOptions::default().read_only())
            .await?;
    // SAFETY: the descriptor remains open for the native permission update.
    let result = if unsafe {
        libc::fchmod(file.as_raw_fd(), consts::DIRECTORY_PERMISSIONS)
    } == 0
    {
        Ok(())
    } else {
        Err(Error::last_os_error())
    };
    result.and(file.close().await)
}

// 교시: "Linux 에서는 gvfs 를 우선 사용하되 없으면 /run (root) 혹은
// /run/user/<uid> (user) 등에서 적절한 하위 디렉토리 구성을 하여 마운트하라."
pub(super) async fn desktop(
    resource: &Resource,
    path: &str,
    target: &str,
) -> Result<()> {
    let mut available = false;
    for daemon in consts::GVFS_DAEMONS {
        if builtins::fs::statx(&PathBuf::try_from(daemon)?)
            .await
            .is_ok()
        {
            available = true;
            break;
        }
    }
    if !available {
        return Ok(());
    }
    let mut name = String::new();
    let label = path
        .rsplit('/')
        .find(|part| !part.is_empty())
        .unwrap_or(&resource.name);
    for byte in label.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte) {
            name.push(char::from(byte));
        } else {
            let _ = write!(name, "%{byte:02X}");
        }
    }
    // 교시: "컨트롤러가 ip 등 외부 프로그램 실행을 실행하는 역겨운 행위는
    // gst-launch-1.0 등 내가 친히 명시적 허가한 것들 외에 절대 허가하지
    // 않는다." GVfs reads the OS mount metadata recorded by this mount
    // owner.
    let options =
        format!("x-gvfs-show,x-gvfs-name={name},x-gvfs-icon=drive-harddisk");
    metadata(target, Some(&options)).await
}

async fn metadata(target: &str, options: Option<&str>) -> Result<()> {
    let path = PathBuf::try_from(consts::MOUNT_METADATA)?;
    let bytes = match wasm_direct_core::fs::read(&path).await {
        Ok(bytes) => bytes,
        Err(error) if *error.kind() == ErrorKind::NotFound => {
            if options.is_none() {
                return Ok(());
            }
            Vec::new()
        }
        Err(error) => return Err(error),
    };
    let previous = String::from_utf8(bytes)?;
    let target = target
        .replace('\\', "\\134")
        .replace(' ', "\\040")
        .replace('\t', "\\011")
        .replace('\n', "\\012");
    let key = format!("TARGET={target}");
    let mut entries = previous
        .lines()
        .filter(|line| !line.split_whitespace().any(|value| value == key))
        .map(|line| format!("{line}\n"))
        .collect::<String>();
    if let Some(options) = options {
        let _ =
            writeln!(entries, "SRC=wasm-direct-fs {key} ROOT=/ OPTS={options}");
    }
    if entries == previous {
        return Ok(());
    }
    builtins::fs::mkdir(
        &PathBuf::try_from(consts::MOUNT_METADATA_DIRECTORY)?,
        consts::DIRECTORY_PERMISSIONS,
        true,
    )
    .await?;
    wasm_direct_console::io::write(consts::MOUNT_METADATA, entries.as_bytes())
        .await?;
    // 교시: "DGX Spark 37 등 컨테이너 데스크톱 환경에서도 동작해야 한다."
    // The desktop user's GVfs reads the mount metadata at the libmount mode
    // in a container desktop that starts without it.
    let file = builtins::fs::open_file(
        &PathBuf::try_from(consts::MOUNT_METADATA)?,
        FileOptions::default().read_only(),
    )
    .await?;
    // SAFETY: the descriptor remains open for the native permission update.
    let result = if unsafe {
        libc::fchmod(file.as_raw_fd(), consts::MOUNT_METADATA_PERMISSIONS)
    } == 0
    {
        Ok(())
    } else {
        Err(Error::last_os_error())
    };
    result.and(file.close().await)
}

pub(crate) async fn unmount(target: &str) -> Result<()> {
    let path = CString::new(target).map_err(|_| ErrorKind::InvalidInput)?;
    // 교시: "모든 I/O 와 프로세스 관리는 eDMA 를 통해서만 가능하며,
    // OS 의존성이 극도로 높은 경우 외엔 예외는 없다."
    // 교시: "마운트 해제 등 관리는 모두 이 대시보드에서 할 수 있어야
    // 한다." The mount leaves the table while a process still waits on it.
    // SAFETY: the Linux mount owner supplies its live terminated mount path.
    if unsafe { libc::umount2(path.as_ptr(), libc::MNT_DETACH) } != 0 {
        return Err(Error::last_os_error());
    }
    metadata(target, None).await
}
