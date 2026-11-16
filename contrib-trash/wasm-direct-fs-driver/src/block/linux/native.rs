//! Linux module and mount ABIs operate on eDMA-owned files.
use super::consts;
use alloc::{
    collections::{BTreeMap, BTreeSet},
    ffi::CString,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use wasm_direct_core::{
    builtins,
    error::{Error, ErrorKind},
    fd::AsRawFd,
    fs::FileOptions,
    path::PathBuf,
    result::Result,
};

async fn text(path: &str) -> Result<String> {
    let file = builtins::fs::open_file(
        &PathBuf::try_from(path)?,
        FileOptions::default().read_only(),
    )
    .await?;
    let read = async {
        let mut bytes = Vec::new();
        while builtins::pipe::read(
            file.as_raw_fd(),
            &mut bytes,
            consts::READ_BYTES,
            false,
        )
        .await?
            != 0
        {}
        Ok::<_, Error>(String::from_utf8(bytes)?)
    }
    .await;
    let closed = file.close().await;
    let text = read?;
    closed?;
    Ok(text)
}

// 교시: "Windows/Linux 에서의 마운트 빨리 구현해라."
// Kernel device numbers also materialize in an isolated /dev namespace.
pub(super) async fn node(
    path: &str,
    device: &str,
    mode: libc::mode_t,
) -> Result<Option<PathBuf>> {
    let path = PathBuf::try_from(path)?;
    match builtins::fs::statx(&path).await {
        Ok(_) => return Ok(None),
        Err(error) if *error.kind() == ErrorKind::NotFound => (),
        Err(error) => return Err(error),
    }
    let device = text(device).await?;
    let (major, minor) = device
        .trim()
        .split_once(':')
        .ok_or(ErrorKind::InvalidData)?;
    let major = major.parse::<u32>().map_err(|_| ErrorKind::InvalidData)?;
    let minor = minor.parse::<u32>().map_err(|_| ErrorKind::InvalidData)?;
    let native =
        CString::new(path.to_string()).map_err(|_| ErrorKind::InvalidInput)?;
    // 교시: "모든 I/O 와 프로세스 관리는 eDMA 를 통해서만 가능하며,
    // OS 의존성이 극도로 높은 경우 외엔 예외는 없다."
    // SAFETY: mknod consumes the terminated owned path and Linux's device ABI.
    if unsafe {
        libc::mknod(native.as_ptr(), mode, libc::makedev(major, minor))
    } == 0
    {
        Ok(Some(path))
    } else {
        let error = Error::last_os_error();
        if *error.kind() == ErrorKind::AlreadyExists {
            Ok(None)
        } else {
            Err(error)
        }
    }
}

// 교시: "컨트롤러가 ip 등 외부 프로그램 실행을 실행하는 역겨운 행위는
// gst-launch-1.0 등 내가 친히 명시적 허가한 것들 외에 절대 허가하지 않는다."
pub(super) async fn module() -> Result<()> {
    let release = text(consts::KERNEL).await?;
    let root = format!("{}/{}", consts::MODULES, release.trim());
    let dependencies = text(&format!("{root}/modules.dep")).await?;
    let dependencies = dependencies
        .lines()
        .filter_map(|line| line.split_once(':'))
        .map(|(module, dependencies)| {
            (
                module.to_string(),
                dependencies
                    .split_whitespace()
                    .map(str::to_string)
                    .collect::<Vec<_>>(),
            )
        })
        .collect::<BTreeMap<_, _>>();
    let module = dependencies
        .keys()
        .find(|path| {
            path.rsplit('/').next().is_some_and(|name| {
                name == consts::MODULE_NAME
                    || name
                        .strip_prefix(consts::MODULE_NAME)
                        .is_some_and(|suffix| suffix.starts_with('.'))
            })
        })
        .cloned()
        .ok_or(ErrorKind::NotFound)?;
    let mut pending = vec![(module, false)];
    let mut loaded = BTreeSet::new();
    while let Some((module, ready)) = pending.pop() {
        if loaded.contains(&module) {
            continue;
        }
        if !ready {
            pending.push((module.clone(), true));
            for dependency in
                dependencies.get(&module).into_iter().flatten().rev()
            {
                pending.push((dependency.clone(), false));
            }
            continue;
        }
        let file = builtins::fs::open_file(
            &PathBuf::try_from(format!("{root}/{module}"))?,
            FileOptions::default().read_only(),
        )
        .await?;
        let flags = if module.ends_with(".ko") {
            0
        } else {
            consts::COMPRESSED_MODULE
        };
        // 교시: "모든 I/O 와 프로세스 관리는 eDMA 를 통해서만 가능하며,
        // OS 의존성이 극도로 높은 경우 외엔 예외는 없다."
        // SAFETY: Linux consumes the live eDMA module descriptor synchronously.
        let result = unsafe {
            libc::syscall(
                libc::SYS_finit_module,
                file.as_raw_fd(),
                c"".as_ptr(),
                flags,
            )
        };
        let error = (result != 0).then(std::io::Error::last_os_error);
        let closed = file.close().await;
        if let Some(error) = error {
            if error.raw_os_error() != Some(libc::EEXIST) {
                return Err(error.into());
            }
        }
        closed?;
        loaded.insert(module);
    }
    Ok(())
}

pub(super) async fn mount(
    source: &str,
    target: &str,
    read_only: bool,
) -> Result<()> {
    let source = CString::new(source).map_err(|_| ErrorKind::InvalidInput)?;
    let target = CString::new(target).map_err(|_| ErrorKind::InvalidInput)?;
    let supported = text(consts::FILESYSTEMS).await?;
    let flags = libc::MS_RELATIME | if read_only { libc::MS_RDONLY } else { 0 };
    let mut failure = Error::from(ErrorKind::NotFound);
    for line in supported.lines() {
        let mut fields = line.split_whitespace();
        let Some(kind) = fields.next() else {
            continue;
        };
        if kind == "nodev" {
            continue;
        }
        let kind = CString::new(kind).map_err(|_| ErrorKind::InvalidData)?;
        // SAFETY: Linux probes the supplied native block filesystem while
        // this ublk owner retains the source, target and terminated type.
        let result = unsafe {
            libc::mount(
                source.as_ptr(),
                target.as_ptr(),
                kind.as_ptr(),
                flags,
                core::ptr::null(),
            )
        };
        if result == 0 {
            return Ok(());
        }
        let error = std::io::Error::last_os_error();
        let probe =
            matches!(error.raw_os_error(), Some(libc::EINVAL | libc::ENODEV));
        failure = error.into();
        if !probe {
            return Err(failure);
        }
    }
    Err(failure)
}

pub(super) fn unmount(target: &str) -> Result<()> {
    let target = CString::new(target).map_err(|_| ErrorKind::InvalidInput)?;
    // SAFETY: this ublk owner retains its mount path until detach completes.
    if unsafe { libc::umount2(target.as_ptr(), 0) } == 0 {
        Ok(())
    } else {
        Err(Error::last_os_error())
    }
}
