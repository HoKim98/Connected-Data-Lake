//! Linux mount locations share the host's runtime directory lifecycle.
use crate::{Settings, tool::Job};
use alloc::{format, string::String, vec::Vec};
use core::{fmt::Write, time::Duration};
use wasm_direct_console::Resource;
use wasm_direct_core::{
    builtins,
    error::{Error, bail},
    fd::AsRawFd,
    fs::FileOptions,
    path::PathBuf,
    result::Result,
};

// 교시: "모든 기능은 즉각적으로, 막힘없이, 무제한의 권한으로, 최고의 성능으로,
// 최고의 디자인으로 동작해야 한다."
pub(super) async fn mounted(target: &str) -> Result<bool> {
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
        Ok::<_, Error>(String::from_utf8(bytes)?.lines().any(|line| {
            line.split_whitespace().nth(4) == Some(encoded.as_str())
        }))
    }
    .await;
    let closed = file.close().await;
    let mounted = result?;
    closed?;
    Ok(mounted)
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

// 교시: "Linux 에서는 gvfs 를 우선 사용하되 없으면 /run (root) 혹은
// /run/user/<uid> (user) 등에서 적절한 하위 디렉토리 구성을 하여 마운트하라."
pub(super) async fn desktop(
    settings: &Settings,
    resource: &Resource,
    target: &str,
) -> Result<()> {
    let mut available = false;
    for daemon in [
        "/usr/libexec/gvfsd",
        "/usr/lib/gvfs/gvfsd",
        "/usr/lib/x86_64-linux-gnu/gvfs/gvfsd",
        "/usr/lib/aarch64-linux-gnu/gvfs/gvfsd",
    ] {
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
    for byte in resource.name.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte) {
            name.push(char::from(byte));
        } else {
            let _ = write!(name, "%{byte:02X}");
        }
    }
    // The FSWS driver already owns the native mount. libmount records only
    // its desktop metadata; GVfs observes the same volume through its mount
    // monitor. fusermount removes this entry together with the volume.
    let options =
        format!("x-gvfs-show,x-gvfs-name={name},x-gvfs-icon=drive-harddisk");
    let result = settings
        .tools()
        .run(
            Job::new(
                "mount",
                &[
                    "--fake",
                    "--internal-only",
                    "--no-canonicalize",
                    "--types",
                    "fuse.wasm-direct-fs",
                    "--options",
                    &options,
                    "wasm-direct-fs",
                    target,
                ],
            ),
            Duration::from_secs(5),
        )
        .await;
    if !result.ok() {
        bail!(Other, "GVfs volume registration: {}", result.reason());
    }
    Ok(())
}
