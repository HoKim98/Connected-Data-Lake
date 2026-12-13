//! The os mod: the external items of the operating system that the
//! controller must use, each defined for its platform alone with its ground.

cfg_select! {
    target_os = "linux" => {
        pub(crate) mod linux;
    }
    target_os = "macos" => {
        pub(crate) mod macos;
    }
    windows => {
        pub(crate) mod windows;
    }
    _ => {}
}

// confstr(3) supplies the default executable search path maintained by the
// OS. Unlike the caller's PATH, it does not select user-installed programs
// for controller operations that run with elevated privileges.
#[cfg(all(
    any(target_os = "linux", target_os = "macos"),
    any(
        all(feature = "http", target_os = "linux"),
        feature = "filesystem",
        feature = "mount",
        feature = "tray",
        feature = "update"
    )
))]
pub(crate) async fn system_program(
    name: &str,
) -> wasm_direct_core::result::Result<wasm_direct_core::path::PathBuf> {
    system_program_in(name, None).await
}

#[cfg(all(
    any(target_os = "linux", target_os = "macos"),
    any(
        all(feature = "http", target_os = "linux"),
        feature = "filesystem",
        feature = "mount",
        feature = "tray",
        feature = "update"
    )
))]
pub(crate) async fn system_program_in(
    name: &str,
    root: Option<&str>,
) -> wasm_direct_core::result::Result<wasm_direct_core::path::PathBuf> {
    use wasm_direct_core::{
        builtins::fs, error::ErrorKind, fs::FileType, path::PathBuf,
    };

    const CS_PATH: i32 = cfg_select! {
        target_os = "macos" => 1,
        _ => 0,
    };
    let directories =
        configuration_string(CS_PATH).ok_or(ErrorKind::NotFound)?;
    let directories =
        directories.split(':').filter(|path| path.starts_with('/'));
    // Administrative utilities can live in the sbin sibling of an OS
    // search directory even when confstr lists only its bin directory.
    let administrative = directories
        .clone()
        .filter_map(|path| path.strip_suffix("/bin"))
        .map(|prefix| alloc::format!("{prefix}/sbin"));
    let root = root.unwrap_or_default().trim_end_matches('/');
    for directory in directories
        .map(alloc::borrow::Cow::Borrowed)
        .chain(administrative.map(alloc::borrow::Cow::Owned))
    {
        let directory = if root.is_empty() {
            PathBuf::try_from(directory.as_ref())?
        } else {
            PathBuf::try_from(alloc::format!("{root}{directory}"))?
        };
        let path = directory.join(name);
        if fs::statx(&path)
            .await
            .is_ok_and(|entry| matches!(entry.ty(), FileType::File))
        {
            return Ok(path);
        }
    }
    Err(ErrorKind::NotFound.into())
}

#[cfg(all(
    any(target_os = "linux", target_os = "macos"),
    any(
        all(feature = "http", target_os = "linux"),
        feature = "filesystem",
        feature = "mount",
        feature = "tray",
        feature = "update"
    )
))]
fn configuration_string(name: i32) -> Option<alloc::string::String> {
    use core::{
        ffi::{CStr, c_char},
        ptr,
    };

    unsafe extern "C" {
        fn confstr(name: i32, buffer: *mut c_char, capacity: usize) -> usize;
    }

    // SAFETY: Zero capacity requests the length including the terminating NUL.
    let capacity = unsafe { confstr(name, ptr::null_mut(), 0) };
    if capacity == 0 {
        return None;
    }
    let mut buffer = alloc::vec![0; capacity];
    // SAFETY: The buffer is writable for capacity bytes.
    let length = unsafe { confstr(name, buffer.as_mut_ptr().cast(), capacity) };
    if length == 0 || length > capacity {
        return None;
    }
    Some(alloc::string::String::from(
        CStr::from_bytes_with_nul(&buffer[..length])
            .ok()?
            .to_str()
            .ok()?,
    ))
}
