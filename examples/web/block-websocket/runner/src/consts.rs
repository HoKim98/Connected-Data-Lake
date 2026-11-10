//! Every constant this crate defines.

/// Size of a fresh file image: 4 MiB.
pub(crate) const IMAGE_BYTES: u64 = 4 * 1024 * 1024;

pub(crate) const O_NOFOLLOW: i32 = cfg_select! {
    target_os = "macos" => 256,
    all(target_arch = "aarch64", target_os = "linux") => 0x8000,
    _ => 0x2_0000,
};

const _: () = const {
    assert!(O_NOFOLLOW == ::libc::O_NOFOLLOW);
};
