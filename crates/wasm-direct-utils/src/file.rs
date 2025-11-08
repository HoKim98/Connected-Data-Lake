pub const DEFAULT_MODE: u32 = 0o640;

#[inline]
pub const fn is_block(mode: u32) -> bool {
    mode & ::libc::S_IFBLK == ::libc::S_IFBLK
}

#[inline]
pub const fn is_dir(mode: u32) -> bool {
    mode & ::libc::S_IFDIR == ::libc::S_IFDIR
}

#[inline]
pub const fn is_file(mode: u32) -> bool {
    mode & ::libc::S_IFREG == ::libc::S_IFREG
}

#[inline]
pub const fn set_dir(mode: u32) -> u32 {
    mode | ::libc::S_IFDIR
}

#[inline]
pub const fn set_file(mode: u32) -> u32 {
    mode | ::libc::S_IFREG
}
