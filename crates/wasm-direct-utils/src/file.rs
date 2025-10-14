pub const fn is_dir(mode: u32) -> bool {
    mode & ::libc::S_IFDIR == ::libc::S_IFDIR
}

pub const fn is_file(mode: u32) -> bool {
    mode & ::libc::S_IFREG == ::libc::S_IFREG
}
