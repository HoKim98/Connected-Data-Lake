use std::{ffi::CString, io, os::fd::AsRawFd, sync::OnceLock};

const RTLD_LOCAL: i32 = 0;
const RTLD_NOW: i32 = 2;

const _: () = const {
    assert!(RTLD_LOCAL == ::libc::RTLD_LOCAL);
    assert!(RTLD_NOW == ::libc::RTLD_NOW);
};

type Splice = unsafe extern "C" fn(i32, i32, usize, u32) -> isize;
type Writev = unsafe extern "C" fn(i32, *const libc::iovec, i32) -> isize;
struct Api { _owner: usize, splice: Splice, writev: Writev }

fn api() -> Option<&'static Api> {
    static API: OnceLock<Option<Api>> = OnceLock::new();
    API.get_or_init(|| {
        let path = std::env::var_os("SIGBPF_PROXY_LIBRARY")?;
        use std::os::unix::ffi::OsStrExt;
        let path = CString::new(path.as_bytes()).expect("library path");
        let owner = unsafe { libc::dlopen(path.as_ptr(), RTLD_NOW | RTLD_LOCAL) };
        assert!(!owner.is_null(), "sigBPF proxy library load");
        let splice = unsafe { libc::dlsym(owner, c"sigbpf_proxy_splice".as_ptr()) };
        let writev = unsafe { libc::dlsym(owner, c"sigbpf_proxy_writev".as_ptr()) };
        assert!(!splice.is_null() && !writev.is_null(), "sigBPF proxy entry points");
        Some(Api { _owner: owner as usize, splice: unsafe { std::mem::transmute::<*mut libc::c_void, Splice>(splice) },
            writev: unsafe { std::mem::transmute::<*mut libc::c_void, Writev>(writev) } })
    }).as_ref()
}

pub fn splice(input: i32, output: i32, bytes: usize, flags: u32) -> isize {
    match api() {
        Some(api) => unsafe { (api.splice)(input, output, bytes, flags) },
        None => unsafe { libc::splice(input, std::ptr::null_mut(), output, std::ptr::null_mut(), bytes, flags) },
    }
}

pub fn write(stream: &mut mio::net::TcpStream, bytes: &[u8]) -> io::Result<usize> {
    let Some(api) = api() else { return std::io::Write::write(stream, bytes); };
    let vector = libc::iovec { iov_base: bytes.as_ptr().cast_mut().cast(), iov_len: bytes.len() };
    let result = unsafe { (api.writev)(stream.as_raw_fd(), &vector, 1) };
    if result < 0 { Err(io::Error::last_os_error()) } else { Ok(result as usize) }
}

pub fn write_vectored(stream: &mut mio::net::TcpStream, bytes: &[std::io::IoSlice<'_>]) -> io::Result<usize> {
    let Some(api) = api() else { return std::io::Write::write_vectored(stream, bytes); };
    let count = i32::try_from(bytes.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    // IoSlice has the platform iovec ABI; the borrowed payload owners survive this synchronous call.
    let result = unsafe { (api.writev)(stream.as_raw_fd(), bytes.as_ptr().cast(), count) };
    if result < 0 { Err(io::Error::last_os_error()) } else { Ok(result as usize) }
}
