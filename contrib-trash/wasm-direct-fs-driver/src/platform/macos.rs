//! macFUSE's public MFMount transport, including its FSKit backend. File
//! operations reuse the FUSE dispatcher and run on the caller's core eDMA.
use crate::{filesystem::Filesystem, platform::fuse::Session};
use std::{
    ffi::{CString, c_char, c_void},
    ptr,
};
use wasm_direct_core::{
    error::{Error, ErrorKind, bail},
    result::Result,
};
type Ref = *mut c_void;
struct Api {
    _library: libloading::Library,
    create: unsafe extern "C" fn() -> Ref,
    release: unsafe extern "C" fn(Ref),
    mount: unsafe extern "C" fn(Ref, *const c_char, *const c_char, bool) -> i32,
    receive: unsafe extern "C" fn(Ref) -> Ref,
    buffers: unsafe extern "C" fn(Ref, *mut *const libc::iovec) -> isize,
    size: unsafe extern "C" fn(Ref) -> isize,
    reply_buffer: unsafe extern "C" fn(Ref, *mut *mut c_void) -> isize,
    send: unsafe extern "C" fn(Ref, *const libc::iovec, usize) -> isize,
}
impl Api {
    fn load() -> Result<Self> {
        for path in [
            "/Library/Frameworks/MFMount.framework/MFMount",
            "/Library/Filesystems/macfuse.fs/Contents/Frameworks/MFMount.framework/MFMount",
            "/Library/Filesystems/macfuse.fs/Contents/Resources/MFMount.framework/MFMount",
        ] {
            // SAFETY: these are system-installed macFUSE framework locations;
            // every symbol has the exported MFMount.h signature.
            unsafe {
                let Ok(library) = libloading::Library::new(path) else {
                    continue;
                };
                return Ok(Self {
                    create: *library
                        .get(b"MFChannelCreate\0")
                        .map_err(|_| ErrorKind::InvalidData)?,
                    release: *library
                        .get(b"MFRelease\0")
                        .map_err(|_| ErrorKind::InvalidData)?,
                    mount: *library
                        .get(b"MFMount\0")
                        .map_err(|_| ErrorKind::InvalidData)?,
                    receive: *library
                        .get(b"MFChannelCopyNextMessage\0")
                        .map_err(|_| ErrorKind::InvalidData)?,
                    buffers: *library
                        .get(b"MFMessageGetBodyBuffers\0")
                        .map_err(|_| ErrorKind::InvalidData)?,
                    size: *library
                        .get(b"MFMessageGetBodySize\0")
                        .map_err(|_| ErrorKind::InvalidData)?,
                    reply_buffer: *library
                        .get(b"MFMessageGetReplyBuffer\0")
                        .map_err(|_| ErrorKind::InvalidData)?,
                    send: *library
                        .get(b"MFChannelSendMessage\0")
                        .map_err(|_| ErrorKind::InvalidData)?,
                    _library: library,
                });
            }
        }
        bail!(
            NotFound,
            "install the configured macFUSE release before mounting"
        )
    }
}
struct Owned<'a> {
    reference: Ref,
    api: &'a Api,
}
impl Drop for Owned<'_> {
    fn drop(&mut self) {
        unsafe {
            (self.api.release)(self.reference);
        }
    }
}
pub async fn run(filesystem: Filesystem, mountpoint: &str) -> Result<()> {
    let api = Api::load()?;
    let point = CString::new(mountpoint)?;
    let options = CString::new(if filesystem.read_only {
        "ro,fsname=wasm-direct-fs,volname=Connected Data Lake"
    } else {
        "rw,fsname=wasm-direct-fs,volname=Connected Data Lake"
    })?;
    // SAFETY: each Create/Copy object is retained until its final channel or
    // message use. Message buffers are copied before releasing their owner.
    unsafe {
        let reference = (api.create)();
        if reference.is_null() {
            return Err(Error::last_os_error());
        }
        let channel = Owned {
            reference,
            api: &api,
        };
        let result = (api.mount)(
            channel.reference,
            point.as_ptr(),
            options.as_ptr(),
            false,
        );
        if result != 0 {
            bail!(
                PermissionDenied,
                "macFUSE mount setup returned {result}; complete the macOS setup dialog"
            );
        }
        let mut session = Session::new(filesystem, true);
        loop {
            let reference = (api.receive)(channel.reference);
            if reference.is_null() {
                let error = std::io::Error::last_os_error();
                match error.raw_os_error() {
                    Some(libc::EINTR | libc::EAGAIN) => continue,
                    Some(libc::ENODEV | libc::ENOENT | libc::ENOTCONN)
                    | None => break,
                    _ => return Err(error.into()),
                }
            }
            let message = Owned {
                reference,
                api: &api,
            };
            let length = (api.size)(message.reference);
            if !(40..=(1 << 20) + 4096).contains(&length) {
                return Err(ErrorKind::InvalidData.into());
            }
            let mut spans = ptr::null();
            let count = (api.buffers)(message.reference, &mut spans);
            if !(1..=16).contains(&count) || spans.is_null() {
                return Err(ErrorKind::InvalidData.into());
            }
            let mut request = Vec::with_capacity(
                usize::try_from(length).map_err(|_| ErrorKind::InvalidData)?,
            );
            for span in std::slice::from_raw_parts(
                spans,
                usize::try_from(count).map_err(|_| ErrorKind::InvalidData)?,
            ) {
                if span.iov_len
                    > usize::try_from(length)
                        .unwrap_or(0)
                        .saturating_sub(request.len())
                    || (span.iov_len > 0 && span.iov_base.is_null())
                {
                    return Err(ErrorKind::InvalidData.into());
                }
                if span.iov_len != 0 {
                    request.extend_from_slice(std::slice::from_raw_parts(
                        span.iov_base.cast::<u8>(),
                        span.iov_len,
                    ));
                }
            }
            let opcode = u32::from_le_bytes(
                request
                    .get(4..8)
                    .ok_or(ErrorKind::InvalidData)?
                    .try_into()
                    .map_err(|_| ErrorKind::InvalidData)?,
            );
            let Some(mut reply) = session.reply(&request).await? else {
                if opcode == 38 {
                    break;
                }
                continue;
            };
            // FSKit can return a shared payload buffer for READ. Its reply
            // consists of the FUSE header and the Darwin reply_buf_out only.
            if opcode == 15 && reply[4..8] == [0; 4] {
                let mut buffer = ptr::null_mut();
                let capacity =
                    (api.reply_buffer)(message.reference, &mut buffer);
                if capacity < 0 {
                    return Err(Error::last_os_error());
                }
                if capacity > 0 {
                    let length = reply.len() - 16;
                    if buffer.is_null()
                        || usize::try_from(capacity).unwrap_or(0) < length
                    {
                        return Err(ErrorKind::InvalidData.into());
                    }
                    ptr::copy_nonoverlapping(
                        reply[16..].as_ptr(),
                        buffer.cast::<u8>(),
                        length,
                    );
                    reply.truncate(16);
                    reply[..4].copy_from_slice(&24u32.to_le_bytes());
                    reply.extend_from_slice(
                        &u32::try_from(length)
                            .map_err(|_| ErrorKind::InvalidData)?
                            .to_le_bytes(),
                    );
                    reply.extend_from_slice(&[0; 4]);
                }
            }
            let span = libc::iovec {
                iov_base: reply.as_mut_ptr().cast(),
                iov_len: reply.len(),
            };
            if (api.send)(channel.reference, &span, 1) < 0 {
                return Err(Error::last_os_error());
            }
        }
        session.flush().await
    }
}
