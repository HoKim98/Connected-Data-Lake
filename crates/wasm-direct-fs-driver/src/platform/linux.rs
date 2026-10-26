//! Linux FUSE 7 protocol. Transfers and filesystem commands use the host eDMA.
use crate::{
    filesystem::Filesystem,
    platform::fuse::{BACKGROUND, Session},
};
use alloc::{format, string::String, vec::Vec};
use core::{mem, pin::pin, ptr, time::Duration};
use wasm_direct_core::{
    builtins,
    error::{Error, ErrorKind},
    fd::{AsRawFd, FromRawFd, OwnedFd},
    fs::FileOptions,
    futures::{
        StreamExt,
        future::{Either, select},
        stream::FuturesUnordered,
    },
    result::Result,
};

async fn mount_table() -> Result<String> {
    let path =
        wasm_direct_core::path::PathBuf::try_from("/proc/self/mountinfo")?;
    let fd = builtins::fs::open_file(&path, FileOptions::default().read_only())
        .await?;
    let result = async {
        // procfs reports a zero file size. Read the descriptor until EOF
        // through the pipe operation set rather than a sized file read.
        let mut bytes = Vec::new();
        while builtins::pipe::read(fd.as_raw_fd(), &mut bytes, 65_536, false)
            .await?
            != 0
        {}
        Ok::<_, Error>(String::from_utf8_lossy(&bytes).into_owned())
    }
    .await;
    let closed = fd.close().await;
    let mounts = result?;
    closed?;
    Ok(mounts)
}

async fn mount_id(mountpoint: &str) -> Result<Option<u64>> {
    let mounts = mount_table().await?;
    let mountpoint = mountpoint
        .replace('\\', "\\134")
        .replace(' ', "\\040")
        .replace('\t', "\\011")
        .replace('\n', "\\012");
    Ok(mounts.lines().find_map(|line| {
        let (fields, kind) = line.split_once(" - ")?;
        if kind.split_whitespace().next()? != "fuse.wasm-direct-fs" {
            return None;
        }
        let mut fields = fields.split_whitespace();
        let id = fields.next()?.parse().ok()?;
        (fields.nth(3)? == mountpoint).then_some(id)
    }))
}

async fn mounted(id: u64) -> Result<bool> {
    let mounts = mount_table().await?;
    Ok(mounts.lines().any(|line| {
        line.split_whitespace()
            .next()
            .and_then(|field| field.parse::<u64>().ok())
            == Some(id)
    }))
}

fn socket_pair() -> Result<(OwnedFd, OwnedFd)> {
    let mut pair = [-1; 2];
    // SAFETY: the kernel initializes two descriptors. Both close on exec;
    // only the helper's sender becomes inheritable before process creation.
    unsafe {
        if libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
            pair.as_mut_ptr(),
        ) != 0
        {
            return Err(Error::last_os_error());
        }
        let receiver = OwnedFd::from_raw_fd(pair[0])?;
        let sender = OwnedFd::from_raw_fd(pair[1])?;
        if libc::fcntl(sender.as_raw_fd(), libc::F_SETFD, 0) < 0 {
            return Err(Error::last_os_error());
        }
        Ok((receiver, sender))
    }
}

/// The native setup crosses the FUSE mount helper's SCM_RIGHTS ABI once.
/// A pending descriptor returns to the existing eDMA timer operation.
fn try_receive_descriptor(socket: &OwnedFd) -> Result<Option<OwnedFd>> {
    let mut byte = [0u8; 1];
    let mut control = [0u64; 8];
    let mut vector = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    // SAFETY: all receive spans are owned and live through recvmsg; the control
    // array is aligned to 8 bytes and its header is checked before its
    // descriptor.
    unsafe {
        let mut message: libc::msghdr = mem::zeroed();
        message.msg_iov = &mut vector;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = mem::size_of_val(&control);
        let received = libc::recvmsg(
            socket.as_raw_fd(),
            &mut message,
            libc::MSG_DONTWAIT | libc::MSG_CMSG_CLOEXEC,
        );
        if received < 0 {
            let error = Error::last_os_error();
            return match error.kind() {
                ErrorKind::WouldBlock | ErrorKind::Interrupted => Ok(None),
                _ => Err(error),
            };
        }
        if received == 0 {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        let mut descriptors = Vec::new();
        let mut header = libc::CMSG_FIRSTHDR(&message);
        while !header.is_null() {
            if (*header).cmsg_level == libc::SOL_SOCKET
                && (*header).cmsg_type == libc::SCM_RIGHTS
            {
                let length = (*header)
                    .cmsg_len
                    .saturating_sub(libc::CMSG_LEN(0) as usize);
                let count = length / size_of::<i32>();
                for index in 0..count {
                    let raw = ptr::read_unaligned(
                        libc::CMSG_DATA(header).cast::<i32>().add(index),
                    );
                    descriptors.push(OwnedFd::from_raw_fd(raw)?);
                }
            }
            header = libc::CMSG_NXTHDR(&message, header);
        }
        if message.msg_flags & (libc::MSG_CTRUNC | libc::MSG_TRUNC) != 0
            || descriptors.len() != 1
        {
            return Err(ErrorKind::InvalidData.into());
        }
        Ok(descriptors.pop())
    }
}

async fn receive_descriptor(socket: &OwnedFd) -> Result<OwnedFd> {
    loop {
        if let Some(fd) = try_receive_descriptor(socket)? {
            return Ok(fd);
        }
        builtins::time::sleep(Duration::from_millis(1)).await?;
    }
}

async fn mount(filesystem: &Filesystem, mountpoint: &str) -> Result<OwnedFd> {
    let (receiver, sender) = socket_pair()?;
    let options = if filesystem.read_only {
        "ro,fsname=wasm-direct-fs,subtype=wasm-direct-fs"
    } else {
        "rw,fsname=wasm-direct-fs,subtype=wasm-direct-fs"
    };
    let helper = if builtins::fs::statx(
        &wasm_direct_core::path::PathBuf::try_from("/usr/bin/fusermount3")?,
    )
    .await
    .is_ok()
    {
        "/usr/bin/fusermount3"
    } else {
        "/bin/fusermount3"
    };
    let stdout = format!("{}/fuse-mount.out", filesystem.store.root());
    let stderr = format!("{}/fuse-mount.err", filesystem.store.root());
    let environment = format!("_FUSE_COMMFD={}", sender.as_raw_fd());
    let process = builtins::process::spawn(
        "/usr/bin/env",
        &[&environment, helper, "-o", options, "--", mountpoint],
        filesystem.store.root(),
        &stdout,
        &stderr,
    )
    .await?;
    let receive = async {
        sender.close().await?;
        let fd = receive_descriptor(&receiver).await?;
        loop {
            match builtins::process::status(process).await? {
                -1 => builtins::time::sleep(Duration::from_millis(1)).await?,
                0 => return Ok(fd),
                _ => return Err(ErrorKind::PermissionDenied.into()),
            }
        }
    };
    let deadline = builtins::time::sleep(Duration::from_secs(15));
    let result = match select(pin!(receive), pin!(deadline)).await {
        Either::Left((result, _)) => result,
        Either::Right((result, _)) => {
            result.and(Err(ErrorKind::TimedOut.into()))
        }
    };
    let closed = receiver.close().await;
    if result.is_err() {
        let _ = builtins::process::terminate(process).await;
    }
    let released = builtins::process::release(process).await;
    let fd = result?;
    closed?;
    released?;
    Ok(fd)
}

// 교시: "여기서 성능이란 대역폭과 지연시간을 의미한다."
async fn complete(fd: &OwnedFd, reply: Option<Vec<u8>>) -> Result<()> {
    if let Some(reply) = reply {
        let result = builtins::pipe::write(
            &reply,
            fd.as_raw_fd(),
            u64::try_from(reply.len()).map_err(|_| ErrorKind::InvalidInput)?,
            false,
        )
        .await;
        // 교시: "모든 기능이 정상 작동하고, 모두 즉각 반응하고,"
        // FUSE discards an interrupted request before its completion arrives.
        // ENOENT belongs to that request; the mounted device remains open.
        match result {
            Ok(_) => {}
            Err(error) if *error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

pub async fn run(filesystem: Filesystem, mountpoint: &str) -> Result<()> {
    let fd = mount(&filesystem, mountpoint).await?;
    let mounted_id = mount_id(mountpoint).await?;
    let session = Session::new(filesystem, false);
    // 교시: "NVMe-over-WebSocket 과 FS-over-WebSocket 은 로컬에서의
    // 벤치마킹 시 각각 H/W 성능과 드라이버 성능을 거의 동일하게 최대한
    // 낼 수 있어야 하며, 여기서 성능이란 대역폭과 지연시간을 의미한다."
    // Match the WebSocket queue's independent submission and completion
    // futures. Namespace changes and Sync follow earlier data completions.
    let mut pending = FuturesUnordered::new();
    loop {
        if pending.len() == BACKGROUND {
            if let Some(reply) = pending.next().await {
                complete(&fd, reply?).await?;
            }
        }
        let mut request = Vec::with_capacity((1 << 20) + 4096);
        let read = {
            let mut read = pin!(builtins::pipe::read(
                fd.as_raw_fd(),
                &mut request,
                (1 << 20) + 4096,
                true,
            ));
            loop {
                if pending.is_empty() {
                    break read.await;
                }
                match select(read.as_mut(), pending.next()).await {
                    Either::Left((result, _)) => break result,
                    Either::Right((Some(reply), _)) => {
                        complete(&fd, reply?).await?;
                    }
                    Either::Right((None, _)) => {}
                }
            }
        };
        match read {
            Ok(0) => break,
            Err(error) if *error.kind() == ErrorKind::NotFound => continue,
            Err(error) => {
                if let Some(id) = mounted_id
                    && !mounted(id).await?
                {
                    break;
                }
                return Err(error);
            }
            _ => {}
        }
        let opcode = u32::from_le_bytes(
            request
                .get(4..8)
                .ok_or(ErrorKind::InvalidData)?
                .try_into()
                .map_err(|_| ErrorKind::InvalidData)?,
        );
        if matches!(opcode, 15 | 16) {
            let session = &session;
            pending.push(async move { session.reply(&request).await });
            continue;
        }
        while let Some(reply) = pending.next().await {
            complete(&fd, reply?).await?;
        }
        let Some(reply) = session.reply(&request).await? else {
            if opcode == 38 {
                break;
            }
            continue;
        };
        complete(&fd, Some(reply)).await?;
    }
    while let Some(reply) = pending.next().await {
        complete(&fd, reply?).await?;
    }
    session.flush().await?;
    fd.close().await
}
