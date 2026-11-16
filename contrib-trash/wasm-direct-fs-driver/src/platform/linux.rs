//! Linux FUSE 7 protocol. Transfers and filesystem commands use the host eDMA.
use crate::{
    consts::BACKGROUND, filesystem::Filesystem, platform::fuse::Session,
};
use alloc::{ffi::CString, format, string::String, vec::Vec};
use core::pin::pin;
use wasm_direct_core::{
    builtins,
    error::{Error, ErrorKind},
    fd::{AsRawFd, OwnedFd},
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

async fn mount(filesystem: &Filesystem, mountpoint: &str) -> Result<OwnedFd> {
    use crate::consts;
    use wasm_direct_core::path::PathBuf;
    // 교시: "컨트롤러가 ip 등 외부 프로그램 실행을 실행하는 역겨운 행위는
    // gst-launch-1.0 등 내가 친히 명시적 허가한 것들 외에 절대 허가하지
    // 않는다."
    let fd = builtins::fs::open_file(
        &PathBuf::try_from(consts::FUSE_DEVICE)?,
        FileOptions::default().read_write(),
    )
    .await?;
    let target =
        CString::new(mountpoint).map_err(|_| ErrorKind::InvalidInput)?;
    let source = CString::new(consts::FUSE_SOURCE).unwrap();
    let kind = CString::new(consts::FUSE_TYPE).unwrap();
    // SAFETY: credential queries return the current native identity.
    let (user, group) = unsafe { (libc::geteuid(), libc::getegid()) };
    let options = CString::new(format!(
        "fd={},rootmode=40000,user_id={user},group_id={group},allow_other,max_read={}",
        fd.as_raw_fd(), consts::WRITE_PART,
    )).map_err(|_| ErrorKind::InvalidInput)?;
    let flags = libc::MS_NOSUID
        | libc::MS_NODEV
        | libc::MS_RELATIME
        | if filesystem.read_only {
            libc::MS_RDONLY
        } else {
            0
        };
    // 교시: "모든 I/O 와 프로세스 관리는 eDMA 를 통해서만 가능하며,
    // OS 의존성이 극도로 높은 경우 외엔 예외는 없다."
    // SAFETY: Linux binds its mount ABI to the live eDMA FUSE descriptor.
    let mounted = unsafe {
        libc::mount(
            source.as_ptr(),
            target.as_ptr(),
            kind.as_ptr(),
            flags,
            options.as_ptr().cast(),
        )
    };
    if mounted != 0 {
        let error = Error::last_os_error();
        let _ = fd.close().await;
        return Err(error);
    }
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
