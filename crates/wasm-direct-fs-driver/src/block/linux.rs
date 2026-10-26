//! Linux ublk queues use the submission/completion arrangement of core's
//! edma/io_uring module. The ublk ABI is linux/ublk_cmd.h.

use alloc::{boxed::Box, format, vec, vec::Vec};
use core::{
    cell::Cell,
    future::Future,
    pin::{Pin, pin},
    ptr,
};
use io_uring::{IoUring, opcode, squeue::Entry128, types};
use wasm_direct_core::{
    RuntimeBuilder,
    buf::PagedBytesMut,
    builtins,
    error::{Error, ErrorKind, bail},
    fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    fs::FileOptions,
    futures::{
        StreamExt, TryStreamExt,
        future::{Either, select},
        stream::FuturesUnordered,
    },
    path::PathBuf,
    pipe::TypedTx,
    result::Result,
    thread::pool::{PoolBuilder, ThreadArgs},
};
use wasm_direct_fs_websocket::{
    host::{
        Connection,
        local::{Remote, Session},
    },
    nvme::{self, Namespace},
    wire::MAX_DATA,
};

const DEPTH: u16 = 16;
const COMMAND_BYTES: usize = 24;
const QUEUE_BYTES: usize = 4096 * COMMAND_BYTES;

// 교시: "항상 io-uring 엔진을 사용하라."
struct Ring {
    ring: IoUring<Entry128>,
    event: OwnedFd,
}

impl Ring {
    fn new(capacity: u32) -> Result<Self> {
        // SAFETY: eventfd creates one owned descriptor and no borrowed memory.
        let event = unsafe {
            OwnedFd::from_raw_fd(libc::eventfd(0, libc::EFD_CLOEXEC))?
        };
        let ring = IoUring::<Entry128>::builder().build(capacity)?;
        ring.submitter().register_eventfd(event.as_raw_fd())?;
        Ok(Self { ring, event })
    }

    fn submit(&mut self, entry: Entry128) -> Result<()> {
        // SAFETY: only this runtime owns the ring; command buffers outlive
        // CQEs.
        unsafe { self.ring.submission().push(&entry) }
            .map_err(|_| ErrorKind::OutOfMemory)?;
        self.ring.submit()?;
        Ok(())
    }

    async fn next(&mut self) -> Result<(u64, i32)> {
        loop {
            if let Some(entry) = self.ring.completion().next() {
                return Ok((entry.user_data(), entry.result()));
            }
            let mut event = Vec::<u8>::with_capacity(8);
            builtins::pipe::read(self.event.as_raw_fd(), &mut event, 8, false)
                .await?;
        }
    }
}

struct Control {
    ring: Ring,
    fd: OwnedFd,
}

impl Control {
    async fn open(root: &str) -> Result<Self> {
        let path = PathBuf::try_from("/dev/ublk-control")?;
        if builtins::fs::statx(&path).await.is_err() {
            super::command(root, "/usr/sbin/modprobe", &["ublk_drv"]).await?;
        }
        let fd =
            builtins::fs::open_file(&path, FileOptions::default().read_write())
                .await?;
        Ok(Self {
            ring: Ring::new(8)?,
            fd,
        })
    }

    async fn command(
        &mut self,
        opcode: u8,
        device: u32,
        buffer: &mut [u8],
        data: u64,
    ) -> Result<()> {
        let mut command = [0; 80];
        command[..4].copy_from_slice(&device.to_le_bytes());
        command[4..6].copy_from_slice(&u16::MAX.to_le_bytes());
        command[6..8].copy_from_slice(&(buffer.len() as u16).to_le_bytes());
        let address = if buffer.is_empty() {
            0
        } else {
            buffer.as_mut_ptr() as u64
        };
        command[8..16].copy_from_slice(&address.to_le_bytes());
        command[16..24].copy_from_slice(&data.to_le_bytes());
        let entry = opcode::UringCmd80::new(
            types::Fd(self.fd.as_raw_fd()),
            0xc0207500 | u32::from(opcode),
        )
        .cmd(command)
        .build();
        self.ring.submit(entry)?;
        let (_, result) = self.ring.next().await?;
        if result < 0 {
            return Err(Error::from_raw_os_error(-result));
        }
        Ok(())
    }

    async fn add(&mut self, queues: u16) -> Result<u32> {
        let mut info = [0u8; 64];
        info[..2].copy_from_slice(&queues.to_le_bytes());
        info[2..4].copy_from_slice(&DEPTH.to_le_bytes());
        info[8..12].copy_from_slice(&(MAX_DATA as u32).to_le_bytes());
        info[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        info[24..32].copy_from_slice(&(1u64 << 6).to_le_bytes());
        self.command(4, u32::MAX, &mut info, 0).await?;
        Ok(u32::from_le_bytes(info[12..16].try_into().unwrap()))
    }

    async fn parameters(
        &mut self,
        device: u32,
        namespace: &Namespace,
        read_only: bool,
    ) -> Result<()> {
        let mut params = [0u8; 40];
        params[..4].copy_from_slice(&40u32.to_le_bytes());
        params[4..8].copy_from_slice(&1u32.to_le_bytes());
        let attrs = u32::from(read_only) | (1 << 2) | (1 << 3);
        params[8..12].copy_from_slice(&attrs.to_le_bytes());
        params[12..16].fill(namespace.block_size.trailing_zeros() as u8);
        params[16..20].copy_from_slice(&((MAX_DATA >> 9) as u32).to_le_bytes());
        params[24..32].copy_from_slice(&(namespace.size() >> 9).to_le_bytes());
        self.command(8, device, &mut params, 0).await
    }
}

struct Mapping {
    pointer: *mut u8,
    length: usize,
}

impl Mapping {
    fn new(fd: RawFd, queue: u16) -> Result<Self> {
        let length =
            (usize::from(DEPTH) * COMMAND_BYTES).next_multiple_of(4096);
        // SAFETY: the ublk descriptor region is immutable to userspace. Only
        // a completed FETCH gives this queue ownership of the corresponding
        // tag.
        let pointer = unsafe {
            libc::mmap(
                ptr::null_mut(),
                length,
                libc::PROT_READ,
                libc::MAP_SHARED | libc::MAP_POPULATE,
                fd,
                (usize::from(queue) * QUEUE_BYTES) as i64,
            )
        };
        if pointer == libc::MAP_FAILED {
            return Err(Error::last_os_error());
        }
        Ok(Self {
            pointer: pointer.cast(),
            length,
        })
    }

    fn descriptor(&self, tag: u16) -> Result<(u32, u32, u64)> {
        if tag >= DEPTH {
            return Err(ErrorKind::InvalidData.into());
        }
        // SAFETY: the mapped descriptor has a fixed 24-byte ABI and the CQE
        // completed before this read. The driver owns it until COMMIT.
        unsafe {
            let pointer = self.pointer.add(usize::from(tag) * COMMAND_BYTES);
            Ok((
                ptr::read_volatile(pointer.cast()),
                ptr::read_volatile(pointer.add(4).cast()),
                ptr::read_volatile(pointer.add(8).cast()),
            ))
        }
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        // SAFETY: the ring has been dropped before its descriptor mapping.
        unsafe { libc::munmap(self.pointer.cast(), self.length) };
    }
}

fn io_command(
    fd: RawFd,
    queue: u16,
    tag: u16,
    buffer: &mut PagedBytesMut,
    result: Option<i32>,
) -> Entry128 {
    let mut command = [0; 16];
    command[..2].copy_from_slice(&queue.to_le_bytes());
    command[2..4].copy_from_slice(&tag.to_le_bytes());
    command[4..8].copy_from_slice(&result.unwrap_or(0).to_le_bytes());
    command[8..16].copy_from_slice(&(buffer.as_mut_ptr() as u64).to_le_bytes());
    let opcode = if result.is_some() {
        0xc0107521
    } else {
        0xc0107520
    };
    opcode::UringCmd16::new(types::Fd(fd), opcode)
        .cmd(command)
        .build()
        .user_data(u64::from(tag))
        .into()
}

type Work = Pin<Box<dyn Future<Output = (u16, PagedBytesMut, Result<i32>)>>>;

// 교시: "NVMe-over-WebSocket 과 FS-over-WebSocket 은 로컬에서의 벤치마킹 시
// 각각 H/W 성능과 드라이버 성능을 거의 동일하게 최대한 낼 수 있어야 하며,
// 여기서 성능이란 대역폭과 지연시간을 의미한다."
async fn transfer(
    remote: &Remote,
    namespace: &Namespace,
    descriptor: (u32, u32, u64),
    buffer: &mut PagedBytesMut,
) -> Result<i32> {
    let (flags, sectors, sector) = descriptor;
    let opcode = match flags & 0xff {
        0 => nvme::READ,
        1 => nvme::WRITE,
        2 => nvme::FLUSH,
        _ => return Err(ErrorKind::InvalidInput.into()),
    };
    if opcode == nvme::FLUSH {
        remote
            .nvme(namespace.command(opcode, 0, 0, false)?, &[])
            .await?;
        return Ok(0);
    }
    let length = u64::from(sectors) << 9;
    let offset = sector.checked_mul(512).ok_or(ErrorKind::InvalidInput)?;
    let block = u64::from(namespace.block_size);
    if length > MAX_DATA as u64 || length % block != 0 || offset % block != 0 {
        bail!(
            InvalidInput,
            "ublk transfer differs from its logical sectors"
        );
    }
    let command = namespace.command(
        opcode,
        offset / block,
        (length / block) as u32,
        flags & (1 << 13) != 0,
    )?;
    let data = if opcode == nvme::WRITE {
        &buffer[..length as usize]
    } else {
        &[]
    };
    let reply = remote.nvme(command, data).await?;
    if opcode == nvme::READ {
        buffer[..length as usize].copy_from_slice(reply.data());
    }
    Ok(length as i32)
}

struct Start {
    fd: RawFd,
    queue: u16,
    connection: Connection,
    namespace: Namespace,
    ready: TypedTx<Result<()>, RawFd>,
    done: TypedTx<Result<()>, RawFd>,
}

async fn queue(args: ThreadArgs<Start>) -> Result<()> {
    let start = args.signal.next().await?;
    let result = queue_with(&start).await;
    let _ = start.done.send(result).await;
    args.signal.close().await
}

async fn queue_with(start: &Start) -> Result<()> {
    let ready = Cell::new(false);
    let mut session = match Session::open(vec![start.connection.clone()]).await
    {
        Ok(session) => session,
        Err(error) => {
            start.ready.send(Err(error.clone())).await?;
            return Err(error);
        }
    };
    let result = async {
        let mapping = Mapping::new(start.fd, start.queue)?;
        let mut buffers: Vec<_> = (0..DEPTH)
            .map(|_| Some(PagedBytesMut::new(MAX_DATA)))
            .collect();
        let mut ring = Ring::new(u32::from(DEPTH) * 2)?;
        for (tag, buffer) in buffers.iter_mut().enumerate() {
            ring.submit(io_command(
                start.fd,
                start.queue,
                tag as u16,
                buffer.as_mut().unwrap(),
                None,
            ))?;
        }
        start.ready.send(Ok(())).await?;
        ready.set(true);
        let mut pending = FuturesUnordered::<Work>::new();
        let remote = session.remote();
        let io = async {
            let mut live = DEPTH;
            while live != 0 || !pending.is_empty() {
                enum Event {
                    Command(Result<(u64, i32)>),
                    Complete(Option<(u16, PagedBytesMut, Result<i32>)>),
                }
                let event = if pending.is_empty() {
                    Event::Command(ring.next().await)
                } else {
                    match select(pin!(ring.next()), pin!(pending.next())).await
                    {
                        Either::Left((value, _)) => Event::Command(value),
                        Either::Right((value, _)) => Event::Complete(value),
                    }
                };
                match event {
                    Event::Command(result) => {
                        let (tag, result) = result?;
                        let tag = u16::try_from(tag)
                            .map_err(|_| ErrorKind::InvalidData)?;
                        if result < 0 {
                            live -= 1;
                            continue;
                        }
                        let descriptor = mapping.descriptor(tag)?;
                        let mut buffer = buffers[usize::from(tag)]
                            .take()
                            .ok_or(ErrorKind::InvalidData)?;
                        let remote = remote.clone();
                        let namespace = start.namespace.clone();
                        pending.push(Box::pin(async move {
                            let result = transfer(
                                &remote,
                                &namespace,
                                descriptor,
                                &mut buffer,
                            )
                            .await;
                            (tag, buffer, result)
                        }));
                    }
                    Event::Complete(Some((tag, mut buffer, result))) => {
                        let status = match result {
                            Ok(count) => count,
                            Err(error) => {
                                let message =
                                    format!("NVMe ublk command: {error:?}\n");
                                let _ = builtins::pipe::write(
                                    message.as_bytes(),
                                    2,
                                    message.len() as u64,
                                    false,
                                )
                                .await;
                                -libc::EIO
                            }
                        };
                        ring.submit(io_command(
                            start.fd,
                            start.queue,
                            tag,
                            &mut buffer,
                            Some(status),
                        ))?;
                        buffers[usize::from(tag)] = Some(buffer);
                    }
                    Event::Complete(None) => (),
                }
            }
            Ok(())
        };
        match select(pin!(io), pin!(session.run())).await {
            Either::Left((result, _)) | Either::Right((result, _)) => result,
        }
    }
    .await;
    // A setup failure must also release the main thread's readiness receive.
    if let Err(error) = &result
        && !ready.get()
    {
        let _ = start.ready.send(Err(error.clone())).await;
    }
    let closed = session.close().await;
    result?;
    closed
}

pub(super) async fn run(
    runtime: RuntimeBuilder,
    root: &str,
    mountpoint: &str,
    stop: &str,
    read_only: bool,
    connections: Vec<Connection>,
    namespace: Namespace,
) -> Result<()> {
    let mut control = Control::open(root).await?;
    let device = control.add(connections.len() as u16).await?;
    let result = async {
        control.parameters(device, &namespace, read_only).await?;
        let path = PathBuf::try_from(format!("/dev/ublkc{device}"))?;
        let fd =
            builtins::fs::open_file(&path, FileOptions::default().read_write())
                .await?;
        let ready = builtins::pipe::pipe2(connections.len() as i32 * 2).await?;
        let done = builtins::pipe::pipe2(connections.len() as i32).await?;
        let count = connections.len();
        let workers = PoolBuilder {
            cpu_affinity: false,
            max_local_threads: count,
            rt: runtime,
        }
        .build(queue)
        .await?;
        for (queue, connection) in connections.into_iter().enumerate() {
            workers
                .send(Start {
                    fd: fd.as_raw_fd(),
                    queue: queue as u16,
                    connection,
                    namespace: namespace.clone(),
                    ready: ready.tx.detach(),
                    done: done.tx.detach(),
                })
                .await?;
        }
        let mut failure = None;
        for _ in 0..count {
            if let Err(error) = ready.rx.next().await? {
                failure = Some(error);
            }
        }
        let result = async {
            if let Some(error) = failure {
                return Err(error);
            }
            control
                .command(6, device, &mut [], unsafe { libc::getpid() } as u64)
                .await?;
            let disk = source(device).await?;
            let options = if read_only {
                "ro,x-gvfs-show"
            } else {
                "rw,x-gvfs-show"
            };
            super::command(
                root,
                "/usr/bin/mount",
                &[
                    "--source",
                    &disk,
                    "--target",
                    mountpoint,
                    "--options",
                    options,
                ],
            )
            .await?;
            let result = super::stopped(stop).await;
            let unmounted =
                super::command(root, "/usr/bin/umount", &["--", mountpoint])
                    .await;
            result?;
            unmounted
        }
        .await;
        let stopped = control.command(7, device, &mut [], 0).await;
        for _ in 0..count {
            let _ = done.rx.next().await?;
        }
        drop(workers);
        let _ = ready.rx.close().await;
        let _ = ready.tx.close().await;
        let _ = done.rx.close().await;
        let _ = done.tx.close().await;
        let _ = fd.close().await;
        result?;
        stopped
    }
    .await;
    let deleted = control.command(5, device, &mut [], 0).await;
    result?;
    deleted
}

// 교시: "Windows/Linux 에서의 마운트 빨리 구현해라."
// The block frontend exposes the whole namespace; the OS mounts its largest
// data partition when the namespace contains a partition table.
async fn source(device: u32) -> Result<alloc::string::String> {
    let root = PathBuf::try_from(format!("/sys/block/ublkb{device}"))?;
    let mut entries = builtins::fs_stream::listdir(&root).await?;
    let mut selected = format!("/dev/ublkb{device}");
    let mut maximum = 0;
    while let Some(entry) = entries.try_next().await? {
        let name = entry.name().map_err(|_| ErrorKind::InvalidData)?;
        let name = name.to_str().map_err(|_| ErrorKind::InvalidData)?;
        if !name.starts_with(&format!("ublkb{device}p")) {
            continue;
        }
        let path = root.join(name);
        let size =
            wasm_direct_core::fs::read_to_string(&path.join("size")).await?;
        let size = size
            .trim()
            .parse::<u64>()
            .map_err(|_| ErrorKind::InvalidData)?;
        if size > maximum {
            maximum = size;
            selected = format!("/dev/{name}");
        }
    }
    Ok(selected)
}
