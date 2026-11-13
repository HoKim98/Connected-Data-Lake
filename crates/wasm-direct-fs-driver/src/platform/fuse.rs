//! Shared FUSE request dispatcher; platform transports retain native mount
//! ownership.
use crate::{
    consts::{BACKGROUND, MODE_BITS},
    filesystem::{Filesystem, Metadata},
};
use alloc::{
    collections::BTreeMap,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use core::cell::{Cell, RefCell};
use wasm_direct_core::{
    error::{Error, ErrorKind},
    result::Result,
};

fn word(bytes: &[u8], at: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        bytes
            .get(at..at + 4)
            .ok_or(ErrorKind::InvalidData)?
            .try_into()
            .map_err(|_| ErrorKind::InvalidData)?,
    ))
}
fn qword(bytes: &[u8], at: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(
        bytes
            .get(at..at + 8)
            .ok_or(ErrorKind::InvalidData)?
            .try_into()
            .map_err(|_| ErrorKind::InvalidData)?,
    ))
}
fn name(bytes: &[u8]) -> Result<&str> {
    let end = bytes
        .iter()
        .position(|&b| b == 0)
        .ok_or(ErrorKind::InvalidData)?;
    Ok(core::str::from_utf8(&bytes[..end])?)
}
fn put32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}
fn put64(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

pub(super) struct Session {
    darwin: bool,
    filesystem: Filesystem,
    names: RefCell<BTreeMap<u64, String>>,
    next: Cell<u64>,
}
impl Session {
    pub(super) fn new(filesystem: Filesystem, darwin: bool) -> Self {
        Self {
            filesystem,
            darwin,
            names: RefCell::new(BTreeMap::from([(1, String::new())])),
            next: Cell::new(2),
        }
    }

    pub(super) async fn reply(
        &self,
        request: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        if usize::try_from(word(request, 0)?).ok() != Some(request.len()) {
            return Err(ErrorKind::InvalidData.into());
        }
        let unique = qword(request, 8)?;
        let (errno, body) = match self.dispatch(request).await {
            Ok(None) => return Ok(None),
            Ok(Some(body)) => (0, body),
            Err(error) => {
                // 교시: "직접 화면과 로그를 보면서 제어하는 방식만 허용한다."
                #[cfg(feature = "operation-trace")]
                {
                    let message = format!(
                        "FUSE operation {}: {error:?}\n",
                        word(request, 4)?
                    );
                    let _ = wasm_direct_core::builtins::pipe::write(
                        message.as_bytes(),
                        2,
                        message.len() as u64,
                        false,
                    )
                    .await;
                }
                (-i32::from(&error), Vec::new())
            }
        };
        let mut reply = vec![0; 16];
        put32(
            &mut reply,
            0,
            u32::try_from(16 + body.len())
                .map_err(|_| ErrorKind::InvalidData)?,
        );
        reply[4..8].copy_from_slice(&errno.to_le_bytes());
        put64(&mut reply, 8, unique);
        reply.extend(body);
        Ok(Some(reply))
    }

    pub(super) async fn flush(&self) -> Result<()> {
        self.filesystem.flush().await
    }

    fn inode(&self, name: String) -> u64 {
        let mut names = self.names.borrow_mut();
        if let Some((&inode, _)) =
            names.iter().find(|(_, known)| **known == name)
        {
            return inode;
        }
        let inode = self.next.get();
        self.next.set(inode + 1);
        names.insert(inode, name);
        inode
    }

    fn path(&self, inode: u64) -> Result<String> {
        self.names
            .borrow()
            .get(&inode)
            .cloned()
            .ok_or_else(|| ErrorKind::NotFound.into())
    }

    fn child(&self, inode: u64, child: &str) -> Result<String> {
        Filesystem::name(child)?;
        if child.contains('/') || child.is_empty() {
            return Err(ErrorKind::InvalidInput.into());
        }
        let parent = self.path(inode)?;
        Ok(if parent.is_empty() {
            child.to_string()
        } else {
            format!("{parent}/{child}")
        })
    }

    fn attr(&self, inode: u64, metadata: &Metadata) -> Vec<u8> {
        let mut bytes = vec![0; if self.darwin { 104 } else { 88 }];
        put64(&mut bytes, 0, inode);
        put64(&mut bytes, 8, metadata.size);
        put64(&mut bytes, 16, metadata.size.div_ceil(512));
        let seconds =
            u64::try_from(metadata.modified_ms.div_euclid(1000)).unwrap_or(0);
        for at in [24, 32, 40] {
            put64(&mut bytes, at, seconds);
        }
        let shift = if self.darwin {
            put64(
                &mut bytes,
                48,
                u64::try_from(metadata.created_ms.div_euclid(1000))
                    .unwrap_or(0),
            );
            16
        } else {
            0
        };
        put32(
            &mut bytes,
            60 + shift,
            if metadata.directory {
                0o040755
            } else {
                0o100644
            },
        );
        put32(
            &mut bytes,
            64 + shift,
            if metadata.directory { 2 } else { 1 },
        );
        // SAFETY: querying the credentials of this host process owns no
        // pointers.
        put32(&mut bytes, 68 + shift, unsafe { libc::getuid() });
        put32(&mut bytes, 72 + shift, unsafe { libc::getgid() });
        put32(&mut bytes, if self.darwin { 96 } else { 80 }, 4096);
        bytes
    }

    async fn entry(&self, path: String) -> Result<Vec<u8>> {
        let metadata = self.filesystem.metadata(&path).await?;
        let inode = self.inode(path);
        let mut bytes = vec![0; 40];
        put64(&mut bytes, 0, inode);
        put64(&mut bytes, 8, 1);
        bytes.extend(self.attr(inode, &metadata));
        Ok(bytes)
    }

    // 교시: "Windows/Linux 에서의 마운트 빨리 구현해라."
    // Linux STATX carries the same remote metadata in fuse_statx_out.
    #[cfg(target_os = "linux")]
    fn statx(&self, inode: u64, metadata: &Metadata) -> Vec<u8> {
        let mut bytes = vec![0; 288];
        let stat = &mut bytes[32..];
        let mut mask = libc::STATX_TYPE
            | libc::STATX_MODE
            | libc::STATX_NLINK
            | libc::STATX_UID
            | libc::STATX_GID
            | libc::STATX_INO
            | libc::STATX_SIZE
            | libc::STATX_BLOCKS
            | libc::STATX_MTIME;
        put32(stat, 4, 4096);
        put32(stat, 16, if metadata.directory { 2 } else { 1 });
        // SAFETY: querying this host process's credentials owns no pointers.
        put32(stat, 20, unsafe { libc::getuid() });
        put32(stat, 24, unsafe { libc::getgid() });
        let mode: u16 = if metadata.directory {
            0o040755
        } else {
            0o100644
        };
        stat[28..30].copy_from_slice(&mode.to_le_bytes());
        put64(stat, 32, inode);
        put64(stat, 40, metadata.size);
        put64(stat, 48, metadata.size.div_ceil(512));
        for (offset, milliseconds) in
            [(80, metadata.created_ms), (112, metadata.modified_ms)]
        {
            if offset == 80 {
                if milliseconds == 0 {
                    continue;
                }
                mask |= libc::STATX_BTIME;
            }
            stat[offset..offset + 8]
                .copy_from_slice(&milliseconds.div_euclid(1000).to_le_bytes());
            put32(
                stat,
                offset + 8,
                milliseconds.rem_euclid(1000) as u32 * 1_000_000,
            );
        }
        put32(stat, 0, mask);
        bytes
    }

    async fn dispatch(&self, request: &[u8]) -> Result<Option<Vec<u8>>> {
        let opcode = word(request, 4)?;
        let inode = qword(request, 16)?;
        let args = request.get(40..).ok_or(ErrorKind::InvalidData)?;
        let path = self.path(inode).unwrap_or_default();
        let bytes = match opcode {
            26 => {
                // 교시: "Windows/Linux 에서의 마운트 빨리 구현해라."
                // FUSE renegotiates a newer major before exchanging the
                // ordinary version-7 initialization structure.
                if word(args, 0)? > 7 {
                    let mut out = vec![0; 8];
                    put32(&mut out, 0, 7);
                    put32(&mut out, 4, 31);
                    return Ok(Some(out));
                }
                if word(args, 0)? < 7 {
                    return Err(ErrorKind::InvalidData.into());
                }
                let mut out = vec![0; if self.darwin { 24 } else { 64 }];
                put32(&mut out, 0, 7);
                put32(
                    &mut out,
                    4,
                    word(args, 4)?.min(if self.darwin { 19 } else { 31 }),
                );
                put32(&mut out, 8, 1 << 20);
                put32(&mut out, 20, 1 << 20);
                if !self.darwin {
                    put32(&mut out, 24, 1);
                    // 교시: "여기서 성능이란 대역폭과 지연시간을 의미한다."
                    // FUSE_MAX_PAGES keeps a 1 MiB IO in one kernel request.
                    // Negotiate only flags advertised by this kernel.
                    if word(args, 4)? >= 28 {
                        let flags = word(args, 12)? & (1 << 22);
                        put32(&mut out, 12, flags);
                        out[28..30].copy_from_slice(&256u16.to_le_bytes());
                    }
                }
                out[16..18].copy_from_slice(&(BACKGROUND as u16).to_le_bytes());
                out[18..20].copy_from_slice(&24u16.to_le_bytes());
                out
            }
            1 => {
                let path = self.child(inode, name(args)?)?;
                self.entry(path).await?
            }
            // 교시: "모든 기능이 정상 작동하고, 모두 즉각 반응하고,"
            // An interrupt does not need its own reply when the original
            // request keeps running through its ordinary completion.
            2 | 36 | 42 => return Ok(None),
            3 => {
                let metadata = self.filesystem.metadata(&path).await?;
                let mut out = vec![0; 16];
                out.extend(self.attr(inode, &metadata));
                out
            }
            #[cfg(target_os = "linux")]
            52 => {
                let metadata = self.filesystem.metadata(&path).await?;
                self.statx(inode, &metadata)
            }
            4 => {
                let valid = word(args, 0)?;
                if valid & 8 != 0 {
                    self.filesystem.truncate(&path, qword(args, 16)?).await?;
                }
                if valid
                    & !((1 << 0)
                        | (1 << 1)
                        | (1 << 2)
                        | (1 << 3)
                        | (1 << 4)
                        | (1 << 5)
                        | (1 << 6)
                        | (1 << 7)
                        | (1 << 8)
                        | (1 << 9)
                        | (1 << 10)
                        | if self.darwin { 0xF000_0000 } else { 0 })
                    != 0
                {
                    return Err(ErrorKind::InvalidInput.into());
                }
                let mut out = vec![0; 16];
                out.extend(
                    self.attr(inode, &self.filesystem.metadata(&path).await?),
                );
                out
            }
            8 | 9 | 35 => {
                let start = if opcode == 9 { 8 } else { 16 };
                let path = self.child(
                    inode,
                    name(args.get(start..).ok_or(ErrorKind::InvalidData)?)?,
                )?;
                if opcode == 9 {
                    self.filesystem.mkdir(&path).await?;
                } else {
                    // 교시: "당연히 브라우저에서 '마운트'를 누르고
                    // 읽기/쓰기가 잘 작동되는지 검증해야 하며"
                    // fuse_mknod_in carries its mode at 0 and fuse_create_in
                    // at 4; both carry the creator's umask at 8.
                    let mode = word(args, if opcode == 8 { 0 } else { 4 })?
                        & !word(args, 8)?
                        & MODE_BITS;
                    self.filesystem.create(&path, mode).await?;
                }
                let mut out = self.entry(path).await?;
                if opcode == 35 {
                    let mut open = vec![0; 16];
                    put64(&mut open, 0, qword(&out, 0)?);
                    out.extend(open);
                }
                out
            }
            10 | 11 => {
                let child = self.child(inode, name(args)?)?;
                self.filesystem.remove(&child, opcode == 11).await?;
                Vec::new()
            }
            12 | 45 => {
                let target = qword(args, 0)?;
                let start = if opcode == 45 { 16 } else { 8 };
                let flags = if opcode == 45 { word(args, 8)? } else { 0 };
                if flags & !1 != 0 {
                    return Err(ErrorKind::InvalidInput.into());
                }
                let old = name(&args[start..])?;
                let new = name(&args[start + old.len() + 1..])?;
                let from = self.child(inode, old)?;
                let to = self.child(target, new)?;
                if flags == 1 {
                    match self.filesystem.metadata(&to).await {
                        Ok(_) => return Err(ErrorKind::AlreadyExists.into()),
                        Err(error) if *error.kind() == ErrorKind::NotFound => {
                            ()
                        }
                        Err(error) => return Err(error),
                    }
                }
                self.filesystem.rename(&from, &to).await?;
                for known in self.names.borrow_mut().values_mut() {
                    if *known == from || known.starts_with(&format!("{from}/"))
                    {
                        *known = format!("{to}{}", &known[from.len()..]);
                    }
                }
                Vec::new()
            }
            14 | 27 => {
                let flags = word(args, 0)?;
                if flags & 3 != 0 {
                    self.filesystem.writable()?;
                }
                if flags & u32::try_from(libc::O_TRUNC).unwrap_or(0) != 0 {
                    self.filesystem.truncate(&path, 0).await?;
                }
                let mut out = vec![0; 16];
                put64(&mut out, 0, inode);
                out
            }
            15 => {
                self.filesystem
                    .read(&path, qword(args, 8)?, u64::from(word(args, 16)?))
                    .await?
            }
            16 => {
                let length = usize::try_from(word(args, 16)?)
                    .map_err(|_| ErrorKind::InvalidInput)?;
                let bytes =
                    args.get(40..40 + length).ok_or(ErrorKind::InvalidData)?;
                let written = self
                    .filesystem
                    .write(&path, qword(args, 8)?, bytes, false)
                    .await?;
                let mut out = vec![0; 8];
                put32(
                    &mut out,
                    0,
                    u32::try_from(written)
                        .map_err(|_| ErrorKind::InvalidInput)?,
                );
                out
            }
            28 => {
                let offset = usize::try_from(qword(args, 8)?)
                    .map_err(|_| ErrorKind::InvalidInput)?;
                let capacity = usize::try_from(word(args, 16)?)
                    .map_err(|_| ErrorKind::InvalidInput)?;
                let mut entries =
                    vec![(".".to_string(), true), ("..".to_string(), true)];
                entries.extend(self.filesystem.list(&path).await?);
                let mut out = Vec::new();
                for (index, (name, directory)) in
                    entries.into_iter().enumerate().skip(offset)
                {
                    let length = (24 + name.len()).next_multiple_of(8);
                    if out.len() + length > capacity {
                        break;
                    }
                    let id = if name == "." {
                        inode
                    } else if name == ".." {
                        1
                    } else {
                        self.inode(self.child(inode, &name)?)
                    };
                    let start = out.len();
                    out.resize(start + length, 0);
                    put64(&mut out, start, id);
                    put64(
                        &mut out,
                        start + 8,
                        u64::try_from(index + 1).unwrap_or(u64::MAX),
                    );
                    put32(
                        &mut out,
                        start + 16,
                        u32::try_from(name.len()).unwrap_or(0),
                    );
                    put32(&mut out, start + 20, if directory { 4 } else { 8 });
                    out[start + 24..start + 24 + name.len()]
                        .copy_from_slice(name.as_bytes());
                }
                out
            }
            17 => {
                let (total, available) = self.filesystem.capacity().await?;
                let mut out = vec![0; 80];
                put64(&mut out, 0, total / 4096);
                put64(&mut out, 8, available / 4096);
                put64(&mut out, 16, available / 4096);
                put64(&mut out, 24, total / 4096);
                put64(&mut out, 32, available / 4096);
                put32(&mut out, 40, 4096);
                put32(&mut out, 44, 255);
                put32(&mut out, 48, 4096);
                out
            }
            18 | 20 | 25 | 29 | 30 => {
                self.filesystem.flush().await?;
                Vec::new()
            }
            34 => {
                if word(args, 0)? & 2 != 0 {
                    self.filesystem.writable()?;
                }
                Vec::new()
            }
            // 교시: "Windows/Linux 에서의 마운트 빨리 구현해라."
            // Regular files are poll-ready; reads and writes retain their
            // ordinary queue completion semantics.
            #[cfg(target_os = "linux")]
            40 => {
                let events = word(args, 20)?;
                let ready = libc::POLLIN
                    | libc::POLLOUT
                    | libc::POLLRDNORM
                    | libc::POLLWRNORM;
                let mut out = vec![0; 8];
                put32(&mut out, 0, events & ready as u32);
                out
            }
            22 => return Err(Error::from_raw_os_error(libc::ENODATA)),
            23 => {
                if word(args, 0)? == 0 {
                    vec![0; 8]
                } else {
                    Vec::new()
                }
            }
            62 if self.darwin => {
                let metadata = self.filesystem.metadata(&path).await?;
                let mut out = vec![0; 24];
                put64(
                    &mut out,
                    8,
                    u64::try_from(metadata.created_ms.div_euclid(1000))
                        .unwrap_or(0),
                );
                out
            }
            38 => return Ok(None),
            #[cfg(target_os = "macos")]
            _ => return Err(ErrorKind::Unsupported.into()),
            #[cfg(target_os = "linux")]
            _ => return Err(ErrorKind::InvalidInput.into()),
        };
        Ok(Some(bytes))
    }
}
