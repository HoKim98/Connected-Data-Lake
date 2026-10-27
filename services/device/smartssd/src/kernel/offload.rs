// SPDX-License-Identifier: GPL-2.0-or-later
use super::attach;
use alloc::{format, vec, vec::Vec};
use polytime::sigbpf::prelude::*;
use polytime::sigbpf::{Options, SigBpfImage};
use std::{
    fs::{File, OpenOptions},
    io,
    os::fd::{AsFd, AsRawFd, OwnedFd},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

const ADMIN: libc::c_ulong = (3 << 30) | (80 << 16) | 0x4e47;
const IO: libc::c_ulong = (3 << 30) | (80 << 16) | 0x4e48;

#[repr(C)]
#[derive(Default)]
struct Command {
    opcode: u8,
    flags: u8,
    reserved: u16,
    namespace: u32,
    cdw2: u32,
    cdw3: u32,
    metadata: u64,
    address: u64,
    metadata_length: u32,
    length: u32,
    cdw: [u32; 6],
    timeout: u32,
    reserved2: u32,
    result: u64,
}

const _: () = assert!(core::mem::size_of::<Command>() == 80);

impl Command {
    fn new(opcode: u8, namespace: u32) -> Self {
        Self {
            opcode,
            namespace,
            timeout: 30_000,
            ..Self::default()
        }
    }

    fn submit(
        &mut self,
        file: &File,
        operation: libc::c_ulong,
        data: &mut [u8],
    ) -> io::Result<u64> {
        self.address = data.as_mut_ptr() as u64;
        self.length = u32::try_from(data.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "NVMe payload length")
        })?;
        // The ioctl completes while the command and its exclusive payload
        // borrow remain live.
        let status = unsafe {
            libc::ioctl(file.as_raw_fd(), operation, self as *mut Self)
        };
        if status < 0 {
            return Err(io::Error::last_os_error());
        }
        if status != 0 {
            return Err(io::Error::other(format!("NVMe status {status:#06x}")));
        }
        Ok(self.result)
    }
}

struct Remote {
    file: File,
    namespace: u32,
    path: PathBuf,
    granularity: usize,
    scalar: bool,
    memory: bool,
    control: Mutex<()>,
}

impl Remote {
    fn log(&self, id: u8, offset: u64, data: &mut [u8]) -> io::Result<()> {
        let words = u32::try_from(data.len() / 4).unwrap() - 1;
        let mut command = Command::new(2, self.namespace);
        command.cdw = [
            u32::from(id) | (words << 16),
            words >> 16,
            offset as u32,
            (offset >> 32) as u32,
            4 << 24,
            0,
        ];
        command.submit(&self.file, ADMIN, data).map(|_| ())
    }

    fn unload(&self, index: u16) -> io::Result<()> {
        let mut command = Command::new(0x88, self.namespace);
        command.cdw[0] = u32::from(index);
        command.submit(&self.file, ADMIN, &mut [])?;
        command.opcode = 0x85;
        command.cdw[0] |= 1 << 24;
        command.submit(&self.file, ADMIN, &mut []).map(|_| ())
    }
}

/// An exclusively managed Computational Programs namespace. The open-file lock
/// coordinates owners using this API and remains held through every placed
/// program.
pub struct Endpoint(Arc<Remote>);

impl Endpoint {
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        let namespace =
            unsafe { libc::ioctl(file.as_raw_fd(), 0x4e40 as libc::c_ulong) };
        if namespace <= 0 {
            return Err(io::Error::last_os_error());
        }
        let mut command = Command::new(6, namespace as u32);
        command.cdw[0] = 5;
        command.cdw[1] = 4 << 24;
        let mut identity = [0u8; 4096];
        command.submit(&file, ADMIN, &mut identity)?;
        let granularity = 1usize
            .checked_shl(u32::from(identity[16].max(2)))
            .filter(|size| *size <= 1 << 20)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    "program load granularity",
                )
            })?;
        let mut remote = Remote {
            file,
            namespace: namespace as u32,
            path: path.to_path_buf(),
            granularity,
            scalar: false,
            memory: false,
            control: Mutex::new(()),
        };
        let mut header = [0; 32];
        remote.log(0x83, 0, &mut header)?;
        let count = u32::from_le_bytes(header[..4].try_into().unwrap());
        if count > 256 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "program type count",
            ));
        }
        for index in 0..count {
            remote.log(0x83, 32 + u64::from(index) * 32, &mut header)?;
            remote.scalar |= header[0] == 0xc0
                && &header[8..12] == b"SIGB"
                && header[12..14] == [5, 3];
            remote.memory |= header[0] == 0xc1
                && &header[8..12] == b"SIGM"
                && header[12..16] == [5, 1, 48, 3];
        }
        if !remote.scalar && !remote.memory {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "sigBPF program ABI",
            ));
        }
        if unsafe {
            libc::flock(remote.file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB)
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(Arc::new(remote)))
    }

    fn place(
        &self,
        image: &SigBpfImage,
        member: u32,
        memory: bool,
    ) -> io::Result<RemoteProgram> {
        if !(if memory { self.0.memory } else { self.0.scalar }) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "sigBPF program ABI",
            ));
        }
        let _owner = self
            .0
            .control
            .lock()
            .map_err(|_| io::Error::other("program namespace owner"))?;
        let mut row = [0; 64];
        self.0.log(0x82, 0, &mut row)?;
        let count = u32::from_le_bytes(row[..4].try_into().unwrap())
            .min(u32::from(u16::MAX));
        let mut free = None;
        for index in 0..count {
            self.0.log(0x82, 64 + u64::from(index) * 64, &mut row)?;
            if row[0] & 3 == 0 {
                free = Some(index as u16);
                break;
            }
        }
        let index = free.ok_or_else(|| {
            io::Error::new(io::ErrorKind::StorageFull, "program slots")
        })?;
        let mut bytes = (if memory { b"SIGM" } else { b"SIGB" }).to_vec();
        bytes.extend_from_slice(&member.to_le_bytes());
        bytes.extend_from_slice(image.bytes());
        let length = u32::try_from(bytes.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "program image length")
        })?;
        let padded = bytes
            .len()
            .checked_add(self.0.granularity - 1)
            .map(|size| size & !(self.0.granularity - 1))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "program transfer length",
                )
            })?;
        bytes.resize(padded, 0);
        // A Load failure can leave an incomplete image. Ownership starts before
        // submission so every error path retires this previously empty index.
        let program = RemoteProgram {
            remote: self.0.clone(),
            index,
            loaded: true,
        };
        for (part, data) in
            bytes.chunks_mut(self.0.granularity.max(4096)).enumerate()
        {
            let mut command = Command::new(0x85, self.0.namespace);
            command.cdw = [
                u32::from(index) | ((if memory { 0xc1 } else { 0xc0 }) << 16),
                length,
                0,
                0,
                data.len() as u32,
                (part * self.0.granularity.max(4096)) as u32,
            ];
            command.submit(&self.0.file, ADMIN, data)?;
        }
        let mut command = Command::new(0x88, self.0.namespace);
        command.cdw[0] = u32::from(index) | (1 << 16);
        command.submit(&self.0.file, ADMIN, &mut [])?;
        Ok(program)
    }
}

struct RemoteProgram {
    remote: Arc<Remote>,
    index: u16,
    loaded: bool,
}

impl Drop for RemoteProgram {
    fn drop(&mut self) {
        if self.loaded {
            let _ = self.remote.unload(self.index);
        }
    }
}

struct LocalProgram {
    device: attach::Device,
    descriptor: OwnedFd,
    member: u32,
    channel: u32,
}

impl Drop for LocalProgram {
    fn drop(&mut self) {
        let _ = attach::detach(self.descriptor.as_fd());
    }
}

enum Program {
    Remote(RemoteProgram),
    Local(LocalProgram),
}

pub struct Placement {
    program: Program,
    memory: bool,
    pub attempts: Vec<(PathBuf, io::Error)>,
}

impl Placement {
    pub fn automatic(
        image: &SigBpfImage,
        member: u32,
        endpoints: &[Endpoint],
        kernel: &Path,
    ) -> io::Result<Self> {
        Self::place(image, member, endpoints, kernel, false)
    }

    pub fn automatic_rows(
        image: &SigBpfImage,
        member: u32,
        endpoints: &[Endpoint],
        kernel: &Path,
    ) -> io::Result<Self> {
        Self::place(image, member, endpoints, kernel, true)
    }

    fn place(
        image: &SigBpfImage,
        member: u32,
        endpoints: &[Endpoint],
        kernel: &Path,
        memory: bool,
    ) -> io::Result<Self> {
        if member > 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "sigBPF member",
            ));
        }
        let mut attempts = Vec::new();
        for endpoint in endpoints {
            match endpoint.place(image, member, memory) {
                Ok(program) => {
                    return Ok(Self {
                        program: Program::Remote(program),
                        memory,
                        attempts,
                    });
                }
                Err(error) => attempts.push((endpoint.0.path.clone(), error)),
            }
        }
        let device = attach::Device::open(kernel)?;
        let circuit = image.circuit(Options::default()).map_err(|outcome| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("signal circuit status {}", outcome.status),
            )
        })?;
        let mut log = vec![0; 65536];
        for channel in 1..=65535 {
            match attach::attach_circuit(
                &device,
                image.bytes(),
                &circuit,
                member,
                channel,
                image.rules(),
                &mut log,
            ) {
                Ok(descriptor) => {
                    return Ok(Self {
                        program: Program::Local(LocalProgram {
                            device,
                            descriptor,
                            member,
                            channel,
                        }),
                        memory,
                        attempts,
                    });
                }
                Err(error)
                    if matches!(
                        error.raw_os_error(),
                        Some(libc::EBUSY | libc::EEXIST)
                    ) =>
                {
                    continue;
                }
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::StorageFull,
            "kernel program channels",
        ))
    }

    pub fn device(&self) -> Option<(&Path, u16)> {
        match &self.program {
            Program::Remote(program) => {
                Some((&program.remote.path, program.index))
            }
            Program::Local(_) => None,
        }
    }

    pub fn invoke(&self, arguments: [u64; 5]) -> io::Result<u64> {
        if self.memory {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "row program invocation",
            ));
        }
        match &self.program {
            Program::Local(program) => attach::invoke(
                &program.device,
                program.member,
                program.channel,
                arguments,
            ),
            Program::Remote(program) => {
                let mut data = [0; 24];
                for (word, value) in
                    data.chunks_exact_mut(8).zip(&arguments[2..])
                {
                    word.copy_from_slice(&value.to_le_bytes());
                }
                let mut command = Command::new(1, program.remote.namespace);
                command.cdw2 = u32::from(program.index);
                command.cdw = [
                    arguments[0] as u32,
                    (arguments[0] >> 32) as u32,
                    arguments[1] as u32,
                    (arguments[1] >> 32) as u32,
                    0,
                    0,
                ];
                command.submit(&program.remote.file, IO, &mut data)
            }
        }
    }

    pub fn retire(mut self) -> io::Result<()> {
        match &mut self.program {
            Program::Remote(program) => {
                program.remote.unload(program.index)?;
                program.loaded = false;
                Ok(())
            }
            Program::Local(_) => Ok(()),
        }
    }

    pub fn bind<'a>(&'a self, rows: Rows<'a>) -> io::Result<Work<'a>> {
        if !self.memory || rows.bytes.as_ptr().addr() & 7 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "row program binding",
            ));
        }
        let mut work = Work {
            program: self,
            rows: rows.bytes,
            set: None,
        };
        if let Program::Remote(program) = &self.program {
            let (namespace, start) = rows.remote.ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "shared SLM range")
            })?;
            let length = u32::try_from(work.rows.len()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "SLM range length")
            })?;
            let mut data = [0; 32];
            data[..4].copy_from_slice(&namespace.to_le_bytes());
            data[4..8].copy_from_slice(&length.to_le_bytes());
            data[8..16].copy_from_slice(&start.to_le_bytes());
            let mut command = Command::new(0x89, program.remote.namespace);
            command.cdw[1] = 1;
            let id = command.submit(&program.remote.file, ADMIN, &mut data)?;
            work.set = Some(
                u16::try_from(id)
                    .ok()
                    .filter(|id| *id != 0 && *id != u16::MAX)
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "SLM range set identifier",
                        )
                    })?,
            );
        }
        Ok(work)
    }
}

pub struct Rows<'a> {
    bytes: &'a mut [u8],
    remote: Option<(u32, u64)>,
}

impl<'a> Rows<'a> {
    pub fn local(bytes: &'a mut [u8]) -> Self {
        Self {
            bytes,
            remote: None,
        }
    }

    /// # Safety
    /// The slice maps the same storage as the specified SLM namespace range
    /// on the placed endpoint. The caller retains that mapping and excludes
    /// every other accessor until the returned work releases its mutable
    /// borrow.
    pub unsafe fn shared(
        bytes: &'a mut [u8],
        namespace: u32,
        start: u64,
    ) -> Self {
        Self {
            bytes,
            remote: Some((namespace, start)),
        }
    }
}

pub struct Work<'a> {
    program: &'a Placement,
    rows: &'a mut [u8],
    set: Option<u16>,
}

impl Work<'_> {
    pub fn rows(&self) -> &[u8] {
        self.rows
    }

    pub fn rows_mut(&mut self) -> &mut [u8] {
        self.rows
    }

    pub fn invoke(&mut self, count: u32, stride: u32) -> io::Result<u64> {
        if polytime::sigbpf::memory_span(count, stride)
            != Some(self.rows.len())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "signal row extent",
            ));
        }
        match &self.program.program {
            Program::Local(program) => attach::invoke_memory(
                &program.device,
                program.member,
                program.channel,
                self.rows,
                count,
                stride,
            ),
            Program::Remote(program) => {
                let mut command = Command::new(1, program.remote.namespace);
                command.cdw2 = u32::from(program.index)
                    | (u32::from(self.set.unwrap()) << 16);
                command.cdw = [1, 0, count, stride, 0, 0];
                command.submit(&program.remote.file, IO, &mut [])
            }
        }
    }

    fn release(&mut self) -> io::Result<()> {
        if let (Some(set), Program::Remote(program)) =
            (self.set, &self.program.program)
        {
            let mut command = Command::new(0x89, program.remote.namespace);
            command.cdw[0] = 1 | (u32::from(set) << 16);
            command.submit(&program.remote.file, ADMIN, &mut [])?;
            self.set = None;
        }
        Ok(())
    }

    pub fn retire(mut self) -> io::Result<()> {
        self.release()
    }
}

impl Drop for Work<'_> {
    fn drop(&mut self) {
        let _ = self.release();
    }
}
