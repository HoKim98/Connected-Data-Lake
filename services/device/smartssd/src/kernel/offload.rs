// SPDX-License-Identifier: GPL-2.0-or-later
use super::{Registration, attach, frame};
use alloc::{format, vec, vec::Vec};
use std::{
    fs::{File, OpenOptions},
    io,
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, atomic::{AtomicU64, Ordering::{Acquire, Relaxed, Release}}},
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
    scalar: u8,
    memory: u8,
    frame_words: u8,
    frame_stream: bool,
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
            scalar: 0,
            memory: 0,
            frame_words: 0,
            frame_stream: false,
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
            if header[0] == 0xc0
                && &header[8..12] == b"SIGB"
                && header[12] == 5
            {
                remote.scalar |= header[13] & 7;
            }
            if header[0] == 0xc1
                && &header[8..12] == b"SIGM"
                && header[12..15] == [5, 1, 48]
            {
                remote.memory |= header[15] & 7;
            }
            if header[0] == 0xc2 && &header[8..12] == b"SIGF" && header[13] != 0 {
                remote.frame_words = header[12];
                remote.frame_stream = header[14] & 1 != 0;
            }
        }
        if remote.scalar == 0 && remote.memory == 0 && remote.frame_words == 0 {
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
        image: &[u8],
        member: u32,
        declarations: Option<&[u8]>,
        memory: bool,
    ) -> io::Result<RemoteProgram> {
        if (if memory { self.0.memory } else { self.0.scalar }) & (1 << member) == 0 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "sigBPF program ABI",
            ));
        }
        let mut bytes = (if memory { b"SIGM" } else { b"SIGB" }).to_vec();
        bytes.extend_from_slice(&member.to_le_bytes());
        if let Some(declarations) = declarations {
            bytes.extend_from_slice(&((declarations.len() / 176) as u32).to_le_bytes());
            bytes.extend_from_slice(&((image.len() / 8) as u32).to_le_bytes());
            bytes.extend_from_slice(declarations);
        }
        bytes.extend_from_slice(image);
        self.place_bytes(bytes, if memory { 0xc1 } else { 0xc0 })
    }

    fn place_bytes(&self, mut bytes: Vec<u8>, kind: u8) -> io::Result<RemoteProgram> {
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
                u32::from(index) | (u32::from(kind) << 16),
                length,
                0,
                0,
                data.len() as u32,
                (part * self.0.granularity.max(4096)) as u32,
            ];
            command.submit(&self.0.file, ADMIN, data)?;
        }
        let mut command = Command::new(0x88, self.0.namespace);
        if kind == 0xc2 { command.timeout = 900_000; }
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

impl RemoteProgram {
    fn range(&self, namespace: u32, start: u64, length: usize) -> io::Result<u16> {
        let length = u32::try_from(length).map_err(|_| io::ErrorKind::InvalidInput)?;
        let mut data = [0; 32];
        data[..4].copy_from_slice(&namespace.to_le_bytes());
        data[4..8].copy_from_slice(&length.to_le_bytes());
        data[8..16].copy_from_slice(&start.to_le_bytes());
        let mut command = Command::new(0x89, self.remote.namespace);
        command.cdw[1] = 1;
        let id = command.submit(&self.remote.file, ADMIN, &mut data)?;
        u16::try_from(id).ok().filter(|id| *id != 0 && *id != u16::MAX)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "SLM range set identifier"))
    }

    fn release_range(&self, set: u16) -> io::Result<()> {
        let mut command = Command::new(0x89, self.remote.namespace);
        command.cdw[0] = 1 | (u32::from(set) << 16);
        command.submit(&self.remote.file, ADMIN, &mut []).map(|_| ())
    }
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
    _registration: Registration,
    member: u32,
    channel: u32,
}

enum Program {
    Remote(RemoteProgram),
    Local(LocalProgram),
    Frame(attach::FrameImage),
}

pub struct Placement {
    program: Program,
    memory: bool,
    frame: Option<frame::Layout>,
    pub attempts: Vec<(PathBuf, io::Error)>,
}

impl Placement {
    pub fn automatic_frame(image: &[u8], meaning: &[u8], ordering: &[u16], carried: usize,
        endpoints: &[Endpoint], kernel: &Path) -> io::Result<Self> {
        let bytes = frame::Program::encode(image, meaning, ordering, carried)?;
        let layout = frame::Layout { words: ordering.len(), carried };
        let mut attempts = Vec::new();
        for endpoint in endpoints {
            let placed = if usize::from(endpoint.0.frame_words) < ordering.len() {
                Err(io::Error::new(io::ErrorKind::Unsupported, "sigBPF complete program ABI"))
            } else { endpoint.place_bytes(bytes.clone(), 0xc2) };
            match placed {
                Ok(program) => return Ok(Self { program: Program::Remote(program), memory: true,
                    frame: Some(layout), attempts }),
                Err(error) => attempts.push((endpoint.0.path.clone(), error)),
            }
        }
        let device = attach::Device::open(kernel)?;
        let mut log = vec![0; 4 << 20];
        for channel in 1..=65535 {
            log.fill(0);
            match attach::attach_frame(&device, image, meaning, channel, ordering.len(), ordering, &mut log) {
                Ok(image) => return Ok(Self { program: Program::Frame(image), memory: true,
                    frame: Some(layout), attempts }),
                Err(error) if matches!(error.raw_os_error(), Some(libc::EBUSY | libc::EEXIST)) => continue,
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::new(io::ErrorKind::StorageFull, "kernel program channels"))
    }

    pub fn automatic(
        image: &[u8],
        member: u32,
        endpoints: &[Endpoint],
        kernel: &Path,
    ) -> io::Result<Self> {
        Self::place(image, member, None, endpoints, kernel, false)
    }

    pub fn automatic_rows(
        image: &[u8],
        member: u32,
        endpoints: &[Endpoint],
        kernel: &Path,
    ) -> io::Result<Self> {
        Self::place(image, member, None, endpoints, kernel, true)
    }

    pub fn automatic_generated(
        image: &[u8],
        declarations: &[u8],
        endpoints: &[Endpoint],
        kernel: &Path,
    ) -> io::Result<Self> {
        Self::place(image, 2, Some(declarations), endpoints, kernel, false)
    }

    pub fn automatic_generated_rows(
        image: &[u8],
        declarations: &[u8],
        endpoints: &[Endpoint],
        kernel: &Path,
    ) -> io::Result<Self> {
        Self::place(image, 2, Some(declarations), endpoints, kernel, true)
    }

    fn place(
        image: &[u8],
        member: u32,
        declarations: Option<&[u8]>,
        endpoints: &[Endpoint],
        kernel: &Path,
        memory: bool,
    ) -> io::Result<Self> {
        let supported = match (member, declarations) {
            (0 | 1, None) => true,
            (2, Some(rows)) => !rows.is_empty()
                && rows.len().is_multiple_of(176)
                && rows.len() / 176 <= 64,
            _ => false,
        };
        if !supported || image.is_empty() || !image.len().is_multiple_of(8)
            || image.len() / 8 > 65536
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "sigBPF member",
            ));
        }
        let mut attempts = Vec::new();
        for endpoint in endpoints {
            match endpoint.place(image, member, declarations, memory) {
                Ok(program) => {
                    return Ok(Self {
                        program: Program::Remote(program),
                        memory,
                        frame: None,
                        attempts,
                    });
                }
                Err(error) => attempts.push((endpoint.0.path.clone(), error)),
            }
        }
        let device = attach::Device::open(kernel)?;
        let mut log = vec![0; 65536];
        for channel in 1..=65535 {
            let admitted = if let Some(declarations) = declarations {
                attach::attach_generated(&device, image, channel, declarations, &mut log)
                    .map(|image| Registration::Generated { _image: image })
            } else {
                attach::attach(image, member, channel, &mut log).map(Registration::Fixed)
            };
            match admitted {
                Ok(registration) => {
                    return Ok(Self {
                        program: Program::Local(LocalProgram {
                            device,
                            _registration: registration,
                            member,
                            channel,
                        }),
                        memory,
                        frame: None,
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
            Program::Local(_) | Program::Frame(_) => None,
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
            Program::Frame(_) => Err(io::ErrorKind::InvalidInput.into()),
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
            Program::Local(_) | Program::Frame(_) => Ok(()),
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
            work.set = Some(program.range(namespace, start, work.rows.len())?);
        }
        Ok(work)
    }

    /// # Safety
    /// The words map the specified SLM range. Its owners use the returned
    /// atomic channels exclusively until the stream and every port finish.
    pub unsafe fn stream<'a>(&'a self, storage: &'a mut [u64], namespace: u32,
        start: u64, count: u32) -> io::Result<Stream<'a>> {
        let Program::Remote(program) = &self.program else { return Err(io::ErrorKind::Unsupported.into()); };
        let layout = self.frame.ok_or(io::ErrorKind::Unsupported)?;
        let stride = layout.stream_stride().ok_or(io::ErrorKind::InvalidInput)? as u32;
        let length = layout.stream_span(count, stride).ok_or(io::ErrorKind::InvalidInput)?;
        if !program.remote.frame_stream || start & 63 != 0
            || storage.as_ptr().addr() % core::mem::align_of::<AtomicU64>() != 0
            || storage.len() < length / 8 { return Err(io::ErrorKind::InvalidInput.into()); }
        let storage = &mut storage[..length / 8];
        storage.fill(0);
        let set = program.range(namespace, start, length)?;
        // Atomic words retain the original mapping through all borrowed ports.
        let storage = unsafe { core::slice::from_raw_parts(storage.as_ptr().cast::<AtomicU64>(), storage.len()) };
        Ok(Stream { program, storage, set, count, stride, words: layout.words })
    }
}

pub struct Stream<'a> {
    program: &'a RemoteProgram,
    storage: &'a [AtomicU64],
    set: u16,
    count: u32,
    stride: u32,
    words: usize,
}

pub struct StreamRun<'a> {
    program: &'a RemoteProgram,
    stop: &'a AtomicU64,
    set: u16,
    count: u32,
    stride: u32,
}

pub struct StreamStop<'a>(&'a AtomicU64);

impl StreamStop<'_> {
    pub fn stop(&self) { self.0.store(1, Release); }
}

impl Drop for StreamStop<'_> {
    fn drop(&mut self) { self.stop(); }
}

pub struct StreamPort<'a> {
    storage: &'a [AtomicU64],
    stop: &'a AtomicU64,
    words: usize,
    sequence: u64,
    previous: Vec<u64>,
    initialized: u8,
}

impl Stream<'_> {
    pub fn split(&mut self) -> (StreamRun<'_>, Vec<StreamPort<'_>>, StreamStop<'_>) {
        self.storage[0].store(0, Release);
        for slot in self.storage[8..].chunks_exact(self.stride as usize / 8).take(self.count as usize) {
            for word in &slot[..4] { word.store(0, Relaxed); }
        }
        let stop = &self.storage[0];
        let ports = self.storage[8..].chunks_exact(self.stride as usize / 8)
            .take(self.count as usize).map(|storage| StreamPort { storage, stop,
                words: self.words, sequence: 0, previous: vec![0; self.words * 8], initialized: 0 }).collect();
        (StreamRun { program: self.program, stop, set: self.set, count: self.count,
            stride: self.stride }, ports, StreamStop(stop))
    }
}

impl Drop for Stream<'_> {
    fn drop(&mut self) {
        self.storage[0].store(1, Release);
        let _ = self.program.release_range(self.set);
    }
}

impl StreamRun<'_> {
    pub fn run(self) -> io::Result<()> {
        while self.stop.load(Acquire) == 0 {
            let mut command = Command::new(1, self.program.remote.namespace);
            command.cdw2 = u32::from(self.program.index) | (u32::from(self.set) << 16);
            command.cdw = [1, 0, self.count, self.stride | frame::STREAM, 0, 0];
            if let Err(error) = command.submit(&self.program.remote.file, IO, &mut []) {
                self.stop.store(2, Release);
                return Err(error);
            }
        }
        Ok(())
    }
}

impl StreamPort<'_> {
    pub fn invoke<const WORDS: usize>(&mut self, frames: &mut [[u64; WORDS]]) -> io::Result<()> {
        if WORDS != self.words || frames.is_empty() || frames.len() > 8 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if self.stop.load(Acquire) != 0 { return Err(io::ErrorKind::BrokenPipe.into()); }
        self.sequence = self.sequence.checked_add(1).ok_or(io::ErrorKind::InvalidInput)?;
        for (row, input) in frames.iter().enumerate() {
            for (word, value) in input.iter().enumerate() {
                let previous = &mut self.previous[row * WORDS + word];
                if self.initialized & (1 << row) == 0 || *previous != *value {
                    self.storage[4 + row * WORDS * 2 + word].store(*value, Relaxed);
                    *previous = *value;
                }
            }
            self.initialized |= 1 << row;
        }
        self.storage[2].store(frames.len() as u64, Relaxed);
        self.storage[0].store(self.sequence, Release);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let mut spins = 0_u32;
        while self.storage[1].load(Acquire) != self.sequence {
            if self.stop.load(Acquire) != 0 { return Err(io::ErrorKind::BrokenPipe.into()); }
            spins = spins.wrapping_add(1);
            if spins & 1023 == 0 && std::time::Instant::now() >= deadline {
                self.stop.store(2, Release);
                return Err(io::ErrorKind::TimedOut.into());
            }
            std::hint::spin_loop();
        }
        let status = self.storage[3].load(Relaxed);
        if status != 0 { return Err(io::Error::from_raw_os_error(status as i32)); }
        for (row, output) in frames.iter_mut().enumerate() {
            for (word, value) in output.iter_mut().enumerate() {
                *value = self.storage[4 + row * WORDS * 2 + WORDS + word].load(Relaxed);
            }
        }
        Ok(())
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

    pub fn step(&mut self, arguments: [u64; 5]) -> io::Result<u64> {
        let row = self.rows.get_mut(..48).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "signal row extent")
        })?;
        for (bytes, value) in row[..40].chunks_exact_mut(8).zip(arguments) {
            bytes.copy_from_slice(&value.to_le_bytes());
        }
        row[40..48].fill(0);
        self.invoke(1, 48)?;
        Ok(u64::from_le_bytes(self.rows[40..48].try_into().unwrap()))
    }

    pub fn invoke(&mut self, count: u32, stride: u32) -> io::Result<u64> {
        let extent = match self.program.frame {
            Some(layout) => layout.span(count, stride),
            None => super::memory_span(count, stride),
        };
        let Some(length) = extent
            .filter(|length| *length <= self.rows.len()) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "signal row extent",
            ));
        };
        match &self.program.program {
            Program::Frame(image) => image.invoke_memory(&mut self.rows[..length], count, stride,
                self.program.frame.unwrap().carried),
            Program::Local(program) => attach::invoke_memory(
                &program.device,
                program.member,
                program.channel,
                &mut self.rows[..length],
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
            program.release_range(set)?;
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
