use std::{cell::{Cell, RefCell}, collections::BTreeMap, io, sync::Arc};
use clap::Parser;
use polyasm_format::ir::Program;
use polytime_backend_interpret::{InterpretBackend, Prepared};
use polytime_core::{
    backend::Reach,
    capability::{Capabilities, Windows},
    environment::{Calling, Environment},
    ir::{Image as ProgramImage, LinkedBytes},
    plugin::{Plugin, Transforming},
    Result,
};
use polytime_plugin_signal::SignalPlugin;
use wasm_direct_core::error::bail;
use wasm_direct_service_device_smartssd::kernel::{attach, frame, shared};

pub struct Executor<const WORDS: usize> {
    image: Arc<Executable>,
    memory: RefCell<Memory>,
    steps: Cell<u64>,
    entries: Cell<u64>,
    chained: bool,
}

pub struct Executable {
    program: Body,
    data: Vec<u8>,
    words: usize,
    input: usize,
    output: usize,
    stack: usize,
}

enum Body {
    Interpreted(Prepared),
    Kernel(attach::FrameImage),
    Storage(Arc<shared::Image>),
    Native(fn(&[u64], &mut [u64])),
}

struct Memory {
    bytes: Vec<u8>,
    session: Option<attach::FrameSession>,
    storage: Option<shared::Session>,
    registers: [u64; 64],
    windows: Windows,
}

impl Environment for Memory {
    fn capabilities(&self) -> Capabilities {
        Capabilities { windows: self.windows, ..Capabilities::default() }
    }
    fn linear(&mut self) -> &mut [u8] { &mut self.bytes }
    fn registers(&mut self) -> &mut [u64] { &mut self.registers }
    fn enter(&mut self, _record: u32) -> Result<u32> {
        bail!(Unsupported, "owned program execution uses its loaded instructions")
    }
    fn call(&mut self, _calling: Calling<'_>) -> Result<usize> {
        bail!(Unsupported, "owned program execution returns its device commands")
    }
}

impl<const WORDS: usize> Executor<WORDS> {
    pub fn load(bytes: Vec<u8>, relation: Vec<u8>, ordering: &[u16]) -> io::Result<Self> {
        Self::open(Executable::load::<WORDS>(bytes, relation, ordering)?)
    }

    pub fn open(image: Arc<Executable>) -> io::Result<Self> {
        if image.words != WORDS { return Err(io::ErrorKind::InvalidInput.into()); }
        let mut memory = Memory {
            bytes: vec![0; if matches!(image.program, Body::Interpreted(_)) { image.stack + (64 << 10) } else { 0 }], registers: [0; 64],
            session: match &image.program { Body::Kernel(image) => Some(image.session()?), _ => None },
            storage: match &image.program { Body::Storage(image) => Some(image.session()?), _ => None },
            windows: Windows { linear_bytes: image.stack as u64, stack_base: image.stack as u64,
                stack_bytes: 64 << 10, read_only_bytes: image.data.len() as u64,
                max_access_bytes: 64 },
        };
        memory.bytes[..image.data.len()].copy_from_slice(&image.data);
        Ok(Self { image, memory: RefCell::new(memory), steps: Cell::new(0), entries: Cell::new(0),
            chained: std::env::var_os("SIGBPF_OWNED_CHAIN").is_some() })
    }

    pub fn step(&self, input: [u64; WORDS]) -> io::Result<[u64; WORDS]> {
        if let Body::Native(step) = &self.image.program {
            let mut output = [0; WORDS];
            step(&input, &mut output);
            self.steps.set(self.steps.get().saturating_add(1));
            return Ok(output);
        }
        if let Body::Kernel(_) = &self.image.program {
            let mut output = [0; WORDS];
            self.memory.borrow_mut().session.as_mut().ok_or(io::ErrorKind::InvalidData)?
                .invoke_parts(&input, &mut output)?;
            self.steps.set(self.steps.get().saturating_add(1));
            self.entries.set(self.entries.get().saturating_add(1));
            return Ok(output);
        }
        if let Body::Storage(_) = &self.image.program {
            let mut frames = [input];
            self.chain(&mut frames, 56)?;
            return Ok(frames[0]);
        }
        let mut memory = self.memory.borrow_mut();
        memory.registers.fill(0);
        for (word, value) in input.iter().enumerate() {
            let at = self.image.input + word * 8;
            memory.bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
        }
        memory.bytes[self.image.output..self.image.output + WORDS * 8].fill(0);
        memory.registers[0] = self.image.output as u64;
        memory.registers[1] = self.image.input as u64;
        let Body::Interpreted(program) = &self.image.program else { unreachable!() };
        let ran = program.perform_under(Reach::Loaded, &mut *memory, &())
            .map_err(|error| io::Error::other(format!("{error:?}")))?;
        self.steps.set(self.steps.get().saturating_add(ran.steps));
        Ok(std::array::from_fn(|word| {
            let at = self.image.output + word * 8;
            u64::from_le_bytes(memory.bytes[at..at + 8].try_into().unwrap())
        }))
    }

    pub fn activity(&self) -> (&'static str, u64) {
        (match self.image.program { Body::Kernel(_) => "owned_frame_kernel_calls",
            Body::Storage(_) => "owned_frame_storage_calls",
            Body::Native(_) => "owned_frame_native_calls",
            Body::Interpreted(_) => "owned_frame_instructions" }, self.steps.get())
    }

    pub fn chain(&self, frames: &mut [[u64; WORDS]], carried: usize) -> io::Result<()> {
        if frames.is_empty() { return Ok(()); }
        if frames.len() > 8 || carried > WORDS { return Err(io::ErrorKind::InvalidInput.into()); }
        if let Body::Storage(_) = &self.image.program {
            self.memory.borrow_mut().storage.as_mut().ok_or(io::ErrorKind::InvalidData)?
                .invoke(frames, carried)?;
            self.steps.set(self.steps.get().saturating_add(frames.len() as u64));
            self.entries.set(self.entries.get().saturating_add(1));
            return Ok(());
        }
        if let Body::Kernel(_) = &self.image.program {
            self.memory.borrow_mut().session.as_mut().ok_or(io::ErrorKind::InvalidData)?
                .invoke_chain(frames, carried)?;
            self.steps.set(self.steps.get().saturating_add(frames.len() as u64));
            self.entries.set(self.entries.get().saturating_add(1));
            return Ok(());
        }
        for row in 0..frames.len() {
            if row > 0 {
                let (prior, pending) = frames.split_at_mut(row);
                pending[0][..carried].copy_from_slice(&prior[row - 1][..carried]);
            }
            frames[row] = self.step(frames[row])?;
        }
        Ok(())
    }

    pub fn kernel_entries(&self) -> Option<u64> {
        matches!(self.image.program, Body::Kernel(_)).then_some(self.entries.get())
    }

    pub fn chained(&self) -> bool { self.chained }
}

impl Executable {
    pub unsafe fn storage<const WORDS: usize>(path: &std::path::Path, offset: u64,
        count: u32, carried: usize) -> io::Result<Arc<Self>> {
        let image = unsafe { shared::Image::open(path, offset, frame::Layout { words: WORDS, carried }, count) }?;
        Ok(Arc::new(Self { program: Body::Storage(image), data: Vec::new(), words: WORDS,
            input: 0, output: 0, stack: 0 }))
    }

    pub fn native<const WORDS: usize>(step: fn(&[u64], &mut [u64])) -> Arc<Self> {
        Arc::new(Self { program: Body::Native(step), data: Vec::new(), words: WORDS,
            input: 0, output: 0, stack: 0 })
    }

    pub fn retain<const WORDS: usize>(link: std::os::fd::BorrowedFd<'_>) -> io::Result<Arc<Self>> {
        let image = attach::FrameImage::retain(link, WORDS)?;
        Ok(Arc::new(Self { program: Body::Kernel(image), data: Vec::new(), words: WORDS,
            input: 0, output: 0, stack: 0 }))
    }

    pub fn kernel<const WORDS: usize>(bytes: &[u8], relation: &[u8], ordering: &[u16], channel: u32) -> io::Result<Arc<Self>> {
        let device = attach::Device::open(std::path::Path::new("/dev/sigbpf"))?;
        let mut log = vec![0; 4 << 20];
        let image = attach::attach_frame(&device, bytes, relation, channel, WORDS, ordering, &mut log)
            .map_err(|error| io::Error::other(format!("kernel controller registration: {error}: {}",
                String::from_utf8_lossy(&log).trim_end_matches('\0'))))?;
        Ok(Arc::new(Self { program: Body::Kernel(image), data: Vec::new(), words: WORDS,
            input: 0, output: 0, stack: 0 }))
    }

    pub fn load<const WORDS: usize>(bytes: Vec<u8>, relation: Vec<u8>, ordering: &[u16]) -> io::Result<Arc<Self>> {
        let failed = |error| io::Error::other(format!("{error:?}"));
        let mut image = ProgramImage::try_linked(LinkedBytes {
            bytes, heap_end: Some(1 << 20),
        }).map_err(failed)?;
        let entry = image.entry().ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
        let mut settings = vec!["signal".to_owned(), "--signal-frame-record".to_owned(),
            format!("{entry}:{WORDS}:{WORDS}")];
        for (word, &offset) in ordering.iter().enumerate() {
            settings.extend(["--signal-input-order".to_owned(), format!("{entry}:{word}:{offset}")]);
        }
        let signal = SignalPlugin::try_parse_from(settings).map_err(io::Error::other)?;
        let signal = SignalPlugin::from((signal, BTreeMap::from([(entry, relation)])));
        signal.transform(Transforming { ir: &mut image, capabilities: &Capabilities::default() })
            .map_err(failed)?;
        let program = InterpretBackend::default().prepare(&image).map_err(failed)?;
        let input = image.data().len().max(16).next_multiple_of(16);
        let output = input + WORDS * 8;
        let stack = (output + WORDS * 8).next_multiple_of(4096);
        Ok(Arc::new(Self { program: Body::Interpreted(program), data: image.data().to_vec(), words: WORDS, input, output, stack }))
    }
}
