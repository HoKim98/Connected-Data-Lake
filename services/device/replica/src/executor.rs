use std::{
    cell::{Cell, RefCell},
    io,
    sync::Arc,
};

use polytime::{
    Runtime,
    backend_aot::AotBackend,
    core::{consts::PAGE, ir::Value, machine::Environment},
    frontend_polyasm::PolyasmFrontend,
    machine_host::HostMachine,
};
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
    words: usize,
    input: usize,
    output: usize,
}

enum Body {
    Interpreted(Vec<u8>, u32),
    Kernel(attach::FrameImage),
    Storage(Arc<shared::Image>),
    Native(fn(&[u64], &mut [u64])),
}

struct Memory {
    machine: Option<HostMachine>,
    session: Option<attach::FrameSession>,
    storage: Option<shared::Session>,
}

impl<const WORDS: usize> Executor<WORDS> {
    pub fn load(bytes: Vec<u8>) -> io::Result<Self> {
        Self::open(Executable::load::<WORDS>(bytes)?)
    }

    pub fn open(image: Arc<Executable>) -> io::Result<Self> {
        if image.words != WORDS {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let memory = Memory {
            machine: match &image.program {
                Body::Interpreted(bytes, _) => Some(Self::machine(bytes)?),
                _ => None,
            },
            session: match &image.program {
                Body::Kernel(image) => Some(image.session()?),
                _ => None,
            },
            storage: match &image.program {
                Body::Storage(image) => Some(image.session()?),
                _ => None,
            },
        };
        Ok(Self {
            image,
            memory: RefCell::new(memory),
            steps: Cell::new(0),
            entries: Cell::new(0),
            chained: std::env::var_os("SIGBPF_OWNED_CHAIN").is_some(),
        })
    }

    fn machine(bytes: &[u8]) -> io::Result<HostMachine> {
        let failed = |error| io::Error::other(format!("{error:?}"));
        let program = polyasm_format::decode(bytes).map_err(failed)?;
        let mut machine = HostMachine::try_from(&program).map_err(failed)?;
        let runtime = Runtime {
            frontend: PolyasmFrontend,
            plugin: (),
            backend: AotBackend,
            placement: (),
        };
        runtime.run(bytes, &mut [&mut machine]).map_err(failed)?;
        machine.grow(1).ok_or(io::ErrorKind::OutOfMemory)?;
        Ok(machine)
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
            self.memory
                .borrow_mut()
                .session
                .as_mut()
                .ok_or(io::ErrorKind::InvalidData)?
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
        let &Body::Interpreted(_, entry) = &self.image.program else {
            unreachable!()
        };
        let machine =
            memory.machine.as_mut().ok_or(io::ErrorKind::InvalidData)?;
        let bytes = machine.memory();
        for (word, value) in input.iter().enumerate() {
            let at = self.image.input + word * 8;
            bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
        }
        bytes[self.image.output..self.image.output + WORDS * 8].fill(0);
        let arguments = [self.image.output, self.image.input]
            .map(|at| Value::I64(at as u64));
        machine
            .enter(entry, &arguments, &mut [])
            .map_err(|error| io::Error::other(format!("{error:?}")))?;
        self.steps.set(self.steps.get().saturating_add(1));
        let bytes = machine.memory();
        Ok(std::array::from_fn(|word| {
            let at = self.image.output + word * 8;
            u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
        }))
    }

    pub fn activity(&self) -> (&'static str, u64) {
        (
            match self.image.program {
                Body::Kernel(_) => "owned_frame_kernel_calls",
                Body::Storage(_) => "owned_frame_storage_calls",
                Body::Native(_) => "owned_frame_native_calls",
                Body::Interpreted(..) => "owned_frame_entries",
            },
            self.steps.get(),
        )
    }

    pub fn chain(
        &self,
        frames: &mut [[u64; WORDS]],
        carried: usize,
    ) -> io::Result<()> {
        if frames.is_empty() {
            return Ok(());
        }
        if frames.len() > 8 || carried > WORDS {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if let Body::Storage(_) = &self.image.program {
            self.memory
                .borrow_mut()
                .storage
                .as_mut()
                .ok_or(io::ErrorKind::InvalidData)?
                .invoke(frames, carried)?;
            self.steps
                .set(self.steps.get().saturating_add(frames.len() as u64));
            self.entries.set(self.entries.get().saturating_add(1));
            return Ok(());
        }
        if let Body::Kernel(_) = &self.image.program {
            self.memory
                .borrow_mut()
                .session
                .as_mut()
                .ok_or(io::ErrorKind::InvalidData)?
                .invoke_chain(frames, carried)?;
            self.steps
                .set(self.steps.get().saturating_add(frames.len() as u64));
            self.entries.set(self.entries.get().saturating_add(1));
            return Ok(());
        }
        for row in 0..frames.len() {
            if row > 0 {
                let (prior, pending) = frames.split_at_mut(row);
                pending[0][..carried]
                    .copy_from_slice(&prior[row - 1][..carried]);
            }
            frames[row] = self.step(frames[row])?;
        }
        Ok(())
    }

    pub fn kernel_entries(&self) -> Option<u64> {
        matches!(self.image.program, Body::Kernel(_))
            .then_some(self.entries.get())
    }

    pub fn chained(&self) -> bool {
        self.chained
    }
}

impl Executable {
    pub unsafe fn storage<const WORDS: usize>(
        path: &std::path::Path,
        offset: u64,
        count: u32,
        carried: usize,
    ) -> io::Result<Arc<Self>> {
        let image = unsafe {
            shared::Image::open(
                path,
                offset,
                frame::Layout {
                    words: WORDS,
                    carried,
                },
                count,
            )
        }?;
        Ok(Arc::new(Self {
            program: Body::Storage(image),
            words: WORDS,
            input: 0,
            output: 0,
        }))
    }

    pub fn native<const WORDS: usize>(
        step: fn(&[u64], &mut [u64]),
    ) -> Arc<Self> {
        Arc::new(Self {
            program: Body::Native(step),
            words: WORDS,
            input: 0,
            output: 0,
        })
    }

    pub fn retain<const WORDS: usize>(
        link: std::os::fd::BorrowedFd<'_>,
    ) -> io::Result<Arc<Self>> {
        let image = attach::FrameImage::retain(link, WORDS)?;
        Ok(Arc::new(Self {
            program: Body::Kernel(image),
            words: WORDS,
            input: 0,
            output: 0,
        }))
    }

    pub fn kernel<const WORDS: usize>(
        bytes: &[u8],
        relation: &[u8],
        ordering: &[u16],
        channel: u32,
    ) -> io::Result<Arc<Self>> {
        let device = attach::Device::open(std::path::Path::new("/dev/sigbpf"))?;
        let mut log = vec![0; 4 << 20];
        let image = attach::attach_frame(
            &device, bytes, relation, channel, WORDS, ordering, &mut log,
        )
        .map_err(|error| {
            io::Error::other(format!(
                "kernel controller registration: {error}: {}",
                String::from_utf8_lossy(&log).trim_end_matches('\0')
            ))
        })?;
        Ok(Arc::new(Self {
            program: Body::Kernel(image),
            words: WORDS,
            input: 0,
            output: 0,
        }))
    }

    pub fn load<const WORDS: usize>(bytes: Vec<u8>) -> io::Result<Arc<Self>> {
        let failed = |error| io::Error::other(format!("{error:?}"));
        let program = polyasm_format::decode(&bytes).map_err(failed)?;
        let entry = program
            .entry
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
        let input =
            usize::try_from(program.pages * PAGE).map_err(io::Error::other)?;
        let output = input + WORDS * 8;
        Ok(Arc::new(Self {
            program: Body::Interpreted(bytes, entry),
            words: WORDS,
            input,
            output,
        }))
    }
}
