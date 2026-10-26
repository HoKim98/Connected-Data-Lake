//! One PolyASM instance owned by the file operation's ePipe.
mod consts;

use alloc::{vec, vec::Vec};
use consts::*;
use polyasm_format::executable::{FLOATING_REGISTERS, REGISTER_SET_WIDTH};
use polytime_backend_interpret::{InterpretBackend, Prepared, Reach};
use polytime_core::{
    capability::{Arch, Capabilities, Windows},
    environment::{Calling, Environment},
    ir::{Image, LinkedBytes},
    portable::abi::{Arguments, Entered, initialize_arguments},
};
use serde_json::json;
use wasm_direct_core::{
    buf::{Buf, BufDyn},
    builtins,
    epipe::{
        ElementResult, ElementState, StaticElement,
        builtins::{FileSink, FileSrc},
        from_value,
    },
    error::{ErrorKind, bail, error},
    fs::{File, FileOptions},
    futures::TryStreamExt,
    path::PathBuf,
    result::Result,
};

// 교시: "해당 명령을 로컬에서 polyasm32/64 타겟으로 오프로딩해
// eDMA + ePipe 조합으로 실행할 수 있어야 한다."
struct Kernel {
    image: Image,
    prepared: Prepared,
    state: State,
}

struct State {
    memory: Vec<u8>,
    registers: [u64; REGISTER_SET_WIDTH],
    floating: [u64; FLOATING_REGISTERS],
}

impl Kernel {
    fn new() -> Result<Self> {
        let image = Image::try_linked(LinkedBytes {
            bytes: MODULE.to_vec(),
            heap_end: Some(CONTEXT_ADDRESS as u64),
        })?;
        let prepared = InterpretBackend::default().prepare(image.program())?;
        let mut memory = vec![0; MEMORY_BYTES];
        memory
            .get_mut(..image.data().len())
            .ok_or(ErrorKind::InvalidData)?
            .copy_from_slice(image.data());
        Ok(Self {
            image,
            prepared,
            state: State {
                memory,
                registers: [0; REGISTER_SET_WIDTH],
                floating: [0; FLOATING_REGISTERS],
            },
        })
    }

    fn run(&mut self, operation: u64, input: &[u8]) -> Result<&[u8]> {
        let entry = self.image.header().entry.ok_or(ErrorKind::InvalidData)?;
        let function = self
            .image
            .program()
            .function_by_record(entry)
            .ok_or(ErrorKind::InvalidData)?;
        self.state.memory[INPUT_ADDRESS..INPUT_ADDRESS + input.len()]
            .copy_from_slice(input);
        initialize_arguments(Arguments {
            entered: Entered {
                function,
                entry: function.start,
            },
            args: &[
                operation,
                CONTEXT_ADDRESS as u64,
                INPUT_ADDRESS as u64,
                input.len() as u64,
                OUTPUT_ADDRESS as u64,
                OUTPUT_BYTES as u64,
            ],
            registers: &mut self.state.registers,
            floating: &mut self.state.floating,
        })
        .map_err(|failure| {
            error!(InvalidData, "file work arguments: {failure}")
        })?;
        self.prepared.perform_under(
            Reach::Entered(entry),
            &mut self.state,
            &(),
        )?;
        let size = usize::try_from(self.state.registers[0])
            .map_err(|_| ErrorKind::InvalidData)?;
        if size == 0
            && matches!(
                operation,
                DECODE_START
                    | DECODE
                    | DECODE_END
                    | ZIP_START
                    | ZIP_STEP
                    | BZIP_START
                    | BZIP
                    | BZIP_END
                    | XZ_START
                    | XZ
                    | XZ_END
            )
        {
            bail!(InvalidData, "file work could not decode the archive stream");
        }
        self.state.memory[OUTPUT_ADDRESS..STACK_BASE]
            .get(..size)
            .ok_or_else(|| {
                error!(InvalidData, "file work result exceeds its output")
            })
    }
}

impl Environment for State {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            arch: Arch::Polyasm32,
            pointer_width: polyasm_format::syscall::PointerWidth::Bits32,
            word_bytes: size_of::<u32>() as u32,
            windows: Windows {
                linear_bytes: MEMORY_BYTES as u64,
                stack_base: STACK_BASE as u64,
                stack_bytes: STACK_BYTES as u64,
                ..Windows::EMPTY
            },
            ..Capabilities::POLYASM64
        }
    }

    fn linear(&mut self) -> &mut [u8] {
        &mut self.memory
    }

    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    fn floats(&mut self) -> Option<&mut [u64]> {
        Some(&mut self.floating)
    }

    fn enter(&mut self, record: u32) -> Result<u32> {
        bail!(InvalidData, "file work requested external record {record}")
    }

    fn call(&mut self, calling: Calling<'_>) -> Result<usize> {
        bail!(
            InvalidData,
            "file work requested host operation {}",
            calling.ordinal
        )
    }
}

// 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
// The filesystem worker owns this instance for the complete command. Its
// existing pipe2 request queue supplies work; the ePipe buffers carry bytes.
pub(super) async fn compress(
    source: &PathBuf,
    destination: &PathBuf,
) -> Result<()> {
    let mut kernel = Kernel::new()?;
    transfer(&mut kernel, GZIP, source, destination).await
}

// 교시: "동일한 바이트코드가 wasm32/64 으로 변환해 실행해야 한다."
pub(super) async fn decompress(
    source: &PathBuf,
    destination: &PathBuf,
) -> Result<()> {
    let mut kernel = Kernel::new()?;
    kernel.run(DECODE_START, &[])?;
    transfer(&mut kernel, DECODE, source, destination).await?;
    kernel.run(DECODE_END, &[])?;
    Ok(())
}

// 교시: "동일한 바이트코드가 wasm32/64 으로 변환해 실행해야 한다."
pub(super) async fn bzip2(
    source: &PathBuf,
    destination: &PathBuf,
) -> Result<()> {
    let mut kernel = Kernel::new()?;
    kernel.run(BZIP_START, &[])?;
    transfer(&mut kernel, BZIP, source, destination).await?;
    kernel.run(BZIP_END, &[])?;
    Ok(())
}

// 교시: "동일한 바이트코드가 wasm32/64 으로 변환해 실행해야 한다."
pub(super) async fn xz(source: &PathBuf, destination: &PathBuf) -> Result<()> {
    let mut kernel = Kernel::new()?;
    kernel.run(XZ_START, &[])?;
    transfer(&mut kernel, XZ, source, destination).await?;
    kernel.run(XZ_END, &[])?;
    Ok(())
}

// 교시: "해당 명령을 로컬에서 polyasm32/64 타겟으로 오프로딩해
// eDMA + ePipe 조합으로 실행할 수 있어야 한다."
pub(super) async fn copy(
    source: &PathBuf,
    destination: &PathBuf,
) -> Result<()> {
    let mut kernel = Kernel::new()?;
    let mut pending = vec![(source.clone(), destination.clone())];
    while let Some((source, destination)) = pending.pop() {
        if builtins::fs::statx(&source).await?.is_dir() {
            builtins::fs::mkdir(&destination, DIRECTORY, true).await?;
            let mut entries = builtins::fs_stream::listdir(&source).await?;
            while let Some(entry) = entries.try_next().await? {
                let name = entry.name().map_err(|_| ErrorKind::InvalidData)?;
                let name = name.to_str().map_err(|_| ErrorKind::InvalidData)?;
                if !matches!(name, "." | "..") {
                    pending.push((source.join(name), destination.join(name)));
                }
            }
        } else {
            transfer(&mut kernel, COPY, &source, &destination).await?;
        }
    }
    Ok(())
}

// 교시: "해당 명령을 로컬에서 polyasm32/64 타겟으로 오프로딩해
// eDMA + ePipe 조합으로 실행할 수 있어야 한다."
// The archive guest requests ranges; eDMA fills the owned ePipe buffers.
pub(super) async fn unzip(
    source: &PathBuf,
    destination: &PathBuf,
) -> Result<()> {
    let mut kernel = Kernel::new()?;
    let mut state = ElementState::<usize>::try_with_capacity(BUFFERS)?;
    state.create_buffer_pool(BUFFER_BYTES, BUFFERS)?;
    let mut buffers: [_; BUFFERS] = state
        .into_bufs()
        .try_into()
        .map_err(|_| ErrorKind::InvalidData)?;
    let source = File::open(source, FileOptions::default().read_only()).await?;
    let result = async {
        let mut sink = FileSink::init(
            &from_value(json!({"path":destination,"mkdir":true}))?,
            &buffers,
            &[],
        )
        .await?;
        let result = async {
            let mut answer = kernel
                .run(ZIP_START, &source.metadata.size.to_le_bytes())?
                .to_vec();
            loop {
                let header =
                    answer.get(..ZIP_RESPONSE).ok_or(ErrorKind::InvalidData)?;
                let offset = u64::from_le_bytes(
                    header[..size_of::<u64>()]
                        .try_into()
                        .map_err(|_| ErrorKind::InvalidData)?,
                );
                let count = u32::from_le_bytes(
                    header[size_of::<u64>()..ZIP_RESPONSE - size_of::<u32>()]
                        .try_into()
                        .map_err(|_| ErrorKind::InvalidData)?,
                ) as usize;
                let kind = u32::from_le_bytes(
                    header[ZIP_RESPONSE - size_of::<u32>()..]
                        .try_into()
                        .map_err(|_| ErrorKind::InvalidData)?,
                );
                match kind {
                    ZIP_READ => {
                        if count == 0
                            || count > INPUT_BYTES
                            || offset
                                .checked_add(count as u64)
                                .is_none_or(|end| end > source.metadata.size)
                        {
                            bail!(
                                InvalidData,
                                "archive range exceeds its source"
                            );
                        }
                        let mut buffer = buffers[0].alloc().await;
                        let mut read = 0;
                        while read < count {
                            let position = i64::try_from(offset + read as u64)
                                .map_err(|_| ErrorKind::InvalidData)?;
                            let part = source
                                .read_buf(
                                    &mut buffer,
                                    position,
                                    (count - read) as u64,
                                )
                                .await?;
                            if part == 0 {
                                bail!(
                                    UnexpectedEof,
                                    "archive range ended early"
                                );
                            }
                            read += part as usize;
                        }
                        answer =
                            kernel.run(ZIP_STEP, buffer.as_slice())?.to_vec();
                    }
                    ZIP_WRITE => {
                        let bytes = answer
                            .get(ZIP_RESPONSE..ZIP_RESPONSE + count)
                            .ok_or(ErrorKind::InvalidData)?;
                        let mut buffer = buffers[0].alloc().await;
                        buffer
                            .try_reserve_assumed(bytes.len())?
                            .copy_from_slice(bytes);
                        sink.call([Some(buffer.freeze())], &mut []).await?;
                        answer = kernel.run(ZIP_STEP, &[])?.to_vec();
                    }
                    ZIP_DONE => break,
                    _ => bail!(
                        InvalidData,
                        "archive work returned an invalid operation"
                    ),
                }
            }
            Ok::<(), wasm_direct_core::error::Error>(())
        }
        .await;
        let closed = sink.call([None], &mut []).await;
        result?;
        closed?;
        Ok::<(), wasm_direct_core::error::Error>(())
    }
    .await;
    let closed = source.close().await;
    result?;
    closed?;
    let output =
        File::open(destination, FileOptions::default().write_only()).await?;
    let flushed = output.flush().await;
    let closed = output.close().await;
    flushed?;
    closed
}

async fn transfer(
    kernel: &mut Kernel,
    operation: u64,
    source: &PathBuf,
    destination: &PathBuf,
) -> Result<()> {
    let mut state = ElementState::<usize>::try_with_capacity(BUFFERS)?;
    state.create_buffer_pool(BUFFER_BYTES, BUFFERS)?;
    let mut buffers: [_; BUFFERS] = state
        .into_bufs()
        .try_into()
        .map_err(|_| ErrorKind::InvalidData)?;
    let mut source = FileSrc::init(
        &from_value(
            json!({"path":source,"chunk-size":INPUT_BYTES.to_string()}),
        )?,
        &[],
        &buffers,
    )
    .await?;
    let mut sink = FileSink::init(
        &from_value(json!({"path":destination,"mkdir":true}))?,
        &buffers,
        &[],
    )
    .await?;
    let result = async {
        loop {
            match source.call([], &mut buffers).await? {
                ElementResult::Ready(input) => {
                    let input_bytes = input.as_slice().to_vec();
                    drop(input);
                    let mut consumed = 0;
                    loop {
                        let bytes =
                            kernel.run(operation, &input_bytes[consumed..])?;
                        let bytes = if matches!(operation, DECODE | BZIP | XZ) {
                            let count = u32::from_le_bytes(
                                bytes
                                    .get(..DECODE_HEADER)
                                    .ok_or(ErrorKind::InvalidData)?
                                    .try_into()
                                    .map_err(|_| ErrorKind::InvalidData)?,
                            ) as usize;
                            if count > input_bytes.len() - consumed {
                                bail!(
                                    InvalidData,
                                    "file work consumed beyond its input"
                                );
                            }
                            consumed += count;
                            let output = &bytes[DECODE_HEADER..];
                            if count == 0 && output.is_empty() {
                                if consumed != input_bytes.len() {
                                    bail!(
                                        InvalidData,
                                        "file work left unread archive bytes"
                                    );
                                }
                                break;
                            }
                            output
                        } else {
                            bytes
                        };
                        if !bytes.is_empty() {
                            let bytes = bytes.to_vec();
                            let mut output = buffers[0].alloc().await;
                            output
                                .try_reserve_assumed(bytes.len())?
                                .copy_from_slice(&bytes);
                            sink.call([Some(output.freeze())], &mut []).await?;
                        }
                        if !matches!(operation, DECODE | BZIP | XZ) {
                            break;
                        }
                    }
                }
                ElementResult::Fuse => break,
                _ => {
                    bail!(InvalidData, "file work source ended without a chunk")
                }
            }
        }
        Ok::<(), wasm_direct_core::error::Error>(())
    }
    .await;
    let closed = sink.call([None], &mut []).await;
    result?;
    closed?;
    let file =
        File::open(destination, FileOptions::default().write_only()).await?;
    let flushed = file.flush().await;
    let closed = file.close().await;
    flushed?;
    closed
}
