//! Equal-condition copy-transport baseline for the zero-copy comparison.
//!
//! Mirrors the shared-region transport's integrity discipline exactly, one
//! fold pass per side: the producer folds every payload byte into a running
//! whole-stream checksum and publishes it at end of stream; the consumer folds
//! one pass over the bytes it receives and compares at end of stream (the
//! transport's own discipline: both fold a single pass over the payload). The
//! arms differ only in how the payload crosses the process boundary: a pipe or
//! a loopback TCP socket pays the write-in and read-out copies the zero-copy
//! path eliminates. The folds are the transport's: byte-wise scalar 64-bit
//! FNV-1a, or CRC32C (Castagnoli, SSE4.2 hardware path with a software
//! fallback).
//!
//! Frame format per chunk: [len: u64 LE][payload: len bytes].
//! End of stream: len = 0 followed by [fold: u64 LE] (whole-stream fold).
//!
//! Producer:  exp-foldpipe stamp   --fold fnv --chunk-size 65536 < input > sink
//! Consumer:  exp-foldpipe consume --fold fnv --chunk-size 65536 < sink
//! TCP:       consumer `consume --listen 127.0.0.1:PORT`,
//!            producer `stamp --connect 127.0.0.1:PORT < input`.
//! Prepared TCP: consumer `consume --listen-fd FD`, where the parent binds the
//!               listener ahead of the common measured process boundary.

use std::{
    fs::{File, OpenOptions},
    io::{self, BufReader, BufWriter, Read, Write},
    mem,
    net::{TcpListener, TcpStream},
    num::NonZeroUsize,
    os::fd::{AsRawFd, FromRawFd, RawFd},
    path::{Path, PathBuf},
};

use clap::{Parser, ValueEnum};
use wasm_direct_example_cxl_experiments::{
    Fold, consts, die, emit, inherited_fd, run_tag,
};

/// Failure of a transfer buffer request on its way to the OS interface.
///
/// The transfer buffers deepen so the producer's fold and the consumer's fold
/// pipeline instead of running in lock-step. A frame (chunk plus its length
/// word) is slightly larger than the default 64 KiB pipe capacity, which
/// otherwise serializes the two folds and halves throughput: a weak-baseline
/// artifact rather than a property of copy transports. The requested byte
/// count is the same payload window as the application credit bound, and the
/// framing bytes ride inside that one credit. Kernel caps stay observable in
/// the transfer buffer log lines.
#[derive(Debug, PartialEq, Eq)]
enum BufferRequestError {
    ArithmeticOverflow,
    OsArgumentOverflow,
}

/// One transfer buffer as requested and as the kernel granted it.
#[derive(Clone, Debug)]
struct TransportBuffer {
    kind: &'static str,
    endpoint: &'static str,
    direction: &'static str,
    requested: u64,
    effective: u64,
    set_ok: bool,
    nodelay: Option<bool>,
}

fn requested_buffer_bytes(
    chunk: usize,
    buffer_chunks: usize,
) -> Result<::libc::c_int, BufferRequestError> {
    let bytes = chunk
        .checked_mul(buffer_chunks)
        .ok_or(BufferRequestError::ArithmeticOverflow)?;
    ::libc::c_int::try_from(bytes)
        .map_err(|_| BufferRequestError::OsArgumentOverflow)
}

fn buffer_request_or_die(chunk: usize, buffer_chunks: usize) -> ::libc::c_int {
    requested_buffer_bytes(chunk, buffer_chunks).unwrap_or_else(|error| {
        die(format_args!(
            "transport buffer request exceeds the OS interface: \
             chunk={chunk}, chunks={buffer_chunks}, error={error:?}"
        ))
    })
}

fn capture_syscall(result: ::libc::c_int) -> io::Result<::libc::c_int> {
    if result == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

fn syscall_status(result: &io::Result<::libc::c_int>) -> String {
    match result {
        Ok(value) => format!("ok({value})"),
        Err(error) => format!("error({error})"),
    }
}

/// Answers the requested and the granted byte counts as record values.
fn buffer_bytes(
    requested: ::libc::c_int,
    effective: ::libc::c_int,
) -> [u64; 2] {
    [requested, effective].map(|bytes| u64::try_from(bytes).unwrap_or_default())
}

fn deepen_pipe(
    fd: RawFd,
    chunk: usize,
    buffer_chunks: usize,
    endpoint: &'static str,
    direction: &'static str,
) -> TransportBuffer {
    let requested = buffer_request_or_die(chunk, buffer_chunks);
    // SAFETY: `fd` names an open descriptor of this process.
    let set_result = capture_syscall(unsafe {
        ::libc::fcntl(fd, consts::F_SETPIPE_SZ, requested)
    });
    // SAFETY: `fd` names an open descriptor of this process.
    let effective =
        capture_syscall(unsafe { ::libc::fcntl(fd, consts::F_GETPIPE_SZ) })
            .unwrap_or_else(|error| {
                die(format_args!("read effective pipe capacity: {error}"))
            });
    ::wasm_direct_core::tracing::info!(
        "exp-foldpipe: transport-buffer kind=pipe endpoint={endpoint} \
         requested-bytes={requested} set={} effective-bytes={effective}",
        syscall_status(&set_result)
    );
    let [requested, effective] = buffer_bytes(requested, effective);
    TransportBuffer {
        kind: "pipe",
        endpoint,
        direction,
        requested,
        effective,
        set_ok: set_result.is_ok(),
        nodelay: None,
    }
}

/// Answers the byte length of a `c_int` socket option.
fn option_length() -> ::libc::socklen_t {
    ::libc::socklen_t::try_from(mem::size_of::<::libc::c_int>())
        .unwrap_or_default()
}

fn socket_buffer(
    fd: RawFd,
    option: ::libc::c_int,
) -> io::Result<::libc::c_int> {
    let mut value: ::libc::c_int = 0;
    let mut length = option_length();
    // SAFETY: `value` and `length` outlive the call and describe one `c_int`.
    capture_syscall(unsafe {
        ::libc::getsockopt(
            fd,
            consts::SOL_SOCKET,
            option,
            (&raw mut value).cast(),
            &mut length,
        )
    })
    .map(|_| value)
}

fn deepen_socket(
    fd: RawFd,
    chunk: usize,
    buffer_chunks: usize,
    endpoint: &'static str,
    nodelay: bool,
) -> Vec<TransportBuffer> {
    let requested = buffer_request_or_die(chunk, buffer_chunks);
    [("send", consts::SO_SNDBUF), ("receive", consts::SO_RCVBUF)]
        .into_iter()
        .map(|(direction, option)| {
            // SAFETY: `requested` outlives the call and is one `c_int`.
            let set_result = capture_syscall(unsafe {
                ::libc::setsockopt(
                    fd,
                    consts::SOL_SOCKET,
                    option,
                    (&raw const requested).cast(),
                    option_length(),
                )
            });
            let effective = socket_buffer(fd, option).unwrap_or_else(|error| {
                die(format_args!(
                    "read effective TCP {direction} buffer: {error}"
                ))
            });
            ::wasm_direct_core::tracing::info!(
                "exp-foldpipe: transport-buffer kind=tcp endpoint={endpoint} \
                 direction={direction} requested-bytes={requested} set={} \
                 effective-bytes={effective}",
                syscall_status(&set_result)
            );
            let [requested, effective] = buffer_bytes(requested, effective);
            TransportBuffer {
                kind: "tcp",
                endpoint,
                direction,
                requested,
                effective,
                set_ok: set_result.is_ok(),
                nodelay: Some(nodelay),
            }
        })
        .collect()
}

fn configure_tcp(
    socket: &TcpStream,
    chunk: usize,
    buffer_chunks: usize,
    endpoint: &'static str,
) -> Vec<TransportBuffer> {
    let set_nodelay = socket.set_nodelay(true);
    let effective_nodelay = socket
        .nodelay()
        .unwrap_or_else(|error| die(format_args!("read TCP_NODELAY: {error}")));
    ::wasm_direct_core::tracing::info!(
        "exp-foldpipe: transport-option kind=tcp endpoint={endpoint} \
         option=TCP_NODELAY requested=true set={} \
         effective={effective_nodelay}",
        match &set_nodelay {
            Ok(()) => "ok".to_owned(),
            Err(error) => format!("error({error})"),
        }
    );
    let mut buffers = deepen_socket(
        socket.as_raw_fd(),
        chunk,
        buffer_chunks,
        endpoint,
        effective_nodelay,
    );
    if set_nodelay.is_err() {
        for buffer in &mut buffers {
            buffer.set_ok = false;
        }
    }
    buffers
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct StreamResult {
    bytes: u64,
    fold: u64,
}

fn listener_from_inherited_fd(fd: RawFd) -> io::Result<TcpListener> {
    // SAFETY: the caller transfers ownership of the descriptor. Adopting it
    // ahead of the checks also closes it on every error path.
    let listener = unsafe { TcpListener::from_raw_fd(fd) };
    // SAFETY: the listener owns an open descriptor.
    let status_flags = capture_syscall(unsafe {
        ::libc::fcntl(listener.as_raw_fd(), consts::F_GETFL)
    })?;
    if status_flags & consts::O_ACCMODE == consts::O_WRONLY {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "inherited listener descriptor is write-only",
        ));
    }
    // `local_addr` and the later `accept` answer an error for a descriptor
    // other than a listening socket, with zero extra binds.
    listener.local_addr()?;
    Ok(listener)
}

/// Appends the terminal record of one stream side to the file `records`
/// names, or logs it when `records` is absent.
fn emit_terminal(
    records: Option<&Path>,
    run_tag: u64,
    arm: &str,
    role: &str,
    fold_kind: Fold,
    result: StreamResult,
    transport: &TransportBuffer,
) {
    let nodelay = match transport.nodelay {
        Some(value) => value.to_string(),
        None => "na".to_owned(),
    };
    emit(
        records,
        format_args!(
            "EPIPE_TERMINAL v=1 role={role} origin={arm} run_tag={run_tag} observed_bytes={} fold={fold_kind} fold_value={} terminal=success transport={} endpoint={} direction={} requested={} effective={} set_ok={} nodelay={nodelay}",
            result.bytes,
            result.fold,
            transport.kind,
            transport.endpoint,
            transport.direction,
            transport.requested,
            transport.effective,
            transport.set_ok,
        ),
    )
    .unwrap_or_else(|error| die(format_args!("write terminal record: {error}")));
}

fn zeroed_bytes(len: usize, what: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    if bytes.try_reserve_exact(len).is_err() {
        die(format_args!("allocate {len} bytes for {what}"));
    }
    bytes.resize(len, 0);
    bytes
}

fn receive_ack(ack: &mut impl Read, expected: u64) -> u64 {
    let mut encoded = [0u8; 8];
    ack.read_exact(&mut encoded)
        .expect("read credit acknowledgement");
    let observed = u64::from_le_bytes(encoded);
    if observed != expected {
        die("credit acknowledgements skip a frame");
    }
    observed
}

/// Stamps a stream while keeping at most `credit_chunks` payload frames ahead
/// of the consumer when an acknowledgement channel is supplied. The bound
/// holds at the application-frame boundary, independent of kernel pipe and
/// socket buffer sizing.
fn stamp(
    mut input: impl Read,
    mut out: impl Write,
    fold: Fold,
    chunk: usize,
    mut acknowledgements: Option<impl Read>,
    credit_chunks: usize,
) -> StreamResult {
    let credit_chunks = u64::try_from(credit_chunks).unwrap_or(u64::MAX);
    let mut buf = zeroed_bytes(chunk, "sender chunk");
    let mut stream = fold.init();
    let mut sent = 0u64;
    let mut acknowledged = 0u64;
    let mut bytes = 0u64;
    loop {
        // Fill the chunk (short read at end of stream is a short final chunk).
        let mut filled = 0;
        while filled < chunk {
            match input.read(&mut buf[filled..]).expect("read input") {
                0 => break,
                n => filled += n,
            }
        }
        if filled == 0 {
            break;
        }
        if let Some(ack) = &mut acknowledgements {
            while sent - acknowledged >= credit_chunks {
                // A short final frame stays in a user-space writer until a
                // flush, so the flush comes ahead of every credit wait.
                out.flush().expect("flush ahead of credit wait");
                acknowledged = receive_ack(ack, acknowledged + 1);
            }
        }
        let body = &buf[..filled];
        stream = fold.fold(stream, body);
        let encoded_len = u64::try_from(filled)
            .unwrap_or_else(|_| die("frame length exceeds u64"));
        bytes = bytes
            .checked_add(encoded_len)
            .unwrap_or_else(|| die("observed byte counter overflow"));
        out.write_all(&encoded_len.to_le_bytes())
            .expect("write len");
        out.write_all(body).expect("write payload");
        sent = sent
            .checked_add(1)
            .unwrap_or_else(|| die("frame counter overflow"));
        if filled < chunk {
            break;
        }
    }
    out.write_all(&0u64.to_le_bytes()).expect("write eos");
    out.write_all(&stream.to_le_bytes())
        .expect("write stream fold");
    out.flush().expect("flush");
    if let Some(mut ack) = acknowledgements {
        while acknowledged < sent {
            acknowledged = receive_ack(&mut ack, acknowledged + 1);
        }
    }
    StreamResult {
        bytes,
        fold: stream,
    }
}

/// Receives a framed stream and compares its whole-stream fold.
fn consume(
    mut input: impl Read,
    fold: Fold,
    chunk: usize,
    mut acknowledgements: Option<impl Write>,
) -> StreamResult {
    let mut buf = zeroed_bytes(chunk, "receiver chunk");
    let mut head = [0u8; 8];
    let mut stream = fold.init();
    let mut received = 0u64;
    let mut bytes = 0u64;
    loop {
        input.read_exact(&mut head).expect("read frame header");
        let encoded_len = u64::from_le_bytes(head);
        if encoded_len == 0 {
            let mut tail = [0u8; 8];
            input.read_exact(&mut tail).expect("read stream fold");
            if u64::from_le_bytes(tail) != stream {
                ::wasm_direct_core::tracing::warn!(
                    "exp-foldpipe: stream fold mismatch"
                );
                ::std::process::exit(1);
            }
            return StreamResult {
                bytes,
                fold: stream,
            };
        }
        let len = usize::try_from(encoded_len)
            .ok()
            .filter(|&len| len <= buf.len())
            .unwrap_or_else(|| die("frame larger than chunk size"));
        let body = &mut buf[..len];
        input.read_exact(body).expect("read payload");
        stream = fold.fold(stream, body);
        bytes = bytes
            .checked_add(encoded_len)
            .unwrap_or_else(|| die("observed byte counter overflow"));
        received = received
            .checked_add(1)
            .unwrap_or_else(|| die("frame counter overflow"));
        if let Some(ack) = &mut acknowledgements {
            ack.write_all(&received.to_le_bytes())
                .expect("write credit acknowledgement");
            ack.flush().expect("flush credit acknowledgement");
        }
    }
}

/// Stream role of one process.
#[derive(Copy, Clone, ValueEnum)]
enum Mode {
    /// Frame standard input and send it with the whole-stream fold.
    Stamp,
    /// Receive frames and compare the whole-stream fold.
    Consume,
}

/// One side of the copy-transport fold baseline.
#[derive(Parser)]
#[command(about = "Fold a stream across a pipe or a loopback TCP socket")]
struct Arguments {
    /// Stream role.
    #[arg(value_enum)]
    mode: Mode,
    /// Canonical nonzero run tag the terminal record carries.
    #[arg(long, value_parser = run_tag)]
    run_tag: u64,
    /// Payload fold.
    #[arg(long, value_enum, default_value = "fnv")]
    fold: Fold,
    /// Payload bytes per frame.
    #[arg(long, default_value = "65536")]
    chunk_size: NonZeroUsize,
    /// Transfer buffer depth in chunks.
    #[arg(long, default_value = "16")]
    buffer_chunks: NonZeroUsize,
    /// Application credit bound in chunks.
    #[arg(long)]
    credit_chunks: Option<NonZeroUsize>,
    /// Acknowledgement FIFO the pipe producer reads.
    #[arg(long, value_name = "FIFO")]
    ack_read: Option<String>,
    /// Acknowledgement FIFO the pipe consumer writes.
    #[arg(long, value_name = "FIFO")]
    ack_write: Option<String>,
    /// Address the TCP consumer binds.
    #[arg(long, value_name = "ADDR:PORT")]
    listen: Option<String>,
    /// Inherited listening TCP descriptor the consumer adopts.
    #[arg(long, value_parser = inherited_fd)]
    listen_fd: Option<RawFd>,
    /// Address the TCP producer connects to.
    #[arg(long, value_name = "ADDR:PORT")]
    connect: Option<String>,
    /// Frame sink of the pipe producer.
    #[arg(long, default_value = "/dev/stdout")]
    output: PathBuf,
    /// File the terminal records append to; the log when unset.
    #[arg(long)]
    records: Option<PathBuf>,

    /// The log level and export of every event the tool records.
    #[cfg(feature = "tracing")]
    #[command(flatten)]
    runtime: ::wasm_direct_core::RuntimeBuilder,
}

fn main() {
    let Arguments {
        mode,
        run_tag,
        fold,
        chunk_size,
        buffer_chunks,
        credit_chunks,
        ack_read,
        ack_write,
        listen,
        listen_fd,
        connect,
        output: sink,
        records,
        #[cfg(feature = "tracing")]
        runtime,
    } = Arguments::parse();
    #[cfg(feature = "tracing")]
    ::wasm_direct_core::edma::EDMABuilder::observe(runtime.edma.openark);
    let chunk = chunk_size.get();
    let buffer_chunks = buffer_chunks.get();
    let credit_chunks = credit_chunks.map(NonZeroUsize::get);
    let tcp = usize::from(connect.is_some())
        + usize::from(listen.is_some())
        + usize::from(listen_fd.is_some());
    let fifo = ack_read.is_some() || ack_write.is_some();
    if tcp > 1 {
        die("--connect, --listen, and --listen-fd are mutually exclusive");
    }
    if fifo && credit_chunks.is_none() {
        die("an acknowledgement channel requires --credit-chunks");
    }
    if tcp != 0 && fifo {
        die(
            "TCP credits use the connected socket; an acknowledgement FIFO serves the pipe alone",
        );
    }
    let record_all = |arm: &str,
                      role: &str,
                      result: StreamResult,
                      buffers: &[TransportBuffer]| {
        for transport in buffers {
            emit_terminal(
                records.as_deref(),
                run_tag,
                arm,
                role,
                fold,
                result,
                transport,
            );
        }
    };
    match mode {
        Mode::Stamp => {
            let stdin = io::stdin().lock();
            if let Some(addr) = connect {
                let sock = TcpStream::connect(&addr).expect("connect");
                let credits = credit_chunks.unwrap_or(buffer_chunks);
                let buffers = configure_tcp(&sock, chunk, credits, "connect");
                let ack = credit_chunks.map(|_| {
                    sock.try_clone().expect("clone TCP acknowledgement stream")
                });
                let result = stamp(
                    stdin,
                    BufWriter::new(sock),
                    fold,
                    chunk,
                    ack,
                    credit_chunks.unwrap_or(1),
                );
                record_all("tcp", "stamp", result, &buffers);
            } else {
                let sink: File = OpenOptions::new()
                    .write(true)
                    .open(&sink)
                    .unwrap_or_else(|error| {
                        die(format_args!("open {}: {error}", sink.display()))
                    });
                let ack_path = credit_chunks.map(|_| {
                    ack_read.as_deref().unwrap_or_else(|| {
                        die("credited pipe stamp requires --ack-read")
                    })
                });
                if ack_path.is_some() && ack_write.is_some() {
                    die(
                        "pipe stamp takes --ack-read; --ack-write belongs to consume",
                    );
                }
                let buffer = deepen_pipe(
                    sink.as_raw_fd(),
                    chunk,
                    credit_chunks.unwrap_or(buffer_chunks),
                    "stamp",
                    "send",
                );
                let ack = ack_path.map(|path| {
                    OpenOptions::new()
                        .read(true)
                        .open(path)
                        .expect("open acknowledgement FIFO for reading")
                });
                let result = stamp(
                    stdin,
                    BufWriter::new(sink),
                    fold,
                    chunk,
                    ack,
                    credit_chunks.unwrap_or(1),
                );
                record_all("pipe", "stamp", result, &[buffer]);
            }
        }
        Mode::Consume => {
            if listen.is_some() || listen_fd.is_some() {
                let listener = match (listen, listen_fd) {
                    (Some(addr), None) => {
                        TcpListener::bind(&addr).expect("bind")
                    }
                    (None, Some(fd)) => listener_from_inherited_fd(fd)
                        .expect("adopt inherited TCP listener"),
                    _ => unreachable!("listener modes are exclusive"),
                };
                let (sock, _) = listener.accept().expect("accept");
                let credits = credit_chunks.unwrap_or(buffer_chunks);
                let buffers = configure_tcp(&sock, chunk, credits, "accept");
                let ack = credit_chunks.map(|_| {
                    sock.try_clone().expect("clone TCP acknowledgement stream")
                });
                let result = consume(BufReader::new(sock), fold, chunk, ack);
                record_all("tcp", "consume", result, &buffers);
            } else {
                let stdin = io::stdin().lock();
                let ack_path = credit_chunks.map(|_| {
                    ack_write.as_deref().unwrap_or_else(|| {
                        die("credited pipe consume requires --ack-write")
                    })
                });
                if ack_path.is_some() && ack_read.is_some() {
                    die(
                        "pipe consume takes --ack-write; --ack-read belongs to stamp",
                    );
                }
                let buffer = deepen_pipe(
                    stdin.as_raw_fd(),
                    chunk,
                    credit_chunks.unwrap_or(buffer_chunks),
                    "consume",
                    "receive",
                );
                let ack = ack_path.map(|path| {
                    OpenOptions::new()
                        .write(true)
                        .open(path)
                        .expect("open acknowledgement FIFO for writing")
                });
                let result = consume(BufReader::new(stdin), fold, chunk, ack);
                record_all("pipe", "consume", result, &[buffer]);
            }
        }
    }
}
