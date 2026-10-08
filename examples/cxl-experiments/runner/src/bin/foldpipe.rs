//! Equal-condition copy-transport baseline for the zero-copy comparison.
//!
//! Mirrors the shared-region transport's verification discipline exactly —
//! one integrity-fold pass per side: the producer folds every payload byte
//! into a running whole-stream checksum and publishes it at end of stream;
//! the consumer folds one pass over the bytes it receives and compares at
//! end of stream (the transport's own discipline; see epipe_cxl.rs, "Both
//! fold a single pass over the payload"). The arms differ only in how the
//! payload crosses the process boundary: a pipe or a loopback TCP socket
//! pays the write-in and read-out copies the zero-copy path eliminates.
//! Fold functions match the transport: byte-wise scalar 64-bit FNV-1a, or
//! CRC32C (Castagnoli, SSE4.2 hardware path with a software fallback).
//!
//! Frame format per chunk: [len: u64 LE][payload: len bytes].
//! End of stream: len = 0 followed by [fold: u64 LE] (whole-stream fold).
//!
//! Producer:  exp-foldpipe stamp  --fold fnv --chunk-size 65536 < input > sink
//! Consumer:  exp-foldpipe verify --fold fnv --chunk-size 65536 < sink
//! TCP:       consumer `verify --listen 127.0.0.1:PORT`,
//!            producer `stamp --connect 127.0.0.1:PORT < input`.
//! Prepared TCP: consumer `verify --listen-fd FD`, where the parent binds the
//!               listener before the common measured process boundary.

use std::{
    io::{Read, Write},
    os::fd::{AsRawFd, FromRawFd, RawFd},
};

/// Deepen the transfer buffers so the producer's fold and the consumer's fold
/// pipeline instead of running in lock-step. A frame (chunk plus its length
/// word) is slightly larger than the default 64 KiB pipe capacity, which would
/// otherwise serialize the two folds and halve throughput — a weak-baseline
/// artifact, not a property of copy transports. The requested byte count is
/// the same payload window as the application credit bound; framing bytes do
/// not create an extra credit. Kernel caps remain observable in stderr.
#[derive(Debug, PartialEq, Eq)]
enum BufferRequestError {
    ArithmeticOverflow,
    OsArgumentOverflow,
}

#[derive(Clone, Debug)]
struct TransportEvidence {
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
        die(&format!(
            "transport buffer request does not fit the OS interface: \
             chunk={chunk}, chunks={buffer_chunks}, error={error:?}"
        ))
    })
}

fn capture_syscall(
    result: ::libc::c_int,
) -> Result<::libc::c_int, ::std::io::Error> {
    if result == -1 {
        Err(::std::io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

fn syscall_status(result: &Result<::libc::c_int, ::std::io::Error>) -> String {
    match result {
        Ok(value) => format!("ok({value})"),
        Err(error) => format!("error({error})"),
    }
}

fn pipe_capacity(fd: i32) -> Result<::libc::c_int, ::std::io::Error> {
    capture_syscall(unsafe { ::libc::fcntl(fd, ::libc::F_GETPIPE_SZ) })
}

fn deepen_pipe(
    fd: i32,
    chunk: usize,
    buffer_chunks: usize,
    endpoint: &'static str,
    direction: &'static str,
) -> TransportEvidence {
    let requested = buffer_request_or_die(chunk, buffer_chunks);
    let set_result = capture_syscall(unsafe {
        ::libc::fcntl(fd, ::libc::F_SETPIPE_SZ, requested)
    });
    let effective = pipe_capacity(fd).unwrap_or_else(|error| {
        die(&format!("cannot read effective pipe capacity: {error}"))
    });
    eprintln!(
        "exp-foldpipe: transport-buffer kind=pipe endpoint={endpoint} \
         requested-bytes={requested} set={} effective-bytes={effective}",
        syscall_status(&set_result)
    );
    TransportEvidence {
        kind: "pipe",
        endpoint,
        direction,
        requested: requested as u64,
        effective: effective as u64,
        set_ok: set_result.is_ok(),
        nodelay: None,
    }
}

fn socket_buffer(
    fd: i32,
    option: ::libc::c_int,
) -> Result<::libc::c_int, ::std::io::Error> {
    let mut value: ::libc::c_int = 0;
    let mut length =
        ::std::mem::size_of::<::libc::c_int>() as ::libc::socklen_t;
    capture_syscall(unsafe {
        ::libc::getsockopt(
            fd,
            ::libc::SOL_SOCKET,
            option,
            &mut value as *mut _ as *mut ::libc::c_void,
            &mut length,
        )
    })
    .map(|_| value)
}

fn deepen_socket(
    fd: i32,
    chunk: usize,
    buffer_chunks: usize,
    endpoint: &'static str,
    nodelay: bool,
) -> Vec<TransportEvidence> {
    let requested = buffer_request_or_die(chunk, buffer_chunks);
    let mut evidence = Vec::with_capacity(2);
    for (direction, option) in
        [("send", ::libc::SO_SNDBUF), ("receive", ::libc::SO_RCVBUF)]
    {
        let set_result = capture_syscall(unsafe {
            ::libc::setsockopt(
                fd,
                ::libc::SOL_SOCKET,
                option,
                &requested as *const _ as *const ::libc::c_void,
                ::std::mem::size_of::<::libc::c_int>() as ::libc::socklen_t,
            )
        });
        let effective = socket_buffer(fd, option).unwrap_or_else(|error| {
            die(&format!(
                "cannot read effective TCP {direction} buffer: {error}"
            ))
        });
        eprintln!(
            "exp-foldpipe: transport-buffer kind=tcp endpoint={endpoint} \
             direction={direction} requested-bytes={requested} set={} \
             effective-bytes={effective}",
            syscall_status(&set_result)
        );
        evidence.push(TransportEvidence {
            kind: "tcp",
            endpoint,
            direction,
            requested: requested as u64,
            effective: effective as u64,
            set_ok: set_result.is_ok(),
            nodelay: Some(nodelay),
        });
    }
    evidence
}

fn configure_tcp(
    socket: &::std::net::TcpStream,
    chunk: usize,
    buffer_chunks: usize,
    endpoint: &'static str,
) -> Vec<TransportEvidence> {
    let set_nodelay = socket
        .set_nodelay(true)
        .map(|()| "ok".to_owned())
        .unwrap_or_else(|error| format!("error({error})"));
    let effective_nodelay = socket
        .nodelay()
        .unwrap_or_else(|error| die(&format!("read TCP_NODELAY: {error}")));
    eprintln!(
        "exp-foldpipe: transport-option kind=tcp endpoint={endpoint} \
         option=TCP_NODELAY requested=true set={set_nodelay} \
         effective={effective_nodelay}"
    );
    let mut evidence = deepen_socket(
        socket.as_raw_fd(),
        chunk,
        buffer_chunks,
        endpoint,
        effective_nodelay,
    );
    if set_nodelay != "ok" {
        for record in &mut evidence {
            record.set_ok = false;
        }
    }
    evidence
}

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

fn fnv1a(mut h: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(FNV_PRIME);
    }
    h
}

#[cfg(target_arch = "x86_64")]
fn crc32c_hw_available() -> bool {
    ::std::arch::is_x86_feature_detected!("sse4.2")
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse4.2")]
unsafe fn crc32c_hw(h: u64, bytes: &[u8]) -> u64 {
    use std::arch::x86_64::{_mm_crc32_u64, _mm_crc32_u8};
    let mut crc = u64::from(h as u32);
    let mut chunks = bytes.chunks_exact(8);
    for c in chunks.by_ref() {
        crc = _mm_crc32_u64(crc, u64::from_le_bytes(c.try_into().unwrap()));
    }
    let mut crc32 = crc as u32;
    for &b in chunks.remainder() {
        crc32 = _mm_crc32_u8(crc32, b);
    }
    u64::from(crc32)
}

fn crc32c_sw(h: u64, bytes: &[u8]) -> u64 {
    // Bitwise reflected CRC32C, no tables: the software fallback mirrors the
    // transport's scalar byte-wise property (one pass, no vector state).
    let mut crc = h as u32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0x82f6_3b78 & mask);
        }
    }
    u64::from(crc)
}

fn crc32c(h: u64, bytes: &[u8]) -> u64 {
    #[cfg(target_arch = "x86_64")]
    if crc32c_hw_available() {
        // SAFETY: gated on runtime SSE4.2 detection.
        return unsafe { crc32c_hw(h, bytes) };
    }
    crc32c_sw(h, bytes)
}

#[derive(Copy, Clone, PartialEq)]
enum Fold {
    Fnv,
    Crc32c,
}

impl Fold {
    fn init(self) -> u64 {
        match self {
            Fold::Fnv => FNV_OFFSET,
            Fold::Crc32c => 0xffff_ffff,
        }
    }

    fn fold(self, h: u64, bytes: &[u8]) -> u64 {
        match self {
            Fold::Fnv => fnv1a(h, bytes),
            Fold::Crc32c => crc32c(h, bytes),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Fnv => "fnv",
            Self::Crc32c => "crc32c",
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct StreamResult {
    bytes: u64,
    fold: u64,
}

fn parse_run_tag(tag: &str) -> Option<u64> {
    if tag.is_empty()
        || tag.starts_with('+')
        || (tag.len() > 1 && tag.starts_with('0'))
        || !tag.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    tag.parse().ok().filter(|value| *value != 0)
}

fn parse_inherited_listener_fd(value: &str) -> Option<RawFd> {
    if value.is_empty()
        || value.starts_with('+')
        || (value.len() > 1 && value.starts_with('0'))
        || !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    value
        .parse::<RawFd>()
        .ok()
        .filter(|fd| *fd > ::libc::STDERR_FILENO)
}

fn listener_from_inherited_fd(
    fd: RawFd,
) -> ::std::io::Result<::std::net::TcpListener> {
    // SAFETY: the caller transfers ownership of the descriptor.  Adopting it
    // before validation also guarantees that every error path closes it.
    let listener = unsafe { ::std::net::TcpListener::from_raw_fd(fd) };
    let status_flags = capture_syscall(unsafe {
        ::libc::fcntl(listener.as_raw_fd(), ::libc::F_GETFL)
    })?;
    if status_flags & ::libc::O_ACCMODE == ::libc::O_WRONLY {
        return Err(::std::io::Error::new(
            ::std::io::ErrorKind::InvalidInput,
            "inherited listener descriptor is write-only",
        ));
    }
    // `local_addr` and the later `accept` reject non-socket or non-listening
    // descriptors without a second bind.
    listener.local_addr()?;
    Ok(listener)
}

fn emit_terminal(
    run_tag: u64,
    arm: &str,
    role: &str,
    fold_kind: Fold,
    result: StreamResult,
    transport: &TransportEvidence,
) {
    let nodelay = match transport.nodelay {
        Some(value) => value.to_string(),
        None => "na".to_owned(),
    };
    eprintln!(
        "EPIPE_TERMINAL v=1 role={role} origin={arm} run_tag={run_tag} observed_bytes={} fold={} fold_value={} terminal=success transport={} endpoint={} direction={} requested={} effective={} set_ok={} nodelay={nodelay}",
        result.bytes,
        fold_kind.as_str(),
        result.fold,
        transport.kind,
        transport.endpoint,
        transport.direction,
        transport.requested,
        transport.effective,
        transport.set_ok,
    );
}

fn die(msg: &str) -> ! {
    eprintln!("exp-foldpipe: {msg}");
    ::std::process::exit(2)
}

fn zeroed_bytes(len: usize, what: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    if bytes.try_reserve_exact(len).is_err() {
        die(&format!("cannot allocate {len} bytes for {what}"));
    }
    bytes.resize(len, 0);
    bytes
}

fn receive_ack(ack: &mut dyn Read, expected: u64) -> u64 {
    let mut encoded = [0u8; 8];
    ack.read_exact(&mut encoded)
        .expect("read credit acknowledgement");
    let observed = u64::from_le_bytes(encoded);
    if observed != expected {
        die("credit acknowledgements are not contiguous");
    }
    observed
}

/// Stamps a stream while keeping at most `credit_chunks` payload frames ahead
/// of the verifier when an acknowledgement channel is supplied. The bound is
/// at the application-frame boundary, so it is independent of kernel pipe and
/// socket buffer sizing.
fn stamp(
    mut input: impl Read,
    mut out: impl Write,
    fold: Fold,
    chunk: usize,
    mut acknowledgements: Option<&mut dyn Read>,
    credit_chunks: usize,
) -> StreamResult {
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
        if let Some(ack) = acknowledgements.as_deref_mut() {
            while sent - acknowledged >= credit_chunks as u64 {
                // A short final frame can still reside in a user-space writer;
                // flush before waiting so credit cannot deadlock on buffering.
                out.flush().expect("flush before credit wait");
                acknowledged = receive_ack(ack, acknowledged + 1);
            }
        }
        let body = &buf[..filled];
        stream = fold.fold(stream, body);
        let encoded_len = u64::try_from(filled)
            .unwrap_or_else(|_| die("frame length does not fit u64"));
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
    if let Some(ack) = acknowledgements {
        while acknowledged < sent {
            acknowledged = receive_ack(ack, acknowledged + 1);
        }
    }
    StreamResult {
        bytes,
        fold: stream,
    }
}

fn verify(
    mut input: impl Read,
    fold: Fold,
    chunk: usize,
    mut acknowledgements: Option<&mut dyn Write>,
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
                eprintln!("exp-foldpipe: stream fold mismatch");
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
        if let Some(ack) = acknowledgements.as_deref_mut() {
            ack.write_all(&received.to_le_bytes())
                .expect("write credit acknowledgement");
            ack.flush().expect("flush credit acknowledgement");
        }
    }
}

fn main() {
    let args: Vec<String> =
        wasm_direct_example_base::arguments().into_iter().collect();
    let mode = args.get(1).map(String::as_str);
    let mut fold = Fold::Fnv;
    let mut chunk = 65536usize;
    let mut buffer_chunks = 16usize;
    let mut credit_chunks: Option<usize> = None;
    let mut ack_read: Option<String> = None;
    let mut ack_write: Option<String> = None;
    let mut listen: Option<String> = None;
    let mut listen_fd: Option<RawFd> = None;
    let mut connect: Option<String> = None;
    let mut run_tag: Option<u64> = None;
    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--fold" => {
                i += 1;
                fold = match args.get(i).map(String::as_str) {
                    Some("fnv") => Fold::Fnv,
                    Some("crc32c") => Fold::Crc32c,
                    _ => die("--fold takes fnv or crc32c"),
                };
            }
            "--chunk-size" => {
                i += 1;
                chunk = args
                    .get(i)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or_else(|| die("--chunk-size takes bytes"));
                if chunk == 0 {
                    die("--chunk-size must be positive");
                }
            }
            "--buffer-chunks" => {
                i += 1;
                buffer_chunks =
                    args.get(i).and_then(|s| s.parse().ok()).unwrap_or_else(
                        || die("--buffer-chunks takes a positive integer"),
                    );
                if buffer_chunks == 0 {
                    die("--buffer-chunks must be positive");
                }
            }
            "--credit-chunks" => {
                i += 1;
                let credits =
                    args.get(i).and_then(|s| s.parse().ok()).unwrap_or_else(
                        || die("--credit-chunks takes a positive integer"),
                    );
                if credits == 0 {
                    die("--credit-chunks must be positive");
                }
                credit_chunks = Some(credits);
            }
            "--ack-read" => {
                i += 1;
                ack_read =
                    Some(args.get(i).cloned().unwrap_or_else(|| {
                        die("--ack-read takes a FIFO path")
                    }));
            }
            "--ack-write" => {
                i += 1;
                ack_write =
                    Some(args.get(i).cloned().unwrap_or_else(|| {
                        die("--ack-write takes a FIFO path")
                    }));
            }
            "--listen" => {
                i += 1;
                listen = Some(
                    args.get(i)
                        .cloned()
                        .unwrap_or_else(|| die("--listen takes addr:port")),
                );
            }
            "--listen-fd" => {
                i += 1;
                listen_fd = Some(
                    args.get(i)
                        .and_then(|value| parse_inherited_listener_fd(value))
                        .unwrap_or_else(|| {
                            die("--listen-fd takes a canonical inherited FD greater than 2")
                        }),
                );
            }
            "--connect" => {
                i += 1;
                connect = Some(
                    args.get(i)
                        .cloned()
                        .unwrap_or_else(|| die("--connect takes addr:port")),
                );
            }
            "--run-tag" => {
                i += 1;
                run_tag = Some(
                    args.get(i)
                        .and_then(|value| parse_run_tag(value))
                        .unwrap_or_else(|| {
                            die("--run-tag takes a canonical nonzero u64")
                        }),
                );
            }
            _ => die("unknown flag"),
        }
        i += 1;
    }
    if usize::from(connect.is_some())
        + usize::from(listen.is_some())
        + usize::from(listen_fd.is_some())
        > 1
    {
        die("--connect, --listen, and --listen-fd are mutually exclusive");
    }
    if (ack_read.is_some() || ack_write.is_some()) && credit_chunks.is_none() {
        die("an acknowledgement channel requires --credit-chunks");
    }
    if (connect.is_some() || listen.is_some() || listen_fd.is_some())
        && (ack_read.is_some() || ack_write.is_some())
    {
        die(
            "TCP credits use the connected socket; do not pass an acknowledgement FIFO",
        );
    }
    let run_tag = run_tag.unwrap_or_else(|| die("--run-tag is required"));
    match mode {
        Some("stamp") => {
            let stdin = ::std::io::stdin().lock();
            if let Some(addr) = connect {
                let sock =
                    ::std::net::TcpStream::connect(&addr).expect("connect");
                if let Some(credits) = credit_chunks {
                    let evidence =
                        configure_tcp(&sock, chunk, credits, "connect");
                    let mut ack = sock
                        .try_clone()
                        .expect("clone TCP acknowledgement stream");
                    let result = stamp(
                        stdin,
                        ::std::io::BufWriter::new(sock),
                        fold,
                        chunk,
                        Some(&mut ack),
                        credits,
                    );
                    for transport in &evidence {
                        emit_terminal(
                            run_tag, "tcp", "stamp", fold, result, transport,
                        );
                    }
                } else {
                    let evidence =
                        configure_tcp(&sock, chunk, buffer_chunks, "connect");
                    let result = stamp(
                        stdin,
                        ::std::io::BufWriter::new(sock),
                        fold,
                        chunk,
                        None,
                        1,
                    );
                    for transport in &evidence {
                        emit_terminal(
                            run_tag, "tcp", "stamp", fold, result, transport,
                        );
                    }
                }
            } else {
                let stdout = ::std::io::stdout().lock();
                if let Some(credits) = credit_chunks {
                    let path = ack_read.as_deref().unwrap_or_else(|| {
                        die("credited pipe stamp requires --ack-read")
                    });
                    if ack_write.is_some() {
                        die("pipe stamp accepts --ack-read, not --ack-write");
                    }
                    let evidence = deepen_pipe(
                        stdout.as_raw_fd(),
                        chunk,
                        credits,
                        "stamp",
                        "send",
                    );
                    let mut ack = ::std::fs::OpenOptions::new()
                        .read(true)
                        .open(path)
                        .expect("open acknowledgement FIFO for reading");
                    let result = stamp(
                        stdin,
                        ::std::io::BufWriter::new(stdout),
                        fold,
                        chunk,
                        Some(&mut ack),
                        credits,
                    );
                    emit_terminal(
                        run_tag, "pipe", "stamp", fold, result, &evidence,
                    );
                } else {
                    let evidence = deepen_pipe(
                        stdout.as_raw_fd(),
                        chunk,
                        buffer_chunks,
                        "stamp",
                        "send",
                    );
                    let result = stamp(
                        stdin,
                        ::std::io::BufWriter::new(stdout),
                        fold,
                        chunk,
                        None,
                        1,
                    );
                    emit_terminal(
                        run_tag, "pipe", "stamp", fold, result, &evidence,
                    );
                }
            }
        }
        Some("verify") => {
            if listen.is_some() || listen_fd.is_some() {
                let l = match (listen, listen_fd) {
                    (Some(addr), None) => {
                        ::std::net::TcpListener::bind(&addr).expect("bind")
                    }
                    (None, Some(fd)) => listener_from_inherited_fd(fd)
                        .expect("adopt inherited TCP listener"),
                    _ => unreachable!("listener modes are exclusive"),
                };
                let (sock, _) = l.accept().expect("accept");
                if let Some(credits) = credit_chunks {
                    let evidence =
                        configure_tcp(&sock, chunk, credits, "accept");
                    let mut ack = sock
                        .try_clone()
                        .expect("clone TCP acknowledgement stream");
                    let result = verify(
                        ::std::io::BufReader::new(sock),
                        fold,
                        chunk,
                        Some(&mut ack),
                    );
                    for transport in &evidence {
                        emit_terminal(
                            run_tag, "tcp", "verify", fold, result, transport,
                        );
                    }
                } else {
                    let evidence =
                        configure_tcp(&sock, chunk, buffer_chunks, "accept");
                    let result = verify(
                        ::std::io::BufReader::new(sock),
                        fold,
                        chunk,
                        None,
                    );
                    for transport in &evidence {
                        emit_terminal(
                            run_tag, "tcp", "verify", fold, result, transport,
                        );
                    }
                }
            } else {
                let stdin = ::std::io::stdin().lock();
                if let Some(credits) = credit_chunks {
                    let path = ack_write.as_deref().unwrap_or_else(|| {
                        die("credited pipe verify requires --ack-write")
                    });
                    if ack_read.is_some() {
                        die("pipe verify accepts --ack-write, not --ack-read");
                    }
                    let evidence = deepen_pipe(
                        stdin.as_raw_fd(),
                        chunk,
                        credits,
                        "verify",
                        "receive",
                    );
                    let mut ack = ::std::fs::OpenOptions::new()
                        .write(true)
                        .open(path)
                        .expect("open acknowledgement FIFO for writing");
                    let result = verify(
                        ::std::io::BufReader::new(stdin),
                        fold,
                        chunk,
                        Some(&mut ack),
                    );
                    emit_terminal(
                        run_tag, "pipe", "verify", fold, result, &evidence,
                    );
                } else {
                    let evidence = deepen_pipe(
                        stdin.as_raw_fd(),
                        chunk,
                        buffer_chunks,
                        "verify",
                        "receive",
                    );
                    let result = verify(
                        ::std::io::BufReader::new(stdin),
                        fold,
                        chunk,
                        None,
                    );
                    emit_terminal(
                        run_tag, "pipe", "verify", fold, result, &evidence,
                    );
                }
            }
        }
        _ => die(
            "usage: exp-foldpipe <stamp|verify> --run-tag U64 [--fold fnv|crc32c] [--chunk-size N] [--buffer-chunks N | --credit-chunks N] [--ack-read FIFO | --ack-write FIFO] [--listen A | --listen-fd FD | --connect A]",
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsRawFd;

    use crate::{
        listener_from_inherited_fd, parse_inherited_listener_fd, parse_run_tag,
        requested_buffer_bytes, BufferRequestError,
    };

    #[test]
    fn run_tag_is_canonical_and_nonzero() {
        assert_eq!(parse_run_tag("1"), Some(1));
        assert_eq!(parse_run_tag(&u64::MAX.to_string()), Some(u64::MAX));
        for rejected in ["", "0", "01", "+1", "-1", "1 ", "x"] {
            assert_eq!(parse_run_tag(rejected), None, "{rejected:?}");
        }
    }

    #[test]
    fn inherited_listener_fd_is_canonical_and_adopted_without_rebind() {
        assert_eq!(parse_inherited_listener_fd("3"), Some(3));
        for rejected in ["", "0", "2", "03", "+3", "-1", "3 ", "x"] {
            assert_eq!(parse_inherited_listener_fd(rejected), None);
        }

        let listener = ::std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let duplicate = unsafe { ::libc::dup(listener.as_raw_fd()) };
        assert!(duplicate > ::libc::STDERR_FILENO);
        let inherited = listener_from_inherited_fd(duplicate).unwrap();
        assert_eq!(inherited.local_addr().unwrap(), address);
        let connector = ::std::thread::spawn(move || {
            ::std::net::TcpStream::connect(address).unwrap()
        });
        let (_stream, peer) = inherited.accept().unwrap();
        assert_eq!(peer.ip(), address.ip());
        drop(connector.join().unwrap());

        let file = ::std::fs::File::open("/dev/null").unwrap();
        let non_socket = unsafe { ::libc::dup(file.as_raw_fd()) };
        assert!(listener_from_inherited_fd(non_socket).is_err());
        assert!(file.metadata().is_ok());
    }

    #[test]
    fn buffer_request_uses_runtime_geometry() {
        assert_eq!(requested_buffer_bytes(65_536, 16), Ok(1_048_576));
        assert_eq!(requested_buffer_bytes(16_384, 7), Ok(114_688));
    }

    #[test]
    fn buffer_request_rejects_usize_multiplication_overflow() {
        assert_eq!(
            requested_buffer_bytes(usize::MAX, 2),
            Err(BufferRequestError::ArithmeticOverflow)
        );
    }

    #[test]
    fn buffer_request_rejects_values_outside_os_argument_range() {
        let largest = usize::try_from(::libc::c_int::MAX).unwrap();
        let too_large = largest.checked_add(1).unwrap();
        assert_eq!(
            requested_buffer_bytes(too_large, 1),
            Err(BufferRequestError::OsArgumentOverflow)
        );
    }
}
