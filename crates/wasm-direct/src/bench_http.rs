use std::{
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    path::PathBuf,
    time::{Duration, Instant},
};

use clap::Parser;
use dynstat::{CLOCK_ID, TRIAL_SCHEMA, TrialTimer};
use jiff::Timestamp;
use wasm_direct_core::{
    RuntimeBuilder, builtins,
    error::bail,
    primitive::{Primitive, U64Primitive},
    result::Result,
};
use wasm_direct_http::{HttpMethod, Url};
use wasm_direct_s3v4::{Signer, payload_hash};

/// The chunk extension every streaming payload chunk carries.
const CHUNK_SIGNATURE: &str = ";chunk-signature=";

/// The number of hexadecimal digits one `HMAC-SHA256` signature is written
/// with.
const SIGNATURE_LENGTH: usize = 64;

/// The bytes one streaming payload chunk adds around its own data: the
/// signature extension, the two `CRLF`s, and never the length itself.
const CHUNK_OVERHEAD: usize = CHUNK_SIGNATURE.len() + SIGNATURE_LENGTH + 4;

/// The maximum number of headers one response may carry.
const MAX_HEADERS: usize = 64;

/// The number of bytes one header-section read asks for.
const READ_SIZE: u64 = 1 << 16;

/// The `x-amz-content-sha256` value selecting a streaming signed payload.
///
/// The unchanged `services/s3` object routes accept no other payload
/// declaration on a write, so an object write carrying a body defaults to it.
const STREAMING_PAYLOAD: &str = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD";

/// The trailing bytes one chunk of any chunked encoding ends with.
const TRAILING: &[u8; 2] = b"\r\n";

/// Decodes one complete chunked body, if the buffer already holds it.
///
/// Returns the decoded payload and the number of bytes it consumed.
fn decode_chunked(buf: &[u8]) -> Result<Option<(Vec<u8>, usize)>> {
    let mut body = Vec::new();
    let mut offset = 0;
    loop {
        let (header, length) =
            match ::httparse::parse_chunk_size(&buf[offset..]) {
                Ok(::httparse::Status::Complete(parsed)) => parsed,
                Ok(::httparse::Status::Partial) => return Ok(None),
                Err(::httparse::InvalidChunkSize) => {
                    bail!(InvalidData, "invalid HTTP chunk size")
                }
            };
        let start = offset + header;
        let end = match usize::try_from(length) {
            Ok(length) => start + length + TRAILING.len(),
            Err(_) => bail!(InvalidData, "unrepresentable HTTP chunk length"),
        };
        if buf.len() < end {
            return Ok(None);
        }
        if &buf[end - TRAILING.len()..end] != TRAILING {
            bail!(InvalidData, "invalid HTTP chunk trailing")
        }
        if length == 0 {
            return Ok(Some((body, end)));
        }
        body.extend_from_slice(&buf[start..end - TRAILING.len()]);
        offset = end;
    }
}

/// Encodes one payload chunk with its own signature.
fn encode_chunk(signature: &str, data: &[u8]) -> Vec<u8> {
    let header = format!(
        "{length:x}{CHUNK_SIGNATURE}{signature}\r\n",
        length = data.len(),
    );
    let mut chunk =
        Vec::with_capacity(header.len() + data.len() + TRAILING.len());
    chunk.extend_from_slice(header.as_bytes());
    chunk.extend_from_slice(data);
    chunk.extend_from_slice(TRAILING);
    chunk
}

/// Encodes one body as the signed `aws-chunked` payload chunks that continue
/// the seed signature.
fn encode_payload(
    signer: &Signer<'_>,
    seed: &str,
    body: &[u8],
    size: usize,
) -> Vec<Vec<u8>> {
    let mut previous = String::from(seed);
    let mut chunks = Vec::new();
    for data in body.chunks(payload_chunk_size(body.len(), size)) {
        previous = signer.sign_chunk(&previous, data);
        chunks.push(encode_chunk(&previous, data))
    }
    previous = signer.sign_chunk(&previous, &[]);
    chunks.push(encode_chunk(&previous, &[]));
    chunks
}

/// Returns the exact `aws-chunked` length one body is sent with.
///
/// The signature and both `CRLF`s have a fixed width, so the length is known
/// before any chunk is signed. That order matters: the seed signature covers
/// the `content-length` header this returns.
fn encoded_length(body: &[u8], size: usize) -> usize {
    let terminator = hex_digits(0) + CHUNK_OVERHEAD;
    body.chunks(payload_chunk_size(body.len(), size))
        .map(|data| hex_digits(data.len()) + CHUNK_OVERHEAD + data.len())
        .sum::<usize>()
        + terminator
}

/// Returns the number of hexadecimal digits one chunk length is written with.
const fn hex_digits(length: usize) -> usize {
    let mut digits = 1;
    let mut rest = length >> 4;
    while rest != 0 {
        digits += 1;
        rest >>= 4
    }
    digits
}

/// Parses one response header section, if the buffer already holds it.
fn parse_head(buf: &[u8]) -> Result<Option<Head>> {
    let mut headers = [::httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut response = ::httparse::Response::new(&mut headers);
    let offset = match response.parse(buf) {
        Ok(::httparse::Status::Complete(offset)) => offset,
        Ok(::httparse::Status::Partial) => return Ok(None),
        Err(error) => bail!(InvalidData, "invalid HTTP response: {error}"),
    };
    let status = match response.code {
        Some(status) => status,
        None => bail!(InvalidData, "HTTP response has no status code"),
    };

    let mut chunked = false;
    let mut content_length = None;
    for header in response.headers.iter() {
        if header.name.eq_ignore_ascii_case("content-length") {
            let length = str::from_utf8(header.value)
                .ok()
                .and_then(|value| value.trim().parse().ok());
            match length {
                Some(length) => content_length = Some(length),
                None => bail!(InvalidData, "invalid HTTP content length"),
            }
        } else if header.name.eq_ignore_ascii_case("transfer-encoding") {
            chunked |= header.value.eq_ignore_ascii_case(b"chunked")
        }
    }
    Ok(Some(Head {
        chunked,
        content_length,
        offset,
        status,
    }))
}

/// Returns the number of body bytes one payload chunk carries at most.
const fn payload_chunk_size(length: usize, size: usize) -> usize {
    if size != 0 {
        size // the size the caller asked for
    } else if length != 0 {
        length // the whole body reaches one chunk
    } else {
        1 // only the terminating chunk follows an empty body
    }
}

/// The instant one request must have completed by.
#[derive(Copy, Clone, Debug)]
struct Deadline {
    started: Instant,
    timeout: Duration,
}

impl Deadline {
    /// Returns an error once this request has outlived its timeout.
    #[inline]
    fn assert_alive(&self) -> Result<()> {
        self.remaining()?;
        Ok(())
    }

    /// Returns the time this request may still use.
    #[inline]
    fn remaining(&self) -> Result<Duration> {
        match self.timeout.checked_sub(self.started.elapsed()) {
            Some(remaining) if !remaining.is_zero() => Ok(remaining),
            _ => bail!(TimedOut, "the request outlived its timeout"),
        }
    }

    /// Starts one request deadline.
    #[inline]
    fn start(timeout: Duration) -> Self {
        Self {
            started: Instant::now(),
            timeout,
        }
    }
}

/// How one response body is framed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Framing {
    /// The body is one chunked transfer encoding.
    Chunked,
    /// The body ends where the gateway closes the connection.
    Closed,
    /// The body is exactly this many bytes long.
    Sized(usize),
}

/// One parsed response header section.
#[derive(Debug)]
struct Head {
    chunked: bool,
    content_length: Option<u64>,
    offset: usize,
    status: u16,
}

impl Head {
    /// Returns how the body of this response is framed.
    ///
    /// A `HEAD` response and an empty status class carry no body at all, even
    /// where the gateway still declares the length one would have had.
    fn framing(&self, method: &HttpMethod) -> Result<Framing> {
        if *method == HttpMethod::HEAD
            || matches!(self.status, 100..=199 | 204 | 304)
        {
            return Ok(Framing::Sized(0));
        }
        if self.chunked {
            return Ok(Framing::Chunked);
        }
        match self.content_length {
            Some(length) => match usize::try_from(length) {
                Ok(length) => Ok(Framing::Sized(length)),
                Err(_) => {
                    bail!(InvalidData, "unrepresentable HTTP content length")
                }
            },
            None => Ok(Framing::Closed),
        }
    }
}

/// One signed request, encoded once and replayed by every sample.
#[derive(Debug)]
enum Request {
    /// The head and every payload chunk reach the gateway separately, so the
    /// gateway decodes real chunk boundaries instead of one buffered payload.
    Paced {
        head: Vec<u8>,
        segments: Vec<Vec<u8>>,
    },
    /// The whole request reaches the gateway as one transfer.
    Whole { buf: Vec<u8> },
}

impl Request {
    /// Writes the request.
    async fn send(
        &self,
        connection: &mut Connection,
        delay: Duration,
        deadline: &Deadline,
    ) -> Result<()> {
        match self {
            Self::Paced { head, segments } => {
                connection.send(head, deadline)?;
                for segment in segments {
                    if !delay.is_zero() {
                        builtins::time::sleep(delay.min(deadline.remaining()?))
                            .await?;
                        deadline.assert_alive()?
                    }
                    connection.send(segment, deadline)?;
                    deadline.assert_alive()?
                }
            }
            Self::Whole { buf } => connection.send(buf, deadline)?,
        }
        Ok(())
    }
}

/// One keep-alive connection to the measured gateway.
#[derive(Debug)]
struct Connection {
    buf: Vec<u8>,
    stream: TcpStream,
}

impl Connection {
    /// Opens one connection.
    #[inline]
    fn connect(addr: SocketAddr, timeout: Duration) -> Result<Self> {
        let stream = TcpStream::connect_timeout(&addr, timeout)?;
        Ok(Self {
            buf: Vec::new(),
            stream,
        })
    }

    /// Reads at least one more byte into the carry-over buffer.
    fn fill(&mut self, count: u64, deadline: &Deadline) -> Result<()> {
        let mut buf = [0; READ_SIZE as usize];
        let count = count.min(READ_SIZE).to_usize_or_max();
        self.stream.set_read_timeout(Some(deadline.remaining()?))?;
        match self.stream.read(&mut buf[..count])? {
            0 => bail!(UnexpectedEof, "the gateway closed the connection"),
            count => {
                self.buf.extend_from_slice(&buf[..count]);
                Ok(())
            }
        }
    }

    /// Reads exactly one framed response and returns its status and body.
    fn recv(
        &mut self,
        method: &HttpMethod,
        deadline: &Deadline,
    ) -> Result<(u16, Vec<u8>)> {
        // parse the header section
        let head = loop {
            if let Some(head) = parse_head(&self.buf)? {
                break head;
            }
            self.fill(READ_SIZE, deadline)?
        };
        let offset = head.offset;
        let status = head.status;

        // read the body
        let (body, end) = match head.framing(method)? {
            Framing::Chunked => loop {
                if let Some((body, end)) = decode_chunked(&self.buf[offset..])?
                {
                    break (body, offset + end);
                }
                self.fill(READ_SIZE, deadline)?
            },
            Framing::Closed => {
                loop {
                    match self.fill(READ_SIZE, deadline) {
                        Ok(()) => (),
                        Err(error)
                            if *error.kind()
                                == wasm_direct_core::error::ErrorKind::UnexpectedEof =>
                        {
                            break;
                        }
                        Err(error) => return Err(error),
                    }
                }
                (self.buf[offset..].to_vec(), self.buf.len())
            }
            Framing::Sized(length) => {
                let end = offset + length;
                while self.buf.len() < end {
                    let count = (end - self.buf.len()).to_u64();
                    self.fill(count, deadline)?
                }
                (self.buf[offset..end].to_vec(), end)
            }
        };

        // carry the remainder over
        self.buf.drain(..end);
        Ok((status, body))
    }

    /// Writes one whole buffer.
    #[inline]
    fn send(&mut self, mut src: &[u8], deadline: &Deadline) -> Result<()> {
        while !src.is_empty() {
            self.stream.set_write_timeout(Some(deadline.remaining()?))?;
            match self.stream.write(src)? {
                0 => bail!(WriteZero, "the gateway stopped accepting bytes"),
                count => src = &src[count..],
            }
        }
        Ok(())
    }
}

/// Everything one measured request verifies about its response.
#[derive(Debug)]
struct Expectation {
    body: Option<Vec<u8>>,
    bytes: Option<u64>,
    method: HttpMethod,
    status: Option<u16>,
}

impl Expectation {
    /// Returns an error unless the response is the expected one.
    fn assert_matched(&self, status: u16, body: &[u8]) -> Result<()> {
        if let Some(expected) = self.status
            && status != expected
        {
            eprintln!(
                "bench-http: expected status {expected} but got {status}",
            );
            bail!(InvalidData, "unexpected HTTP status: {status}")
        }
        if let Some(expected) = self.body.as_deref()
            && body != expected
        {
            let offset = body
                .iter()
                .zip(expected)
                .position(|(actual, expected)| actual != expected);
            eprintln!(
                "bench-http: expected {expected} response bytes but got \
                 {body}, first differing at {offset:?}",
                expected = expected.len(),
                body = body.len(),
            );
            bail!(InvalidData, "unexpected HTTP response body")
        }
        if self
            .bytes
            .is_some_and(|expected| expected != body.len() as u64)
        {
            bail!(InvalidData, "unexpected HTTP response length")
        }
        Ok(())
    }
}

/// Execute one signed S3 measurement client.
///
/// One invocation replays the same signed request `--warmup` times without
/// measuring it and `--samples` times with a monotonic clock around each, then
/// prints one `key=value` line whose raw timings derive its comparable
/// `median_ns` and whose remaining fields are identical for every gateway
/// serving the same guests.
#[derive(Debug, Parser)]
#[group(skip)]
pub(super) struct Builder {
    /// Gateway address to measure.
    #[arg(long)]
    addr: SocketAddr,

    /// A file whose bytes become the request body.
    #[arg(long)]
    body: Option<PathBuf>,

    /// Splits a streaming request body into payload chunks of this many bytes.
    /// Zero sends the whole body as one chunk.
    #[arg(long, default_value_t = 0)]
    body_chunk_size: usize,

    /// Waits this long before writing each payload chunk header, so the
    /// gateway observes one chunk boundary per transfer.
    #[arg(long, default_value_t = 0)]
    chunk_header_byte_delay_ms: u64,

    /// A file whose bytes the response body must equal.
    #[arg(long)]
    expected_body: Option<PathBuf>,

    /// Exact response length supplied by an independent engine run.
    #[arg(long)]
    expected_response_bytes: Option<u64>,

    /// Canonical request identity published with measured PolyASM evidence.
    #[arg(long)]
    evidence_cell: Option<String>,

    /// Closed workload identity shared by both replacement gateways.
    #[arg(long)]
    evidence_workload: Option<String>,

    /// The status code every response must carry.
    #[arg(long)]
    expected_status: Option<u16>,

    /// The `host` header. Defaults to the measured address.
    #[arg(long)]
    host: Option<String>,

    /// The request method.
    #[arg(long, default_value = "GET")]
    method: HttpMethod,

    /// The request target, including its query string.
    #[arg(long, default_value = "/")]
    path: String,

    /// The access key every request is signed with.
    #[arg(long)]
    s3_access_key: String,

    /// The instant every request is signed at. The value reaches the gateway
    /// verbatim as the `x-amz-date` header.
    #[arg(long)]
    s3_datetime: String,

    /// The `x-amz-content-sha256` declaration. Defaults to the streaming
    /// signed payload for an object write carrying a body, and to the exact
    /// `SHA-256` of the body otherwise.
    #[arg(long)]
    s3_payload_hash: Option<String>,

    /// The signing region.
    #[arg(long, default_value = "us-east-1")]
    s3_region: String,

    /// A file holding the secret key every request is signed with.
    #[arg(long)]
    s3_secret_key_file: PathBuf,

    /// The signing service.
    #[arg(long, default_value = "s3")]
    s3_service: String,

    /// The number of measured requests.
    #[arg(long, default_value_t = 1)]
    samples: usize,

    /// Fails a request that outlives this many milliseconds.
    #[arg(long, default_value_t = 30_000)]
    timeout_ms: u64,

    /// Writes every payload chunk as its own transfer, so the request body
    /// reaches the gateway with S3's chunked transfer encoding rather than as
    /// one buffered payload.
    #[arg(long)]
    transfer_encoding_chunked: bool,

    /// The number of unmeasured requests run first.
    #[arg(long, default_value_t = 0)]
    warmup: usize,
}

impl Builder {
    /// Signs and encodes the request every sample replays.
    fn build(
        &self,
        signer: &Signer<'_>,
        host: &str,
        body: &[u8],
        hash: &str,
        evidence_cell: Option<&str>,
        expected_status: Option<u16>,
        expected_response_bytes: Option<u64>,
        evidence_workload: Option<&str>,
    ) -> Request {
        // declare the payload
        let streaming = hash == STREAMING_PAYLOAD;
        let content_length = match streaming {
            true => encoded_length(body, self.body_chunk_size),
            false => body.len(),
        };
        let content_length = content_length.to_string();
        let decoded_length = body.len().to_string();
        let expected_status = expected_status.map(|status| status.to_string());
        let expected_response_bytes =
            expected_response_bytes.map(|bytes| bytes.to_string());
        let mut headers = vec![
            ("content-length", content_length.as_str()),
            ("host", host),
            ("x-amz-content-sha256", hash),
            ("x-amz-date", self.s3_datetime.as_str()),
        ];
        if streaming {
            headers.push(("content-encoding", "aws-chunked"));
            headers
                .push(("x-amz-decoded-content-length", decoded_length.as_str()))
        }
        if let Some(cell) = evidence_cell {
            headers.push(("x-polyasm-evidence-cell", cell))
        }
        if let Some(workload) = evidence_workload {
            headers.push(("x-polyasm-evidence-workload", workload))
        }
        if let Some(status) = expected_status.as_deref() {
            headers.push(("x-polyasm-expected-status", status))
        }
        if let Some(bytes) = expected_response_bytes.as_deref() {
            headers.push(("x-polyasm-expected-response-bytes", bytes))
        }
        headers.sort_unstable();

        // sign
        let url = Url::from_parts("http", host, &self.path);
        let signature = signer.sign_request(&url, &self.method, &headers, hash);

        // compose the head
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\n",
            method = self.method,
            path = self.path,
        )
        .into_bytes();
        for (name, value) in &headers {
            head.extend_from_slice(format!("{name}: {value}\r\n").as_bytes())
        }
        head.extend_from_slice(
            format!("authorization: {}\r\n\r\n", signature.authorization())
                .as_bytes(),
        );

        // compose the payload
        let segments = match streaming {
            true => encode_payload(
                signer,
                signature.signature(),
                body,
                self.body_chunk_size,
            ),
            false if body.is_empty() => Vec::new(),
            false => vec![body.to_vec()],
        };
        if self.transfer_encoding_chunked || self.chunk_header_byte_delay_ms > 0
        {
            return Request::Paced { head, segments };
        }
        let mut buf = head;
        for segment in segments {
            buf.extend_from_slice(&segment)
        }
        Request::Whole { buf }
    }

    pub(super) fn handle(self, rt: RuntimeBuilder) -> Result<()> {
        // validate
        if self.samples == 0 {
            bail!(InvalidInput, "cannot measure zero samples")
        }
        if self
            .evidence_cell
            .as_deref()
            .is_some_and(|cell| !canonical_evidence_cell(cell))
        {
            bail!(InvalidInput, "invalid PolyASM evidence cell")
        }
        if self.evidence_workload.as_deref().is_some_and(|workload| {
            !matches!(workload, "get-http" | "log-filter-http" | "s3")
        }) {
            bail!(InvalidInput, "invalid replacement workload")
        }
        // load the fixed inputs
        let body = match self.body.as_ref() {
            Some(path) => fs::read(path)?,
            None => Vec::new(),
        };
        let expectation = Expectation {
            body: match self.expected_body.as_ref() {
                Some(path) => Some(fs::read(path)?),
                None => None,
            },
            bytes: self.expected_response_bytes,
            method: self.method,
            status: self.expected_status,
        };
        let secret_key = fs::read_to_string(&self.s3_secret_key_file)?;
        let host = match self.host.as_ref() {
            Some(host) => host.clone(),
            None => self.addr.to_string(),
        };

        // sign and encode once, so no sample pays for the signature
        let signer = Signer {
            access_key: &self.s3_access_key,
            datetime: self.s3_datetime.parse::<Timestamp>()?,
            region: &self.s3_region,
            secret_key: &secret_key,
            service: &self.s3_service,
        };
        let hash = match self.s3_payload_hash.as_ref() {
            Some(hash) => hash.clone(),
            None if !body.is_empty()
                && (self.method == HttpMethod::PUT
                    || self.method == HttpMethod::POST
                        && self
                            .path
                            .rsplit_once('?')
                            .is_some_and(|(_, query)| query == "uploads")) =>
            {
                STREAMING_PAYLOAD.into()
            }
            None => payload_hash(&body),
        };
        let warmup_request = self.build(
            &signer,
            &host,
            &body,
            &hash,
            None,
            self.expected_status,
            self.expected_response_bytes,
            self.evidence_workload.as_deref(),
        );
        let measured_request = self.build(
            &signer,
            &host,
            &body,
            &hash,
            self.evidence_cell.as_deref(),
            self.expected_status,
            self.expected_response_bytes,
            self.evidence_workload.as_deref(),
        );

        // measure
        let addr = self.addr;
        let delay = Duration::from_millis(self.chunk_header_byte_delay_ms);
        let timeout = Duration::from_millis(self.timeout_ms);
        let warmup = self.warmup;
        let samples = self.samples;
        let (observed, response, elapsed) = rt.try_block_on(async move {
            let mut connection = Connection::connect(addr, timeout)?;
            let mut observed = 0;
            let mut response = Vec::new();
            let mut timings = Vec::with_capacity(samples);
            for sample in 0..warmup + samples {
                let deadline = Deadline::start(timeout);
                let request = match sample < warmup {
                    true => &warmup_request,
                    false => &measured_request,
                };
                let timer = match sample >= warmup {
                    true => Some(TrialTimer::start()?),
                    false => None,
                };
                request.send(&mut connection, delay, &deadline).await?;
                deadline.assert_alive()?;
                let (status, body) =
                    connection.recv(&expectation.method, &deadline)?;
                deadline.assert_alive()?;
                expectation.assert_matched(status, &body)?;

                if let Some(timer) = timer {
                    timings.push(timer.stop()?)
                }
                observed = status;
                response = body
            }
            drop(connection);
            Ok((observed, response, timings))
        })?;

        // report
        let intervals = elapsed
            .iter()
            .map(|timing| {
                format!(
                    "{}:{}:{}",
                    timing.start_ns, timing.stop_ns, timing.elapsed_ns,
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        let mut elapsed = elapsed
            .iter()
            .map(|timing| timing.elapsed_ns)
            .collect::<Vec<_>>();
        let raw = elapsed
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(",");
        elapsed.sort_unstable();
        println!(
            "evidence_cell={evidence_cell} method={method} path={path} body_bytes={body_bytes} \
             body_chunk_bytes={body_chunk_bytes} \
             chunk_header_byte_delay_ms={delay} warmup={warmup} \
             samples={samples} status={status} \
             response_bytes={response_bytes} \
             raw_ns={raw} median_ns={median} \
             min_ns={min} max_ns={max}",
            method = self.method,
            evidence_cell = self.evidence_cell.as_deref().unwrap_or("-"),
            path = self.path,
            body_bytes = body.len(),
            body_chunk_bytes = self.body_chunk_size,
            delay = self.chunk_header_byte_delay_ms,
            status = observed,
            response_bytes = response.len(),
            raw = raw,
            median = elapsed[elapsed.len() / 2],
            min = elapsed[0],
            max = elapsed[elapsed.len() - 1],
        );
        if let Some(workload) = self.evidence_workload.as_deref() {
            println!(
                "WASM_REPLACEMENT_TIMING schema=wasm-replacement-timing-v1 \
                 integrity=verified workload={workload} engine_client=shared \
                 evidence_cell={} timing_schema={TRIAL_SCHEMA} clock={CLOCK_ID} \
                 raw_intervals={intervals}",
                self.evidence_cell.as_deref().unwrap_or("-"),
            )
        }
        Ok(())
    }
}

fn canonical_evidence_cell(cell: &str) -> bool {
    cell.as_bytes()
        .first()
        .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        && cell.as_bytes().last().is_some_and(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit()
        })
        && cell.len() <= 96
        && cell.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
        })
}
