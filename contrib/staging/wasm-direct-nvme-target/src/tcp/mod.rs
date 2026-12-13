//! The NVMe/TCP transport of an NVMe target.

mod consts;

use alloc::{rc::Rc, vec::Vec};
use core::net::SocketAddr;

use wasm_direct_core::{
    builtins,
    error::bail,
    fd::{AsRawFd, OwnedFd, RawFd},
    future::spawn_local,
    futures::StreamExt,
    primitive::{ShortPrimitive, SplitPrimitive, U64Primitive},
    result::Result,
    sys::device::nvme::{cqueue::Entry as Completion, squeue::Entry},
    zerocopy::{FromBytes, IntoBytes},
};

use self::consts::{
    ADMIN, BACKLOG, BLOCK_SHIFT, C2H, C2H_HEADER, CAPABILITIES,
    CAPABILITIES_AT, CAPSULE, CNS, CONFIGURATION_AT, CONNECT, CONNECT_INVALID,
    CONTROLLER, CONTROLLER_BYTES, CONTROLLER_CNS, CONTROLLER_DWORDS,
    CONTROLLER_TEXT, CONTROLLER_WORDS, DESCRIPTORS, ENABLE, FABRICS, FIRST,
    HEADER, IC, IC_BYTES, IDENTIFY, INVALID_FIELD, INVALID_NAMESPACE,
    INVALID_OPCODE, IO, LAST, LIST, LOGICAL_BLOCKS, MAX_DATA, NAMESPACE,
    NAMESPACE_CNS, NQN, OFFSET_AT, PROPERTY, QUEUES, READ, SEQUENCE, SHUTDOWN,
    STATUS_AT, SUCCESS, TRANSFER, VERSION, VERSION_AT, WRITE,
};

// 교시: "마운트 드라이버는 NVMe-over-WebSocket, FS-over-WebSocket 만 허용하고,
// 예외는 없다." and "NVMe-over-WebSocket 과 FS-over-WebSocket 은 로컬에서의
// 벤치마킹 시 각각 H/W 성능과 드라이버 성능을 거의 동일하게 최대한 낼 수
// 있어야 하며, 여기서 성능이란 대역폭과 지연시간을 의미한다." and "동기화나
// lock 이 필요한 모든 작업은 lock 이 아니라 wasm-direct-core task spawn +
// pipe2 로 io_uring 이나 NVMe 와 같이 해당 작업담당자 task 를 전용으로 만들어
// 작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
/// The NVMe/TCP transport of an NVMe target: a listening TCP socket whose
/// every connection is one queue of a host, the admin queue or an I/O queue,
/// served by a task of its own through the eDMA receive and send of
/// wasm-direct-core, the way an NVMe controller serves each of its
/// submission queues. The NVMe host driver of a kernel reaches it as an NVMe
/// controller of one namespace, the Linux one through one write of the
/// Fabrics options to `/dev/nvme-fabrics`.
///
/// The target answers the commands of the controller itself: the ICReq of
/// each connection, the Fabrics Connect, Property Get and Property Set of
/// the Controller Capabilities, Version, Configuration and Status, the
/// Identify of the controller, the active namespace list and the namespace
/// descriptors, the Number of Queues, every log page as zeros, Keep Alive
/// and Abort, and it holds the Asynchronous Event Request of the host
/// unanswered, since the controller raises zero events. It hands the
/// Identify Namespace and each Read, Write and Flush, entry and in-capsule
/// data, to the namespace the caller gives, the NVMe-over-WebSocket message
/// of a command, and sends the data and the completion entry it answers; a
/// Read that the host splits from one read of its buffer, with a second Read
/// of the blocks right behind it waiting whole on the connection, reaches
/// the namespace as one Read of the blocks of both. A write of up to the
/// Maximum Data Transfer Size of 1 MiB travels inside its command capsule, so
/// every command takes one receive of its PDU and one send of its answer; the
/// data of a Write that arrives after its entry stays on the connection for the
/// namespace, which moves it inside the kernel. Each connection waits on its
/// eDMA receive and the target on its eDMA accept, so a target at rest spends
/// zero CPU.
pub struct Target {
    listener: OwnedFd,
}

/// The state of one queue of a connection, the Connect that opened it, for
/// the admin queue the Controller Configuration the host set, and the state
/// the namespace keeps for the connection.
#[derive(Default)]
struct Queue<S> {
    id: Option<u16>,
    size: u16,
    head: u16,
    configuration: u32,
    nqn: Vec<u8>,
    state: S,
}

impl Target {
    /// Binds the TCP socket of the target at `address` and listens on it
    /// through the eDMA bind and listen; a listen the kernel declines
    /// answers its error after the socket closes.
    pub async fn bind(address: SocketAddr) -> Result<Self> {
        let listener = builtins::socket::bind_tcp(address).await?;
        let fd = listener.as_raw_fd();
        match builtins::socket::listen(fd, BACKLOG).await {
            Ok(()) => Ok(Self { listener }),
            Err(error) => listener.close().await.and(Err(error)),
        }
    }

    /// Serves every connection of a host on a task of its own spawned
    /// through wasm-direct-core, each command of the namespace handed to
    /// `namespace` with the state of its connection, which the connection
    /// takes at its `Default` and drops at its end, and with the vector of
    /// its answer, which holds the capsule of the command from the index the
    /// call names (its entry, then its in-capsule data) and takes the bytes
    /// the command answers in place of that capsule from the same index;
    /// for a Read, the connection as well, the room in front of that index
    /// holding the header of the C2HData PDU of the bytes the Read asks, so a
    /// namespace that sends that header and then those bytes on it itself
    /// answers zero bytes; for a Write whose entry arrived ahead of the rest
    /// of its data, the connection as well, that rest of the bytes of its
    /// logical blocks waiting on it for the namespace to take; then the
    /// target closes
    /// the socket once the stream of the eDMA accept ends or answers an
    /// error. A connection ends at the close of its host, and a PDU out of
    /// form ends it with one warn line.
    pub async fn run<S, N>(self, namespace: N) -> Result<()>
    where
        S: Default + 'static,
        N: AsyncFn(
                &mut S,
                &Entry,
                usize,
                &mut Vec<u8>,
                Option<RawFd>,
            ) -> Completion
            + 'static,
    {
        let namespace = Rc::new(namespace);
        let fd = self.listener.as_raw_fd();
        let ended = match builtins::socket_stream::accept_multishot(fd).await {
            Ok(mut accepted) => loop {
                match accepted.next().await {
                    Some(Ok(connection)) => {
                        let namespace = Rc::clone(&namespace);
                        drop(spawn_local(async move {
                            Self::serve(connection, &*namespace).await;
                        }));
                    }
                    Some(Err(error)) => break Err(error),
                    None => break Ok(()),
                }
            },
            Err(error) => Err(error),
        };
        self.listener.close().await.and(ended)
    }

    /// Serves the queue of `connection` until its host closes it, then
    /// closes it through the eDMA close.
    async fn serve<S, N>(connection: OwnedFd, namespace: &N)
    where
        S: Default,
        N: AsyncFn(
            &mut S,
            &Entry,
            usize,
            &mut Vec<u8>,
            Option<RawFd>,
        ) -> Completion,
    {
        let fd = connection.as_raw_fd();
        let served = Queue::<S>::default().serve(fd, namespace).await;
        if let Err(error) = served.and(connection.close().await) {
            ::wasm_direct_core::tracing::warn!(
                "an NVMe/TCP connection ended: {error}"
            );
        }
    }
}

impl<S> Queue<S> {
    /// Receives each PDU of the host on `fd`, one eDMA receive on first
    /// progress of at most the header, an entry and one logical block and
    /// one of any rest it left
    /// besides the rest of the data of a Write the namespace takes, and
    /// sends its answer in one eDMA send,
    /// until the host closes the connection; a PDU besides an ICReq and a
    /// CapsuleCmd, or a length outside the header and the largest capsule,
    /// answers `InvalidData`.
    async fn serve<N>(&mut self, fd: RawFd, namespace: &N) -> Result<()>
    where
        N: AsyncFn(
            &mut S,
            &Entry,
            usize,
            &mut Vec<u8>,
            Option<RawFd>,
        ) -> Completion,
    {
        let largest = HEADER + size_of::<Entry>() + TRANSFER.to_usize();
        let room = usize::from(C2H_HEADER[0]) - HEADER;
        let mut pdu = Vec::new();
        let mut answer = Vec::new();
        let mut ahead = Vec::new();
        loop {
            pdu.clear();
            answer.clear();
            // 교시: "NVMe-over-WebSocket 과 FS-over-WebSocket 은 로컬에서의
            // 벤치마킹 시 각각 H/W 성능과 드라이버 성능을 거의 동일하게
            // 최대한 낼 수 있어야 하며"
            // Each PDU lands behind the room of the C2H header of its answer
            // less its common header, so a CapsuleCmd that arrives whole
            // takes one receive and the namespace takes its entry and its
            // data in the buffer of that answer; bytes of the PDUs after it
            // wait in `ahead` for the next turn.
            answer.resize(room, 0);
            answer.append(&mut ahead);
            while answer.len() < room + HEADER {
                let read = builtins::socket::recv(
                    fd,
                    &mut answer,
                    FIRST.to_u64(),
                    true,
                );
                match read.await? {
                    0 if answer.len() == room => return Ok(()),
                    0 => bail!(UnexpectedEof, "a PDU cut"),
                    _ => {}
                }
            }
            pdu.extend_from_slice(&answer[room..room + HEADER]);
            answer[room..room + HEADER].fill(0);
            let length = u32::from_le_bytes([pdu[4], pdu[5], pdu[6], pdu[7]]);
            let length = length.to_usize();
            if !(HEADER..=largest).contains(&length) {
                bail!(InvalidData, "a PDU of {length} bytes");
            }
            let end = room + length;
            let rest = end.saturating_sub(answer.len()).to_u64();
            let capsule = answer.get(room + HEADER..).unwrap_or_default();
            let streamed = rest != 0 && self.streams(&pdu, length, capsule);
            if rest != 0
                && !streamed
                && builtins::socket::recv(fd, &mut answer, rest, false).await?
                    != rest
            {
                bail!(UnexpectedEof, "a PDU cut");
            }
            ahead.extend_from_slice(answer.get(end..).unwrap_or_default());
            answer.truncate(end);
            if pdu[0] != CAPSULE {
                pdu.extend_from_slice(&answer[room + HEADER..]);
                answer.clear();
            }
            match pdu[0] {
                kind if kind == IC[0] => Self::initialize(&mut answer),
                CAPSULE => {
                    let capsule = answer.get(room + HEADER..);
                    let twin =
                        self.twin(capsule.unwrap_or_default(), &mut ahead);
                    let held = (fd, streamed, twin);
                    self.capsule(&pdu, held, namespace, &mut answer).await?
                }
                kind => bail!(InvalidData, "a PDU of type {kind}"),
            }
            if !answer.is_empty() {
                builtins::socket::send_exact(&answer[..], fd).await?;
            }
        }
    }

    /// Appends the ICResp of an ICReq: PDU Format Version 1.0, a Controller
    /// PDU Data Alignment of zero, zero CRC32C on headers and data, and the
    /// largest data of an H2CData PDU.
    fn initialize(answer: &mut Vec<u8>) {
        let bytes = u32::try_from(IC_BYTES).unwrap_or(u32::MAX);
        let length = u8::try_from(IC_BYTES).unwrap_or(u8::MAX);
        answer.extend_from_slice(&[IC[1], 0, length, 0]);
        answer.extend_from_slice(&bytes.to_le_bytes());
        answer.extend_from_slice(&[0; 4]);
        answer.extend_from_slice(&MAX_DATA.to_le_bytes());
        answer.resize(IC_BYTES, 0);
    }

    /// Answers the CapsuleCmd of the common header `pdu`, whose capsule
    /// `answer` holds behind the room of the C2H header, into `answer`: a
    /// C2HData PDU with the data of the command when it answers any, then
    /// the CapsuleResp PDU of its completion entry under the identifier of
    /// the command, the queue and its submission queue head; the
    /// Asynchronous Event Request takes zero bytes, since the controller
    /// holds it. Data at an offset other than right behind the entry, the
    /// Controller PDU Data Alignment of zero, answers `InvalidData`. The
    /// connection `fd` goes to `io` beside whether the rest of the data of
    /// the command waits on it. A Read with the `twin` the host split from
    /// it goes to `io` as one Read of the blocks of both, whose entry takes
    /// the place of the entry of the Read in `answer`, the bytes of the
    /// twin answer in a C2HData PDU of its own behind the bytes of the Read,
    /// and the completion entry answers both commands, each under its own
    /// identifier and submission queue head.
    async fn capsule<N>(
        &mut self,
        pdu: &[u8],
        (fd, streamed, twin): (RawFd, bool, Option<Entry>),
        namespace: &N,
        answer: &mut Vec<u8>,
    ) -> Result<()>
    where
        N: AsyncFn(
            &mut S,
            &Entry,
            usize,
            &mut Vec<u8>,
            Option<RawFd>,
        ) -> Completion,
    {
        let header = usize::from(C2H_HEADER[0]);
        let capsule = answer.get(header..).unwrap_or_default();
        let Ok((mut entry, data)) = Entry::read_from_prefix(capsule) else {
            bail!(InvalidData, "a capsule of {} bytes", capsule.len());
        };
        let offset = usize::from(pdu[OFFSET_AT]);
        if offset != HEADER + size_of::<Entry>()
            && (offset != 0 || !data.is_empty())
        {
            bail!(InvalidData, "a capsule of data offset {offset}");
        }
        let more = twin
            .as_ref()
            .map_or(0, |twin| (twin.cdw12 & LOGICAL_BLOCKS).saturating_add(1));
        let completion = match self.id {
            None => {
                let completion = self.connect(&entry, data);
                answer.truncate(header);
                Some(completion)
            }
            Some(0) => self.admin(&entry, header, namespace, answer).await,
            Some(_) => {
                entry.cdw12 = entry.cdw12.saturating_add(more);
                let bytes = header..header + size_of::<Entry>();
                if let Some(capsule) = answer.get_mut(bytes) {
                    capsule.copy_from_slice(entry.as_bytes());
                }
                let held = (fd, streamed, more);
                Some(self.io(&entry, header, held, namespace, answer).await)
            }
        };
        let Some(mut completion) = completion else {
            answer.clear();
            return Ok(());
        };
        let cid = twin.as_ref().map_or(entry.cid, |twin| twin.cid);
        match u32::try_from(answer.len() - header) {
            Ok(0) => answer.clear(),
            Ok(count) => Self::data_header(answer, cid, count),
            Err(_) => bail!(InvalidData, "an answer of {} bytes", answer.len()),
        }
        completion.sqid = self.id.unwrap_or_default();
        let length = u32::from(C2H_HEADER[1]);
        let cids = [Some(entry.cid), twin.map(|twin| twin.cid)];
        for cid in cids.into_iter().flatten() {
            completion.cid = cid;
            completion.sqhead = self.advance();
            answer.extend_from_slice(&[C2H[1], 0, C2H_HEADER[1], 0]);
            answer.extend_from_slice(&length.to_le_bytes());
            answer.extend_from_slice(completion.as_bytes());
        }
        Ok(())
    }

    /// Takes from `ahead` the CapsuleCmd right behind the capsule `capsule`
    /// when the host split one read of its buffer into the two of them: a
    /// Read of more than one logical block on an I/O queue, then, whole in
    /// `ahead` with zero data, a Read of the same namespace and flags from
    /// the logical block right behind it, both within the Maximum Data
    /// Transfer Size, so the namespace serves the two as one Read.
    fn twin(&self, capsule: &[u8], ahead: &mut Vec<u8>) -> Option<Entry> {
        let whole = HEADER + size_of::<Entry>();
        let (entry, _) = Entry::read_from_prefix(capsule).ok()?;
        let pdu = ahead.get(..whole)?;
        let (next, _) = Entry::read_from_prefix(&pdu[HEADER..]).ok()?;
        let length = u32::from_le_bytes([pdu[4], pdu[5], pdu[6], pdu[7]]);
        let blocks = entry.cdw12 & LOGICAL_BLOCKS;
        let more = next.cdw12 & LOGICAL_BLOCKS;
        let first = u64::from(entry.cdw11) << 32 | u64::from(entry.cdw10);
        let start = u64::from(next.cdw11) << 32 | u64::from(next.cdw10);
        let paired = self.id.is_some_and(|id| id != 0)
            && pdu[0] == CAPSULE
            && length.to_usize() == whole
            && [entry.opcode.bits(), next.opcode.bits()] == [READ; 2]
            && [entry.nsid, next.nsid] == [NAMESPACE; 2]
            && blocks != 0
            && entry.cdw12 & !LOGICAL_BLOCKS == next.cdw12 & !LOGICAL_BLOCKS
            && first.checked_add(u64::from(blocks) + 1) == Some(start)
            && (blocks + more + 2) << BLOCK_SHIFT <= TRANSFER;
        paired.then(|| {
            ahead.drain(..whole);
            next
        })
    }

    /// Answers whether the CapsuleCmd of the common header `pdu` and the
    /// `length` it names leaves the rest of its data on the connection for
    /// the namespace, its capsule having arrived up to the end of `capsule`:
    /// a Write of the namespace on an I/O queue whose entry arrived whole,
    /// its data right behind the entry, and whose PDU holds exactly the
    /// bytes of its logical blocks behind the entry.
    fn streams(&self, pdu: &[u8], length: usize, capsule: &[u8]) -> bool {
        let Ok((entry, _)) = Entry::read_from_prefix(capsule) else {
            return false;
        };
        let blocks = (entry.cdw12 & LOGICAL_BLOCKS).to_usize() + 1;
        let data = HEADER + size_of::<Entry>();
        pdu[0] == CAPSULE
            && self.id.is_some_and(|id| id != 0)
            && entry.opcode.bits() == WRITE
            && entry.nsid == NAMESPACE
            && usize::from(pdu[OFFSET_AT]) == data
            && length == data + (blocks << BLOCK_SHIFT)
    }

    /// Writes the header of the C2HData PDU of `count` bytes of the command
    /// `cid` into the room `answer` starts with: the last PDU of the command,
    /// its data right behind the header.
    fn data_header(answer: &mut [u8], cid: u16, count: u32) {
        let length = count.saturating_add(u32::from(C2H_HEADER[0]));
        let head = [C2H[0], LAST, C2H_HEADER[0], C2H_HEADER[0]];
        answer[..4].copy_from_slice(&head);
        answer[4..8].copy_from_slice(&length.to_le_bytes());
        answer[8..10].copy_from_slice(&cid.to_le_bytes());
        answer[16..20].copy_from_slice(&count.to_le_bytes());
    }

    /// Opens the queue with the Connect `entry` and its `data`: the queue ID
    /// and size of the command and the Subsystem NQN of the data, answered
    /// with the Controller ID; any other first command answers Command
    /// Sequence Error, and data short of the Subsystem NQN Connect Invalid
    /// Parameters.
    fn connect(&mut self, entry: &Entry, data: &[u8]) -> Completion {
        let [at, _, bytes] = NQN;
        if entry.opcode.bits() != FABRICS || entry.nsid & CNS != CONNECT {
            return Self::status(SEQUENCE);
        }
        let Some(nqn) = data.get(at..at + bytes) else {
            return Self::status(CONNECT_INVALID);
        };
        self.nqn = Vec::from(nqn);
        self.id = Some(entry.cdw10.high_half());
        self.size = entry.cdw11.low_half();
        Completion {
            command_specific: u32::from(CONTROLLER),
            ..Completion::default()
        }
    }

    /// Answers the admin command `entry`, whose capsule `answer` holds from
    /// `at` on, its data in place of that capsule: the Fabrics properties,
    /// the Identify, the log pages, the features, Keep Alive and Abort
    /// itself, the Identify Namespace through `namespace` with the entry
    /// alone as its capsule; the Asynchronous Event Request answers `None`,
    /// since the controller holds it.
    async fn admin<N>(
        &mut self,
        entry: &Entry,
        at: usize,
        namespace: &N,
        answer: &mut Vec<u8>,
    ) -> Option<Completion>
    where
        N: AsyncFn(
            &mut S,
            &Entry,
            usize,
            &mut Vec<u8>,
            Option<RawFd>,
        ) -> Completion,
    {
        let [log, identify, abort, features, event, alive] = ADMIN;
        let mut completion = Self::status(SUCCESS);
        answer.truncate(at);
        match entry.opcode.bits() {
            FABRICS => return Some(self.property(entry)),
            opcode if opcode == identify => {
                let cns = entry.cdw10 & CNS;
                let start = answer.len();
                match cns {
                    CONTROLLER_CNS => self.identify(answer),
                    NAMESPACE_CNS | DESCRIPTORS if entry.nsid != NAMESPACE => {
                        return Some(Self::status(INVALID_NAMESPACE));
                    }
                    NAMESPACE_CNS => {
                        answer.extend_from_slice(entry.as_bytes());
                        let state = &mut self.state;
                        return Some(
                            namespace(state, entry, at, answer, None).await,
                        );
                    }
                    DESCRIPTORS | LIST => {
                        answer.resize(start + IDENTIFY, 0);
                        if cns == LIST && entry.nsid < NAMESPACE {
                            answer[start..start + 4]
                                .copy_from_slice(&NAMESPACE.to_le_bytes());
                        }
                    }
                    _ => completion = Self::status(INVALID_FIELD),
                }
            }
            opcode if opcode == log => {
                let low = u64::from(entry.cdw10.high_half());
                let high = u64::from(entry.cdw11.low_half());
                let bytes = ((high << 16 | low) + 1) * 4;
                match usize::try_from(bytes) {
                    Ok(bytes) if bytes <= IDENTIFY => {
                        answer.resize(answer.len() + bytes, 0);
                    }
                    _ => completion = Self::status(INVALID_FIELD),
                }
            }
            opcode if opcode == features => match entry.cdw10 & CNS {
                QUEUES => completion.command_specific = entry.cdw11,
                _ => completion = Self::status(INVALID_FIELD),
            },
            opcode if opcode == event => return None,
            opcode if opcode == abort => completion.command_specific = 1,
            opcode if opcode == alive => {}
            _ => completion = Self::status(INVALID_OPCODE),
        }
        Some(completion)
    }

    /// Answers the I/O command `entry`, whose capsule `answer` holds from
    /// `at` on, through `namespace`, the bytes it answers in place of that
    /// capsule: Read, Write and Flush of the namespace of the controller;
    /// another namespace answers Invalid Namespace or Format, a Fabrics
    /// command success, and any other opcode Invalid Command Opcode, each
    /// with `answer` at `at`; a Read of more than one logical block hands
    /// the connection `fd` to `namespace` with the header of its C2HData PDU
    /// in front of `at`, so its bytes pass to the connection inside the
    /// kernel, and a Read of one logical block answers its bytes in place; a
    /// Write whose rest of data waits on `fd` hands `fd` to `namespace` too.
    /// The header of a Read names its blocks less the `more` blocks of the
    /// twin it carries, whose bytes the namespace answers in place.
    async fn io<N>(
        &mut self,
        entry: &Entry,
        at: usize,
        (fd, streamed, more): (RawFd, bool, u32),
        namespace: &N,
        answer: &mut Vec<u8>,
    ) -> Completion
    where
        N: AsyncFn(
            &mut S,
            &Entry,
            usize,
            &mut Vec<u8>,
            Option<RawFd>,
        ) -> Completion,
    {
        let status = match entry.opcode.bits() {
            FABRICS => SUCCESS,
            opcode if !IO.contains(&opcode) => INVALID_OPCODE,
            _ if entry.nsid != NAMESPACE => INVALID_NAMESPACE,
            READ if entry.cdw12 & LOGICAL_BLOCKS != 0 => {
                let blocks = (entry.cdw12 & LOGICAL_BLOCKS).saturating_add(1);
                let count = blocks.saturating_sub(more) << BLOCK_SHIFT;
                Self::data_header(answer, entry.cid, count);
                let into = Some(fd);
                return namespace(&mut self.state, entry, at, answer, into)
                    .await;
            }
            WRITE if streamed => {
                let from = Some(fd);
                return namespace(&mut self.state, entry, at, answer, from)
                    .await;
            }
            _ => {
                return namespace(&mut self.state, entry, at, answer, None)
                    .await;
            }
        };
        answer.truncate(at);
        Self::status(status)
    }

    /// Answers the Fabrics command `entry` of the admin queue: a Property
    /// Get of the Capabilities, the Version, the Configuration or the Status
    /// in Dwords 0 and 1, a Property Set of the Configuration, and Invalid
    /// Field in Command for any other property or command type.
    fn property(&mut self, entry: &Entry) -> Completion {
        let [get, set] = PROPERTY;
        let value = match (entry.nsid & CNS, entry.cdw11) {
            (kind, CAPABILITIES_AT) if kind == get => CAPABILITIES,
            (kind, VERSION_AT) if kind == get => u64::from(VERSION),
            (kind, CONFIGURATION_AT) if kind == get => {
                u64::from(self.configuration)
            }
            (kind, STATUS_AT) if kind == get => {
                let [notified, complete] = SHUTDOWN;
                let ready = self.configuration & ENABLE;
                let shut = match self.configuration & notified {
                    0 => 0,
                    _ => complete,
                };
                u64::from(ready | shut)
            }
            (kind, CONFIGURATION_AT) if kind == set => {
                self.configuration = entry.cdw12;
                0
            }
            _ => return Self::status(INVALID_FIELD),
        };
        Completion {
            command_specific: value.low_half(),
            rsvd0: value.high_half(),
            ..Completion::default()
        }
    }

    /// Appends the Identify Controller data structure: an I/O controller of
    /// one namespace in the Subsystem NQN of the Connect, every field a host
    /// reads named in the consts of the mod, every other field zero.
    fn identify(&self, answer: &mut Vec<u8>) {
        let start = answer.len();
        answer.resize(start + IDENTIFY, 0);
        let data = &mut answer[start..];
        for (at, bytes, text) in CONTROLLER_TEXT {
            data[at..at + bytes].fill(b' ');
            data[at..at + text.len()].copy_from_slice(text.as_bytes());
        }
        for (at, value) in CONTROLLER_BYTES {
            data[at] = value;
        }
        for (at, value) in CONTROLLER_WORDS {
            data[at..at + 2].copy_from_slice(&value.to_le_bytes());
        }
        for (at, value) in CONTROLLER_DWORDS {
            data[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        let [_, at, bytes] = NQN;
        let count = self.nqn.len().min(bytes);
        data[at..at + count].copy_from_slice(&self.nqn[..count]);
    }

    /// Moves the submission queue head past the command it answers, around
    /// the size of the queue, and answers it.
    fn advance(&mut self) -> u16 {
        self.head = match self.head >= self.size {
            true => 0,
            false => self.head + 1,
        };
        self.head
    }

    /// The completion entry of the Status Field `status`.
    fn status(status: u16) -> Completion {
        Completion {
            status,
            ..Completion::default()
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod cases {
    use alloc::{format, vec::Vec};
    use core::{
        net::{Ipv4Addr, SocketAddr},
        pin::pin,
        str,
        time::Duration,
    };

    use wasm_direct_core::{
        RuntimeBuilder, builtins,
        default::TryDefault,
        error::ErrorKind,
        fd::{AsRawFd, RawFd},
        fs::{File, FileOptions},
        futures::future::{Either, select},
        path::PathBuf,
        primitive::{ShortPrimitive, U64Primitive},
        sys::device::nvme::squeue::Entry,
    };
    use wasm_direct_host::mounts::Mounts;

    use crate::namespace::Namespace;

    use super::{
        Target,
        consts::{BLOCK_SHIFT, LOGICAL_BLOCKS, WRITE},
    };

    /// The file of the namespace of the case, in the working directory of
    /// the case.
    const FILE: &str = "nvme-target-tcp-case.img";

    /// The port of the target of the case on the loopback address.
    const PORT: u16 = 17_351;

    /// The Subsystem NQN of the target of the case.
    const NQN: &str = "nqn.2014-08.org.nvmexpress:wasm-direct-nvme-target-case";

    /// The bytes of one logical block of the namespace.
    const BLOCK: usize = 4096;

    /// The logical blocks of the namespace of the case, 16 MiB.
    const COUNT: u64 = 4096;

    /// The block the case writes into the file before the host connects and
    /// reads through the host, and the block it writes through the host and
    /// reads in the file, both away from the blocks the partition scan of
    /// the host reads.
    const BLOCKS: [i64; 2] = [1000, 2000];

    /// The identity of the namespace of the case.
    const ID: u128 = 0x0123_4567_89AB_CDEF_FEDC_BA98_7654_3210;

    /// The pause between two looks for the block device the host adds after
    /// its namespace scan, and the looks the case takes.
    const PAUSE: (Duration, u32) = (Duration::from_millis(10), 500);

    /// A block of bytes that counts up from `seed`.
    fn block(seed: u8) -> Vec<u8> {
        (0..BLOCK).map(|at| at.to_le_bytes()[0] ^ seed).collect()
    }

    /// The NVMe host driver of Linux reaches a namespace of the case through
    /// the target: one eDMA write of the Fabrics options to
    /// `/dev/nvme-fabrics` connects its admin queue and one I/O queue and
    /// answers the instance of the controller, the block device of the
    /// namespace comes to be, a block written into the file ahead reads
    /// whole through the block device, a block written through the block
    /// device and its fsync stands in the file, and one eDMA write to
    /// `delete_controller` ends the controller and its block device.
    #[test]
    fn host_of_linux() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let mounts = Mounts::read().await.unwrap();
            let devices = mounts.devfs().await.unwrap().unwrap();
            let controllers = mounts.sysfs().unwrap().join("class/nvme");
            let path = PathBuf::try_from(FILE).unwrap();
            let file = File::create(&path, false).await.unwrap();
            let [ahead, through] = BLOCKS.map(|at| at * BLOCK.to_i64());
            let end = (COUNT.to_i64() - 1) * BLOCK.to_i64();
            file.write_to(end, &block(0)[..]).await.unwrap();
            file.write_to(ahead, &block(1)[..]).await.unwrap();
            file.close().await.unwrap();
            let bytes = COUNT * BLOCK.to_u64();
            let device = path.clone();
            let hook = async move |held: &mut Option<Namespace>,
                                   entry: &Entry,
                                   at: usize,
                                   read: &mut Vec<u8>,
                                   from: Option<RawFd>| {
                if held.is_none() {
                    let opened = Namespace::open(&device, bytes, ID).await;
                    *held = Some(opened.unwrap());
                }
                let namespace = held.as_mut().unwrap();
                let write = entry.opcode.bits() == WRITE;
                if let Some(fd) = from.filter(|_| write) {
                    let blocks = (entry.cdw12 & LOGICAL_BLOCKS).to_usize() + 1;
                    let end = at + size_of::<Entry>() + (blocks << BLOCK_SHIFT);
                    let rest = (end - read.len()).to_u64();
                    let received =
                        builtins::socket::recv(fd, read, rest, false);
                    assert_eq!(received.await.unwrap(), rest);
                }
                let data = read.split_off(at + size_of::<Entry>());
                read.truncate(at);
                namespace.answer(entry, &data, read).await
            };
            let address = SocketAddr::from((Ipv4Addr::LOCALHOST, PORT));
            let target = Target::bind(address).await.unwrap();
            let served = pin!(target.run(hook));
            let host = pin!(async {
                let fabrics = devices.join("nvme-fabrics");
                let options = FileOptions::default().read_write();
                let control =
                    builtins::fs::open_file(&fabrics, options).await.unwrap();
                let fd = control.as_raw_fd();
                let line = format!(
                    "transport=tcp,traddr=127.0.0.1,trsvcid={PORT},nqn={NQN},\
                     nr_io_queues=1,keep_alive_tmo=0"
                );
                let count = line.len().to_u64();
                builtins::pipe::write(line.as_bytes(), fd, count, false)
                    .await
                    .unwrap();
                let mut answer = Vec::new();
                builtins::pipe::read(fd, &mut answer, 128, true)
                    .await
                    .unwrap();
                control.close().await.unwrap();
                let answer = str::from_utf8(&answer).unwrap();
                let instance = answer
                    .split(',')
                    .find_map(|field| field.strip_prefix("instance="))
                    .unwrap()
                    .trim();

                let disk = devices.join(&format!("nvme{instance}n1"));
                let (pause, looks) = PAUSE;
                let mut look = 0;
                while builtins::fs::statx(&disk).await.is_err() {
                    look += 1;
                    assert!(look < looks, "{disk:?} stands absent");
                    builtins::time::sleep(pause).await.unwrap();
                }
                let options = FileOptions::default().read_write();
                let device =
                    builtins::fs::open_file(&disk, options).await.unwrap();
                let fd = device.as_raw_fd();
                let count = BLOCK.to_u64();
                let mut read = Vec::<u8>::new();
                builtins::pipe::pread(fd, ahead, &mut read, count, false)
                    .await
                    .unwrap();
                assert_eq!(read, block(1));
                let written = block(2);
                builtins::pipe::pwrite(&written[..], fd, through, count, false)
                    .await
                    .unwrap();
                builtins::fs::fsync(fd).await.unwrap();
                device.close().await.unwrap();

                let options = FileOptions::default().read_only();
                let file =
                    builtins::fs::open_file(&path, options).await.unwrap();
                read.clear();
                let fd = file.as_raw_fd();
                builtins::pipe::pread(fd, through, &mut read, count, false)
                    .await
                    .unwrap();
                file.close().await.unwrap();
                assert_eq!(read, written);

                let delete = controllers
                    .join(&format!("nvme{instance}"))
                    .join("delete_controller");
                let options = FileOptions::default().write_only();
                let control =
                    builtins::fs::open_file(&delete, options).await.unwrap();
                let fd = control.as_raw_fd();
                builtins::pipe::write(&b"1"[..], fd, 1, false)
                    .await
                    .unwrap();
                control.close().await.unwrap();
                let gone = builtins::fs::statx(&disk).await;
                assert_eq!(*gone.unwrap_err().kind(), ErrorKind::NotFound);
            });
            let Either::Right(((), _)) = select(served, host).await else {
                panic!("the target ended ahead of the host");
            };
            builtins::fs::unlink(&path).await.unwrap();
        })
    }
}
