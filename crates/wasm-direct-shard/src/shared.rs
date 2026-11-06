use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    sync::Arc,
    vec::Vec,
};
use serde::{Deserialize, Serialize};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fs::{self, File, FileOptions},
    path::PathBuf,
    result::Result,
};

use crate::{
    Application, Assignment, Operation, Request,
    application::Submitted,
    consts, lookup,
    plan::{Connection, Generation, Reader},
    routing::score,
    topology,
    wire::Answer,
};

// 교시: "각 인스턴스는 독자적인 상태 관리를 하지 못 하고, 언제든지 다른
// 인스턴스가 생성 혹은 삭제되어 업무 공간이 달라지더라도 즉시 새로운
// 업무를 맡을 수 있도록 하는 것을 원칙으로 함"
#[derive(Deserialize, Serialize)]
pub struct State {
    pub namespace: Vec<u8>,
    pub key: Vec<u8>,
    #[serde(with = "crate::bytes")]
    pub application: Vec<u8>,
    pub completed: Vec<Completion>,
    pub committed: Vec<Committed>,
}

// 교시: "Relay 는 항상 20 쓰레드에서 60초간 무한한 동시 부하 요청에서도
// 90% 가 30ms 내에, 99% 가 60ms 내에, 최악의 경우가 240ms 내에"
// Reads consume the current shared application bytes. Mutation completion
// records stay in that same object and are decoded by mutations only.
#[derive(Clone, Deserialize)]
struct ReadState {
    namespace: Vec<u8>,
    key: Vec<u8>,
    #[serde(with = "crate::bytes")]
    application: Vec<u8>,
}

#[derive(Deserialize, Serialize)]
pub struct Completion {
    pub client: [u8; consts::SHARED_CLIENT_BYTES],
    pub sequence: u64,
    pub outcome: Answer,
}

#[derive(Deserialize, Serialize)]
pub struct Committed {
    pub id: [u8; consts::SHARED_CLIENT_BYTES],
    pub outcome: Answer,
}

// 교시: "공동 저장 공간 ... 에 상태 저장"
// These offsets describe the complete file freshly read for one operation.
#[derive(Clone, Copy, Default)]
struct Journal {
    bytes: usize,
    records: usize,
    partial: bool,
    exists: bool,
}

// 교시: "각 인스턴스는 독자적인 상태 관리를 하지 못 하고"
// The sole mutation queue remembers a position, then reads its complete
// shared record again. Fresh opens observe the published file's new extent.
struct Append {
    path: PathBuf,
    file: File,
    last: Option<(usize, Journal)>,
}

// 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
impl State {
    fn allocated(&self) -> usize {
        let outcomes = self
            .completed
            .iter()
            .map(|entry| &entry.outcome)
            .chain(self.committed.iter().map(|entry| &entry.outcome))
            .map(|outcome| match outcome {
                Answer::Value(bytes) => bytes.capacity(),
                Answer::Failure(_) => 0,
            })
            .sum::<usize>();
        size_of::<Self>()
            + self.namespace.capacity()
            + self.key.capacity()
            + self.application.capacity()
            + self.completed.capacity() * size_of::<Completion>()
            + self.committed.capacity() * size_of::<Committed>()
            + outcomes
    }
}

pub struct Shared {
    plan: Connection,
    lookup: lookup::Connection,
    local: u64,
    incarnation: String,
    namespace: bool,
    observed: BTreeMap<Vec<u8>, ReadState>,
    observed_bytes: usize,
    retained: Option<(Vec<u8>, State)>,
    published: BTreeSet<String>,
    directory: Option<(PathBuf, File)>,
    append: Option<Append>,
    slow_reported: bool,
}

impl Shared {
    pub(crate) fn new(
        plan: Reader,
        lookup: lookup::Reader,
        local: u64,
        incarnation: String,
        namespace: bool,
    ) -> Self {
        Self {
            plan: plan.connect(),
            lookup: lookup.connect(),
            local,
            incarnation,
            namespace,
            observed: BTreeMap::new(),
            observed_bytes: 0,
            retained: None,
            published: BTreeSet::new(),
            directory: None,
            append: None,
            slow_reported: false,
        }
    }

    // 교시: "물론 공동 저장 공간 자체의 관리는 제어 평면이므로 대표가 함"
    pub async fn initialize(root: &str) -> Result<()> {
        for name in [consts::SHARED_OBJECTS, consts::SHARED_CONTROL] {
            builtins::fs::mkdir(
                &PathBuf::try_from(format!(
                    "{}/{}",
                    root.trim_end_matches('/'),
                    name
                ))?,
                consts::SHARED_DIRECTORY_MODE,
                true,
            )
            .await?;
        }
        Ok(())
    }

    pub(crate) async fn execute<A: Application>(
        &mut self,
        application: &mut A,
        initial: &[u8],
        submitted: &Submitted,
        assigned: &Arc<Assignment>,
    ) -> Result<Vec<u8>> {
        // 교시: "오류 등 중요 진단 정보만 포함해야 한다."
        // Each lane emits one bounded diagnostic without application data.
        let started = if self.slow_reported {
            None
        } else {
            Some(builtins::clock::wall_clock_now().await?.as_millisecond())
        };
        let request = &submitted.request;
        let operation = request.operation();
        let slot = topology::slot(if self.namespace {
            &operation.namespace
        } else {
            &operation.key
        });
        // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야
        // 한다." Admission supplied a fresh immutable assignment. Queued work
        // keeps that publication generation; the final fresh lookup fences its
        // reply.
        if assigned.instance != self.local
            || assigned.incarnation != self.incarnation
        {
            return Err(ErrorKind::Interrupted.into());
        }
        let path =
            object_path(&assigned.path, slot, operation, assigned.generation)?;
        // 교시: "각 인스턴스는 독자적인 상태 관리를 하지 못 하고"
        // An observed current filename is only a lookup hint. Always read
        // its complete shared bytes; a changed assignment discovers its own
        // publication. Missing files return to fresh directory discovery.
        let stored = if self.published.contains(&path[..]) {
            match self.read_state(&path).await {
                Ok((bytes, journal)) => Some((path.clone(), bytes, journal)),
                Err(error) if error.kind() == &ErrorKind::NotFound => {
                    self.published.remove(&path[..]);
                    self.load(assigned, &path).await?
                }
                Err(error) => return Err(error),
            }
        } else {
            self.load(assigned, &path).await?
        };
        let mut journal = Journal::default();
        let loaded = if started.is_some() {
            builtins::clock::wall_clock_now().await?.as_millisecond()
        } else {
            0
        };
        let mut state = match stored {
            Some((loaded_path, bytes, observed)) => {
                if loaded_path[..] == path[..] {
                    self.remember(&loaded_path);
                    journal = observed;
                }
                let state = if matches!(request, Request::Read(_)) {
                    // 교시: "각 인스턴스는 독자적인 상태 관리를 하지 못 하고"
                    // Reuse decoding only after reading the same complete
                    // authoritative shared object, including its outcomes.
                    let state = match self.observed.get(&bytes) {
                        Some(state) => state.clone(),
                        None => {
                            let decoded =
                                lz4_flex::block::decompress_size_prepended(
                                    &bytes,
                                )
                                .map_err(|_| ErrorKind::InvalidData)?;
                            let state: ReadState =
                                serde_json::from_slice(&decoded)?;
                            let size = bytes.len()
                                + state.namespace.len()
                                + state.key.len()
                                + state.application.len();
                            if size <= consts::SHARED_READ_CACHE_BYTES {
                                if self.observed_bytes + size
                                    > consts::SHARED_READ_CACHE_BYTES
                                {
                                    self.observed.clear();
                                    self.observed_bytes = 0;
                                }
                                self.observed.insert(bytes, state.clone());
                                self.observed_bytes += size;
                            }
                            state
                        }
                    };
                    State {
                        namespace: state.namespace,
                        key: state.key,
                        application: state.application,
                        completed: Vec::new(),
                        committed: Vec::new(),
                    }
                } else {
                    // 교시: "각 인스턴스는 독자적인 상태 관리를 하지 못 하고"
                    // A mutation reuses its workspace only when the complete
                    // bytes freshly read from shared storage still match.
                    match self.retained.take() {
                        Some((observed, state)) if observed == bytes => state,
                        _ => {
                            let bytes =
                                lz4_flex::block::decompress_size_prepended(
                                    &bytes,
                                )
                                .map_err(|_| ErrorKind::InvalidData)?;
                            serde_json::from_slice(&bytes)?
                        }
                    }
                };
                if state.namespace != operation.namespace
                    || state.key != operation.key
                {
                    return Err(ErrorKind::InvalidData.into());
                }
                state
            }
            None => State {
                namespace: operation.namespace.clone(),
                key: operation.key.clone(),
                application: initial.to_vec(),
                completed: Vec::new(),
                committed: Vec::new(),
            },
        };
        let answer = match request {
            Request::Sequence {
                client, sequence, ..
            } => {
                match state
                    .completed
                    .iter()
                    .find(|entry| &entry.client == client)
                {
                    Some(completed) if *sequence == completed.sequence => {
                        Some(completed.outcome.clone())
                    }
                    Some(completed)
                        if completed.sequence.checked_add(1)
                            != Some(*sequence) =>
                    {
                        return Err(ErrorKind::InvalidInput.into());
                    }
                    None if *sequence != consts::SHARED_FIRST_SEQUENCE => {
                        return Err(ErrorKind::InvalidInput.into());
                    }
                    _ => None,
                }
            }
            Request::Commit(_) => state
                .committed
                .iter()
                .find(|entry| entry.id == submitted.id)
                .map(|entry| entry.outcome.clone()),
            Request::Read(_) => None,
        };
        // 교시: "이때 존재하지 않는 링크에 대한 처리 등도 포함한다."
        // The shared membership precedes a new generation's object. A
        // conservative positive entry survives an interrupted publication.
        if !matches!(request, Request::Read(_))
            && !self.published.contains(&path[..])
        {
            let identity = path[..]
                .rsplit('/')
                .next()
                .and_then(|name| name.split('-').next())
                .ok_or(ErrorKind::InvalidData)?;
            self.lookup.record(assigned.clone(), identity).await?;
        }
        let response = match answer {
            Some(answer) => {
                // 교시: "공동 저장 공간 ... 에 상태 저장"
                // A repeated identity preserves the exact state and outcome.
                // Its acknowledgement includes the same durability boundary.
                let bytes = lz4_flex::block::compress_prepend_size(
                    &serde_json::to_vec(&state)?,
                );
                self.publish_state(&path, &bytes, journal).await?;
                self.remember(&path);
                answer
            }
            None => {
                let previous = state.application.clone();
                application
                    .restore(core::mem::take(&mut state.application))
                    .await?;
                if matches!(request, Request::Read(_)) {
                    Answer::capture(application.read(operation.clone()).await)
                } else {
                    // 교시: "공동 저장 공간 ... 에 상태 저장"
                    // The sequence and its exact outcome share one atomic
                    // publication, including a completed application error.
                    let outcome = application.apply(operation.clone()).await;
                    if outcome.is_ok() {
                        state.application = application.snapshot().await?;
                    } else {
                        application.restore(previous.clone()).await?;
                        state.application = previous;
                    }
                    let response = Answer::capture(outcome);
                    match request {
                        Request::Sequence {
                            client, sequence, ..
                        } => {
                            let completed = Completion {
                                client: *client,
                                sequence: *sequence,
                                outcome: response.clone(),
                            };
                            if let Some(previous) = state
                                .completed
                                .iter_mut()
                                .find(|entry| &entry.client == client)
                            {
                                *previous = completed;
                            } else {
                                state.completed.push(completed);
                            }
                        }
                        Request::Commit(_) => state.committed.push(Committed {
                            id: submitted.id,
                            outcome: response.clone(),
                        }),
                        Request::Read(_) => unreachable!(),
                    }
                    let bytes = lz4_flex::block::compress_prepend_size(
                        &serde_json::to_vec(&state)?,
                    );
                    self.publish_state(&path, &bytes, journal).await?;
                    self.remember(&path);
                    // The shared publication includes the exact outcome.
                    // Its owned decoded workspace has a fixed memory bound.
                    if bytes.capacity() + state.allocated()
                        <= consts::SHARED_MUTATION_CACHE_BYTES
                    {
                        self.retained = Some((bytes, state));
                    }
                    response
                }
            }
        };
        // 교시: "즉, 1:1 인계 계획은 취소한다"
        // A retired queue writes only its own generation. Publication precedes
        // the final assignment read: a successor sees every acknowledged write.
        // An interrupted request keeps its identity when submitted again.
        let published = if started.is_some() {
            builtins::clock::wall_clock_now().await?.as_millisecond()
        } else {
            0
        };
        let latest = self.plan.current(slot).await?;
        let current = &latest.assignment;
        if current.instance != self.local
            || current.incarnation != self.incarnation
            || current.generation != assigned.generation
        {
            return Err(ErrorKind::Interrupted.into());
        }
        if let Some(started) = started {
            let finished =
                builtins::clock::wall_clock_now().await?.as_millisecond();
            if finished - started > consts::SHARED_DIAGNOSTIC_MILLISECONDS {
                self.slow_reported = true;
                let message = format!(
                    "{} slot={} read={} load={} ms, apply={} ms, fence={} ms\n",
                    consts::SHARED_DIAGNOSTIC,
                    slot,
                    matches!(request, Request::Read(_)),
                    loaded - started,
                    published - loaded,
                    finished - published,
                );
                let mut bytes = message.as_bytes();
                while !bytes.is_empty() {
                    match builtins::pipe::write(
                        bytes,
                        consts::DIAGNOSTIC_FD,
                        bytes.len() as u64,
                        false,
                    )
                    .await
                    {
                        Ok(0) | Err(_) => break,
                        Ok(count) => bytes = &bytes[count as usize..],
                    }
                }
            }
        }
        response.result()
    }

    // 교시: "각 task 는 ... 각각의 전문분야를 가지는 서브시스템"
    // The ordered mutation owner retains its shared directory descriptor.
    // Every publication still flushes both its full file and that directory.
    async fn publish_snapshot(
        &mut self,
        path: &PathBuf,
        bytes: &[u8],
    ) -> Result<()> {
        let parent =
            PathBuf::try_from(path.parent().ok_or(ErrorKind::InvalidInput)?)?;
        if self
            .directory
            .as_ref()
            .is_none_or(|(current, _)| current[..] != parent[..])
        {
            if let Some((_, directory)) = self.directory.take() {
                directory.close().await?;
            }
            let directory = File::open(
                &parent,
                FileOptions::default().directory().read_only(),
            )
            .await?;
            self.directory = Some((parent, directory));
        }
        publish_into(path, bytes, &self.directory.as_ref().unwrap().1).await
    }

    // 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
    // Complete state/outcome records append to an existing shared file.
    // A flush completes each acknowledgement. Bounded compaction keeps the
    // atomic snapshot and resets the append file through durable replacement.
    async fn publish_state(
        &mut self,
        path: &PathBuf,
        bytes: &[u8],
        journal: Journal,
    ) -> Result<()> {
        let append = journal_path(path)?;
        let length = consts::SHARED_JOURNAL_PREFIX + bytes.len();
        if journal.exists
            && !journal.partial
            && journal.records < consts::SHARED_JOURNAL_RECORDS
            && journal.bytes.saturating_add(length)
                <= consts::SHARED_JOURNAL_BYTES
        {
            if self
                .append
                .as_ref()
                .is_none_or(|current| current.path[..] != append[..])
            {
                if let Some(previous) = self.append.take() {
                    previous.file.close().await?;
                }
                let file =
                    File::open(&append, FileOptions::default().write_only())
                        .await?;
                self.append = Some(Append {
                    path: append,
                    file,
                    last: None,
                });
            }
            let size = u32::try_from(bytes.len())
                .map_err(|_| ErrorKind::InvalidData)?;
            let mut frame = Vec::with_capacity(length);
            frame.extend_from_slice(&size.to_le_bytes());
            frame.extend_from_slice(bytes);
            // 교시: "공동 저장 공간 ... 에 상태 저장"
            // Only this queue writes this generation's append file. A failed
            // write or flush returns the next read to complete discovery.
            let append = self.append.as_mut().unwrap();
            append.last = None;
            write_at(&append.file, journal.bytes, &frame).await?;
            append.file.flush().await?;
            append.last = Some((
                journal.bytes,
                Journal {
                    bytes: journal.bytes + length,
                    records: journal.records + 1,
                    partial: false,
                    exists: true,
                },
            ));
            Ok(())
        } else {
            if let Some(append) = self.append.take() {
                append.file.close().await?;
            }
            self.publish_snapshot(path, bytes).await?;
            self.publish_snapshot(&append, &[]).await
        }
    }

    // 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능"
    pub(crate) async fn close(self) -> Result<()> {
        let plan = self.plan.close().await;
        let lookup = self.lookup.close().await;
        let appended = match self.append {
            Some(append) => append.file.close().await,
            None => Ok(()),
        };
        let directory = match self.directory {
            Some((_, directory)) => directory.close().await,
            None => Ok(()),
        };
        plan.and(lookup).and(appended).and(directory)
    }
}

// 교시: "이때 존재하지 않는 링크에 대한 처리 등도 포함한다."
// The lookup owner selects a filename from a fresh shared directory batch;
// each execution reads the complete selected publication itself.
impl Shared {
    // 교시: "각 인스턴스는 독자적인 상태 관리를 하지 못 하고"
    // A filename hint is bounded and includes its immutable generation.
    // Every use still reads the complete authoritative shared file.
    fn remember(&mut self, path: &PathBuf) {
        if self.published.len() >= consts::SHARED_PATH_HINTS {
            self.published.clear();
        }
        self.published.insert(path[..].to_string());
    }

    async fn load(
        &mut self,
        assigned: &Arc<Assignment>,
        current: &PathBuf,
    ) -> Result<Option<(PathBuf, Vec<u8>, Journal)>> {
        let identity = current[..]
            .rsplit('/')
            .next()
            .and_then(|name| name.split('-').next())
            .ok_or(ErrorKind::InvalidData)?;
        match self.lookup.current(assigned.clone(), identity).await? {
            Some(path) => {
                let (bytes, journal) = self.read_state(&path).await?;
                Ok(Some((path, bytes, journal)))
            }
            None => Ok(None),
        }
    }

    // 교시: "공동 저장 공간 ... 에 상태 저장"
    // A position belongs to this sole writer and exact generation only.
    // Fresh bytes, including the complete outcome, supply every operation.
    async fn read_state(&self, path: &PathBuf) -> Result<(Vec<u8>, Journal)> {
        if let Some(append) = &self.append {
            if append.path[..] == journal_path(path)?[..] {
                if let Some((start, journal)) = append.last {
                    // 교시: "각 인스턴스는 독자적인 상태 관리를 하지 못 하고"
                    // The writer's open-time metadata precedes its append.
                    // Reopen the shared path to obtain its current extent.
                    let file = File::open(
                        &append.path,
                        FileOptions::default().read_only(),
                    )
                    .await?;
                    if file.metadata.size == journal.bytes as u64 {
                        let result: Result<Vec<u8>> = async {
                            let length = journal.bytes - start;
                            let mut bytes = Vec::with_capacity(length);
                            while bytes.len() < length {
                                let offset = i64::try_from(start + bytes.len())
                                    .map_err(|_| ErrorKind::InvalidData)?;
                                let count = (length - bytes.len()) as u64;
                                if file
                                    .read_buf(&mut bytes, offset, count)
                                    .await?
                                    == 0
                                {
                                    return Err(ErrorKind::UnexpectedEof.into());
                                }
                            }
                            let size = u32::from_le_bytes(
                                bytes[..consts::SHARED_JOURNAL_PREFIX]
                                    .try_into()
                                    .map_err(|_| ErrorKind::InvalidData)?,
                            ) as usize;
                            if size != length - consts::SHARED_JOURNAL_PREFIX {
                                return Err(ErrorKind::InvalidData.into());
                            }
                            bytes.drain(..consts::SHARED_JOURNAL_PREFIX);
                            Ok(bytes)
                        }
                        .await;
                        let closed = file.close().await;
                        let bytes = result?;
                        closed?;
                        return Ok((bytes, journal));
                    }
                    file.close().await?;
                }
            }
        }
        read_object(path).await
    }
}

// 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능"
fn journal_path(path: &PathBuf) -> Result<PathBuf> {
    PathBuf::try_from(format!("{}{}", &path[..], consts::SHARED_JOURNAL_SUFFIX))
}

// 교시: "각 인스턴스는 독자적인 상태 관리를 하지 못 하고"
// Read the append file first. An empty append file selects the fresh atomic
// snapshot, including the snapshot published before a compaction reset.
async fn read_object(path: &PathBuf) -> Result<(Vec<u8>, Journal)> {
    let bytes = match fs::read(&journal_path(path)?).await {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == &ErrorKind::NotFound => {
            return Ok((fs::read(path).await?, Journal::default()));
        }
        Err(error) => return Err(error),
    };
    let mut journal = Journal {
        exists: true,
        ..Journal::default()
    };
    let mut last = None;
    while bytes.len().saturating_sub(journal.bytes)
        >= consts::SHARED_JOURNAL_PREFIX
    {
        let start = journal.bytes + consts::SHARED_JOURNAL_PREFIX;
        let length = u32::from_le_bytes(
            bytes[journal.bytes..start]
                .try_into()
                .map_err(|_| ErrorKind::InvalidData)?,
        ) as usize;
        if length == 0 {
            return Err(ErrorKind::InvalidData.into());
        }
        let end = start.checked_add(length).ok_or(ErrorKind::InvalidData)?;
        if end > bytes.len() {
            break;
        }
        last = Some(start..end);
        journal.bytes = end;
        journal.records += 1;
    }
    journal.partial = journal.bytes != bytes.len();
    let state = match last {
        Some(range) => bytes[range].to_vec(),
        None => fs::read(path).await?,
    };
    Ok((state, journal))
}

// 교시: "공동 저장 공간 ... 에 상태 저장"
async fn write_at(
    file: &File,
    mut offset: usize,
    mut bytes: &[u8],
) -> Result<()> {
    while !bytes.is_empty() {
        let position =
            i64::try_from(offset).map_err(|_| ErrorKind::InvalidData)?;
        let count = file.write_to(position, bytes).await?;
        if count == 0 {
            return Err(ErrorKind::WriteZero.into());
        }
        offset += count as usize;
        bytes = &bytes[count as usize..];
    }
    Ok(())
}

pub fn object_path(
    root: &str,
    slot: usize,
    operation: &Operation,
    generation: Generation,
) -> Result<PathBuf> {
    let first = score(
        consts::PARTITION_DOMAIN,
        &operation.namespace,
        &operation.key,
    );
    let second =
        score(consts::OBJECT_DOMAIN, &operation.namespace, &operation.key);
    PathBuf::try_from(format!(
        "{}/{}/{:02x}/{:016x}{:016x}-{:020}-{:020}",
        root.trim_end_matches('/'),
        consts::SHARED_OBJECTS,
        slot,
        first,
        second,
        generation.term,
        generation.sequence
    ))
}

// 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능"
pub async fn publish(path: &PathBuf, bytes: &[u8]) -> Result<()> {
    let parent =
        PathBuf::try_from(path.parent().ok_or(ErrorKind::InvalidInput)?)?;
    let directory =
        File::open(&parent, FileOptions::default().directory().read_only())
            .await?;
    let result = publish_into(path, bytes, &directory).await;
    let closed = directory.close().await;
    result.and(closed)
}

// 교시: "공동 저장 공간 ... 에 상태 저장"
async fn publish_into(
    path: &PathBuf,
    bytes: &[u8],
    directory: &File,
) -> Result<()> {
    let mut random = [0; consts::SHARED_ENTROPY_BYTES];
    builtins::clock::fill_random(&mut random).await?;
    let pending = PathBuf::try_from(format!(
        "{}.{:016x}.pending",
        &path[..],
        u64::from_le_bytes(random)
    ))?;
    let file = File::open(
        &pending,
        FileOptions::default().create().truncate().write_only(),
    )
    .await?;
    let result = async {
        write_at(&file, 0, bytes).await?;
        file.flush().await?;
        builtins::fs::rename(&pending, path).await?;
        directory.flush().await
    }
    .await;
    let closed = file.close().await;
    result.and(closed)
}
