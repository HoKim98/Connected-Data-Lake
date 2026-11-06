use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet, VecDeque},
    format,
    string::{String, ToString},
    sync::Arc,
    vec::Vec,
};
use core::{future::Future, pin::Pin, task::Poll};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::RawFd,
    fs::{self, File, FileOptions},
    futures::{self, FutureExt, TryStreamExt},
    path::PathBuf,
    pipe::{TypedPipe2, TypedRx, TypedTx},
    result::Result,
};

use crate::{Assignment, consts, plan::Generation, shared};

type Directory = BTreeMap<String, BTreeMap<Generation, String>>;

// 교시: "각 인스턴스는 독자적인 상태 관리를 하지 못 하고"
// The slot owns only a descriptor. Every batch reads the shared bytes again.
#[derive(Default)]
struct Membership {
    file: Option<(PathBuf, File)>,
}

impl Membership {
    async fn read(&mut self, path: &PathBuf) -> Result<Vec<u8>> {
        if self
            .file
            .as_ref()
            .is_none_or(|(current, _)| current[..] != path[..])
        {
            self.close().await?;
            let file =
                File::open(path, FileOptions::default().read_only()).await?;
            self.file = Some((path.clone(), file));
        }
        self.file.as_ref().unwrap().1.read().await
    }

    // 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능"
    async fn close(&mut self) -> Result<()> {
        if let Some((_, file)) = self.file.take() {
            file.close().await?;
        }
        Ok(())
    }
}

// 교시: "이때 존재하지 않는 링크에 대한 처리 등도 포함한다."
pub(crate) struct Read {
    assignment: Arc<Assignment>,
    identity: Option<String>,
    record: bool,
    reply: TypedTx<Result<Option<PathBuf>>, RawFd>,
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로"
#[derive(Clone, Copy)]
pub(crate) struct Reader {
    queue: TypedTx<Read, RawFd>,
}

// 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리"
// The execution queue owns this reply pipe through complete exchanges.
pub(crate) struct Connection {
    reader: Reader,
    replies: Option<TypedPipe2<Result<Option<PathBuf>>>>,
}

impl Reader {
    pub(crate) fn new(queue: TypedTx<Read, RawFd>) -> Self {
        Self { queue }
    }

    pub(crate) fn connect(self) -> Connection {
        Connection {
            reader: self,
            replies: None,
        }
    }

    // 교시: "즉시 새로운 업무를 맡을 수 있도록 하는 것을 원칙으로 함"
    pub(crate) async fn initialize(
        self,
        assignment: Arc<Assignment>,
    ) -> Result<()> {
        let mut connection = self.connect();
        let answer = connection.submit(assignment, None, false).await;
        let closed = connection.close().await;
        answer?;
        closed
    }
}

impl Connection {
    pub(crate) async fn current(
        &mut self,
        assignment: Arc<Assignment>,
        identity: &str,
    ) -> Result<Option<PathBuf>> {
        self.submit(assignment, Some(identity), false).await
    }

    // 교시: "공동 저장 공간 ... 에 상태 저장"
    // Membership becomes durable before the first state publication.
    pub(crate) async fn record(
        &mut self,
        assignment: Arc<Assignment>,
        identity: &str,
    ) -> Result<()> {
        self.submit(assignment, Some(identity), true)
            .await
            .map(|_| ())
    }

    async fn submit(
        &mut self,
        assignment: Arc<Assignment>,
        identity: Option<&str>,
        record: bool,
    ) -> Result<Option<PathBuf>> {
        if self.replies.is_none() {
            self.replies =
                Some(builtins::pipe::pipe2(consts::REPLY_CAPACITY).await?);
        }
        let reply = self.replies.as_ref().unwrap();
        match self
            .reader
            .queue
            .send(Read {
                assignment,
                identity: identity.map(ToString::to_string),
                record,
                reply: reply.tx.detach(),
            })
            .await
        {
            Ok(()) => reply.rx.next().await?,
            Err(error) => Err(error),
        }
    }

    // 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능"
    pub(crate) async fn close(self) -> Result<()> {
        if let Some(reply) = self.replies {
            let read = reply.rx.close().await;
            let write = reply.tx.close().await;
            read.and(write)
        } else {
            Ok(())
        }
    }
}

// 교시: "각 task 는 VPN, 파일시스템 등 각각의 전문분야를 가지는
// 서브시스템이기도 하다."
// Each slot owns its fresh shared reads and serialization queue. Its pending
// filesystem operation leaves every other slot's admission and replies live.
pub(crate) async fn run(queue: TypedRx<Read, RawFd>) -> Result<()> {
    type Work = Pin<Box<dyn Future<Output = Result<()>>>>;
    let mut slots = BTreeMap::<usize, TypedTx<Read>>::new();
    let mut workers = VecDeque::<Work>::new();
    let received = queue.next().fuse();
    futures::pin_mut!(received);
    let answer = loop {
        let completed = futures::future::poll_fn(|context| {
            for _ in 0..workers.len() {
                let mut work = workers.pop_front().unwrap();
                if let Poll::Ready(answer) = work.as_mut().poll(context) {
                    return Poll::Ready(answer);
                }
                workers.push_back(work);
            }
            Poll::Pending
        })
        .fuse();
        futures::pin_mut!(completed);
        futures::select_biased! {
            result = completed => break result,
            result = received => {
                let request = match result {
                    Ok(request) => request,
                    Err(error) if error.kind() == &ErrorKind::ConnectionReset => {
                        break Ok(());
                    }
                    Err(error) => break Err(error),
                };
                received.set(queue.next().fuse());
                let slot = request.assignment.slot;
                if !slots.contains_key(&slot) {
                    let work = builtins::pipe::pipe2(
                        consts::SHARED_LOOKUP_BATCH as i32,
                    )
                    .await?;
                    workers.push_back(Box::pin(async move {
                        let answer = run_slot(work.rx.detach()).await;
                        let closed = work.rx.close().await;
                        answer.and(closed)
                    }));
                    slots.insert(slot, work.tx);
                }
                if let Err(error) = slots[&slot].send(request).await {
                    break Err(error);
                }
            },
        }
    };
    // 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능"
    // Closing admission leaves each receiver alive through its queued work.
    let mut settled = answer;
    for (_, slot) in slots {
        settled = settled.and(slot.close().await);
    }
    while let Some(work) = workers.pop_front() {
        settled = settled.and(work.await);
    }
    settled
}

// 교시: "각 인스턴스는 독자적인 상태 관리를 하지 못 하고"
// Already submitted requests share a fresh read in their own slot only.
// Each completed batch discards its shared directory and absence results.
async fn run_slot(queue: TypedRx<Read, RawFd>) -> Result<()> {
    let mut membership = Membership::default();
    let answer = run_slot_requests(queue, &mut membership).await;
    answer.and(membership.close().await)
}

// 교시: "각 task 는 VPN, 파일시스템 등 각각의 전문분야를 가지는
// 서브시스템이기도 하다."
async fn run_slot_requests(
    queue: TypedRx<Read, RawFd>,
    membership: &mut Membership,
) -> Result<()> {
    let received = queue.next().fuse();
    futures::pin_mut!(received);
    loop {
        let first = match received.as_mut().await {
            Ok(request) => request,
            Err(error) if error.kind() == &ErrorKind::ConnectionReset => {
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        received.set(queue.next().fuse());
        let mut requests = Vec::with_capacity(consts::SHARED_LOOKUP_BATCH);
        requests.push(first);
        let mut closed = None;
        while requests.len() < consts::SHARED_LOOKUP_BATCH {
            match received.as_mut().now_or_never() {
                Some(Ok(request)) => {
                    requests.push(request);
                    received.set(queue.next().fuse());
                }
                Some(Err(error)) => {
                    closed = Some(error);
                    break;
                }
                None => break,
            }
        }
        // 교시: "샤드는 각자의 역할을 분담하고"
        // Each slot returns its completed reads without waiting for another
        // slot's directory. The batch still owns every admitted request.
        let mut slots = BTreeMap::<_, Vec<&Read>>::new();
        for request in &requests {
            slots
                .entry((
                    request.assignment.slot,
                    request.assignment.generation,
                    request.assignment.path.as_str(),
                ))
                .or_default()
                .push(request);
        }
        for requests in slots.into_values() {
            complete(requests, membership).await;
        }
        wasm_direct_core::future::yield_now().await;
        if let Some(error) = closed {
            return if error.kind() == &ErrorKind::ConnectionReset {
                Ok(())
            } else {
                Err(error)
            };
        }
    }
}

// 교시: "이때 존재하지 않는 링크에 대한 처리 등도 포함한다."
async fn complete(requests: Vec<&Read>, source: &mut Membership) {
    let bytes = membership(&requests, source).await;
    // 교시: "각 인스턴스는 독자적인 상태 관리를 하지 못 하고"
    // Borrow only the complete fresh canonical identity array for this batch.
    // The writer retains its ordered representation in shared storage.
    let membership: Result<Vec<&str>> = match &bytes {
        Ok(bytes) => serde_json::from_slice::<Vec<&str>>(bytes)
            .map_err(|error| error.into()),
        Err(error) => Err(error.kind().clone().into()),
    };
    let mut present = Vec::new();
    for request in &requests {
        let answer = match &membership {
            Ok(_) if request.record || request.identity.is_none() => Ok(None),
            Ok(members)
                if members
                    .binary_search(&request.identity.as_deref().unwrap())
                    .is_err() =>
            {
                Ok(None)
            }
            Ok(_) => {
                present.push(*request);
                continue;
            }
            Err(error) => Err(error.kind().clone().into()),
        };
        let _ = request.reply.send(answer).await;
    }
    let requests = present;
    // 교시: "이때 존재하지 않는 링크에 대한 처리 등도 포함한다."
    // A fresh scan retains only the identities already submitted in
    // this batch. Requests keep the borrowed roots alive through reply.
    let mut directories = BTreeMap::<_, BTreeSet<&str>>::new();
    for request in &requests {
        let assignment = &request.assignment;
        for root in core::iter::once(&assignment.path)
            .chain(assignment.previous.iter().map(|entry| &entry.path))
        {
            directories
                .entry((root.trim_end_matches('/'), assignment.slot))
                .or_default()
                .insert(request.identity.as_deref().unwrap());
        }
    }
    // 교시: "샤드는 각자의 역할을 분담하고"
    // Independent shared directories submit their reads concurrently.
    let directories: BTreeMap<_, _> =
        futures::future::join_all(directories.into_iter().map(
            |((root, slot), identities)| async move {
                let entries = read(root, slot, Some(&identities)).await;
                ((root, slot), entries)
            },
        ))
        .await
        .into_iter()
        .collect();
    for request in &requests {
        let answer = select(request, &directories);
        let _ = request.reply.send(answer).await;
    }
}

// 교시: "각 인스턴스는 독자적인 상태 관리를 하지 못 하고"
// Every admitted batch reads the shared membership bytes. Only the owning
// lookup queue adds identities, before their state is first published.
async fn membership(
    requests: &[&Read],
    source: &mut Membership,
) -> Result<Vec<u8>> {
    let assignment = &requests[0].assignment;
    let path = membership_path(
        &assignment.path,
        assignment.slot,
        assignment.generation,
    )?;
    let (mut bytes, mut changed) = match source.read(&path).await {
        Ok(bytes) => (bytes, false),
        Err(error) if error.kind() == &ErrorKind::NotFound => {
            (serde_json::to_vec(&preceding(assignment).await?)?, true)
        }
        Err(error) => return Err(error),
    };
    // 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
    // Ordinary lookups borrow the fresh bytes. Only a registration needs an
    // owned ordered set to publish a new identity before its state appears.
    if requests.iter().any(|request| request.record) {
        let mut members: BTreeSet<String> = serde_json::from_slice(&bytes)?;
        for request in requests {
            if request.record {
                changed |= members.insert(request.identity.clone().unwrap());
            }
        }
        if changed {
            bytes = serde_json::to_vec(&members)?;
        }
    }
    if changed {
        // 교시: "공동 저장 공간 ... 에 상태 저장"
        // Only this slot queue publishes its generation's membership. Close
        // the descriptor before replacement so the next read opens that file.
        source.close().await?;
        shared::publish(&path, &bytes).await?;
    }
    Ok(bytes)
}

// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
fn membership_path(
    root: &str,
    slot: usize,
    generation: Generation,
) -> Result<PathBuf> {
    PathBuf::try_from(format!(
        "{}/{}/{:02x}/{}{:020}-{:020}{}",
        root.trim_end_matches('/'),
        consts::SHARED_OBJECTS,
        slot,
        consts::SHARED_MEMBERSHIP_PREFIX,
        generation.term,
        generation.sequence,
        consts::JSON_SUFFIX
    ))
}

// 교시: "언제든지 다른 인스턴스가 생성 혹은 삭제되어 업무 공간이
// 달라지더라도 즉시 새로운 업무를 맡을 수 있도록 하는 것을 원칙으로 함"
// A preceding index already includes earlier roots. Read it after admission
// to the new generation; old writers still fence every acknowledgement.
async fn preceding(assignment: &Assignment) -> Result<BTreeSet<String>> {
    // 교시: "언제든지 다른 인스턴스가 생성 혹은 삭제되어 업무 공간이
    // 달라지더라도 즉시 새로운 업무를 맡을 수 있도록 하는 것을 원칙으로 함"
    // Preserve generation priority while independent shared opens overlap.
    let mut offset = 0;
    while offset < assignment.previous.len() {
        let count = if offset == 0 {
            1
        } else {
            consts::SHARED_MEMBERSHIP_READS
        };
        let end = (offset + count).min(assignment.previous.len());
        let reads = futures::future::join_all(
            assignment.previous[offset..end]
                .iter()
                .map(|previous| async {
                    let path = membership_path(
                        &previous.path,
                        assignment.slot,
                        previous.generation,
                    )?;
                    fs::read(&path).await
                }),
        )
        .await;
        for read in reads {
            match read {
                Ok(bytes) => return Ok(serde_json::from_slice(&bytes)?),
                Err(error) if error.kind() == &ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        offset = end;
    }
    let roots: BTreeSet<_> = core::iter::once(&assignment.path)
        .chain(assignment.previous.iter().map(|entry| &entry.path))
        .collect();
    let directories =
        futures::future::join_all(roots.into_iter().map(|root| {
            read(root.trim_end_matches('/'), assignment.slot, None)
        }))
        .await;
    let mut members = BTreeSet::new();
    for directory in directories {
        members.extend(directory?.into_keys());
    }
    Ok(members)
}

// 교시: "공동 저장 공간 ... 에 상태 저장"
async fn read(
    root: &str,
    slot: usize,
    identities: Option<&BTreeSet<&str>>,
) -> Result<Directory> {
    let path = PathBuf::try_from(format!(
        "{}/{}/{:02x}",
        root,
        consts::SHARED_OBJECTS,
        slot
    ))?;
    let mut directory = Directory::new();
    let mut entries = match builtins::fs_stream::listdir(&path).await {
        Ok(entries) => entries,
        Err(error) if error.kind() == &ErrorKind::NotFound => {
            return Ok(directory);
        }
        Err(error) => return Err(error),
    };
    while let Some(entry) = entries.try_next().await? {
        let name = entry.name().map_err(|_| ErrorKind::InvalidData)?;
        let name = name.to_str().map_err(|_| ErrorKind::InvalidData)?;
        let Some((prefix, sequence)) = name.rsplit_once('-') else {
            continue;
        };
        let Some((identity, term)) = prefix.rsplit_once('-') else {
            continue;
        };
        if identities.is_some_and(|identities| !identities.contains(identity)) {
            continue;
        }
        let (Ok(term), Ok(sequence)) = (term.parse(), sequence.parse()) else {
            continue;
        };
        if name != format!("{}-{:020}-{:020}", identity, term, sequence) {
            continue;
        }
        directory
            .entry(identity.to_string())
            .or_default()
            .insert(Generation { term, sequence }, name.to_string());
    }
    Ok(directory)
}

// 교시: "언제든지 다른 인스턴스가 생성 혹은 삭제되어 업무 공간이
// 달라지더라도 즉시 새로운 업무를 맡을 수 있도록 하는 것을 원칙으로 함"
fn select(
    request: &Read,
    directories: &BTreeMap<(&str, usize), Result<Directory>>,
) -> Result<Option<PathBuf>> {
    let assigned = &request.assignment;
    for (root, generation) in
        core::iter::once((&assigned.path, assigned.generation)).chain(
            assigned
                .previous
                .iter()
                .map(|entry| (&entry.path, entry.generation)),
        )
    {
        let key = (root.trim_end_matches('/'), assigned.slot);
        let entries = directories.get(&key).ok_or(ErrorKind::InvalidData)?;
        let entries = match entries {
            Ok(entries) => entries,
            Err(error) => return Err(error.kind().clone().into()),
        };
        if let Some(name) = entries
            .get(request.identity.as_ref().unwrap())
            .and_then(|entries| entries.get(&generation))
        {
            return Ok(Some(PathBuf::try_from(format!(
                "{}/{}/{:02x}/{}",
                key.0,
                consts::SHARED_OBJECTS,
                assigned.slot,
                name
            ))?));
        }
    }
    Ok(None)
}
