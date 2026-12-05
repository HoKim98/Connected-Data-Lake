use alloc::{
    format,
    string::{String, ToString},
    sync::Arc,
    vec::Vec,
};
use serde::{Deserialize, Serialize};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::RawFd,
    fs,
    futures::{self, FutureExt, TryStreamExt},
    path::PathBuf,
    pipe::{TypedPipe2, TypedRx, TypedTx},
    result::Result,
};
use wasm_direct_raft::Leadership;

use crate::{Assignment, Instance, Pool, consts, lookup, shared};

// 교시: "즉, 1:1 인계 계획은 취소한다"
// A generation names a shared publication space. A replacement reads that
// same space directly; it receives no application state from another Pod.
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    Deserialize,
    Eq,
    Ord,
    PartialEq,
    PartialOrd,
    Serialize,
)]
pub struct Generation {
    pub term: u64,
    pub sequence: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Plan {
    pub generation: Generation,
    pub leadership: Leadership,
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub(crate) repairing: bool,
    pub assignments: Vec<Assignment>,
    pub instances: Vec<Instance>,
    pub pools: Vec<Pool>,
}

// 교시: "공동 저장 공간 자체의 관리는 제어 평면이므로 대표가 함"
// The representative publishes the programmed generation and its exact
// instances together. Readiness reads this complete shared publication.
#[derive(Deserialize, Serialize)]
struct Readiness {
    #[serde(flatten)]
    generation: Generation,
    instances: Vec<Instance>,
}

// 교시: "샤딩 등 제어를 누가 할 것인지를 선출하는 기능"
// Only the representative publishes eligible replacement voters. The
// election library commits their ordinary joint membership transition.
#[derive(Deserialize, Serialize)]
pub(crate) struct Electors {
    pub generation: Generation,
    pub members: Vec<u64>,
}

impl Electors {
    pub(crate) async fn current(root: &str) -> Result<Option<Self>> {
        match Plan::latest(root, consts::ELECTORS_PREFIX).await? {
            Some(path) => {
                Ok(Some(serde_json::from_slice(&fs::read(&path).await?)?))
            }
            None => Ok(None),
        }
    }

    pub(crate) async fn publish(&self, root: &str) -> Result<()> {
        shared::Shared::initialize(root).await?;
        let path = PathBuf::try_from(format!(
            "{}/{}/{}{:020}-{:020}{}",
            root.trim_end_matches('/'),
            consts::SHARED_CONTROL,
            consts::ELECTORS_PREFIX,
            self.generation.term,
            self.generation.sequence,
            consts::JSON_SUFFIX
        ))?;
        shared::publish(&path, &serde_json::to_vec(self)?).await
    }
}

pub(crate) struct Read {
    slot: Option<usize>,
    reply: TypedTx<Result<Selection>, RawFd>,
}

struct Selection {
    generation: Generation,
    placement: Option<Placement>,
}

pub(crate) struct Placement {
    pub assignment: Arc<Assignment>,
    pub instance: Arc<Instance>,
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로"
#[derive(Clone, Copy)]
pub(crate) struct Reader {
    queue: TypedTx<Read, RawFd>,
}

// 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리"
// An ordered caller consumes each reply before submitting its next request.
pub(crate) struct Connection {
    reader: Reader,
    replies: Option<TypedPipe2<Result<Selection>>>,
}

impl Reader {
    pub(crate) fn new(queue: TypedTx<Read, RawFd>) -> Self {
        Self { queue }
    }

    // 교시: "즉시 새로운 업무를 맡을 수 있도록 하는 것을 원칙으로 함"
    pub(crate) async fn prepare(self) -> Result<Generation> {
        let mut connection = self.connect();
        let answer = connection.submit(None).await;
        let closed = connection.close().await;
        let answer = answer?;
        closed?;
        Ok(answer.generation)
    }

    pub(crate) fn connect(self) -> Connection {
        Connection {
            reader: self,
            replies: None,
        }
    }
}

impl Connection {
    pub(crate) async fn current(&mut self, slot: usize) -> Result<Placement> {
        self.submit(Some(slot))
            .await?
            .placement
            .ok_or_else(|| ErrorKind::NotFound.into())
    }

    async fn submit(&mut self, slot: Option<usize>) -> Result<Selection> {
        if self.replies.is_none() {
            self.replies =
                Some(builtins::pipe::pipe2(consts::REPLY_CAPACITY).await?);
        }
        let reply = self.replies.as_ref().unwrap();
        match self
            .reader
            .queue
            .send(Read {
                slot,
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

impl Plan {
    // 교시: "Gateway API 로 본연의 업무만을 맡을 수 있도록 라우팅을 최적화하고"
    pub(crate) async fn mark_ready(&self, root: &str) -> Result<()> {
        let path = PathBuf::try_from(format!(
            "{}/{}/{}",
            root.trim_end_matches('/'),
            consts::SHARED_CONTROL,
            consts::SHARED_READY
        ))?;
        let readiness = Readiness {
            generation: self.generation,
            instances: self.instances.clone(),
        };
        shared::publish(&path, &serde_json::to_vec(&readiness)?).await
    }

    pub(crate) async fn serving(
        root: &str,
        local: u64,
        incarnation: &str,
        prepared: Option<Generation>,
    ) -> Result<bool> {
        let ready = match fs::read(&PathBuf::try_from(format!(
            "{}/{}/{}",
            root.trim_end_matches('/'),
            consts::SHARED_CONTROL,
            consts::SHARED_READY
        ))?)
        .await
        {
            Ok(ready) => ready,
            Err(error) if error.kind() == &ErrorKind::NotFound => {
                return Ok(false);
            }
            Err(error) => return Err(error),
        };
        // 교시: "Gateway API 로 본연의 업무만을 맡을 수 있도록 라우팅을
        // 최적화하고". The small publication names the exact programmed
        // placement; each probe still reads its fresh shared selector.
        let ready: Readiness = serde_json::from_slice(&ready)?;
        if prepared.is_some_and(|generation| generation != ready.generation) {
            return Ok(false);
        }
        if Self::selected(root).await?.as_ref().map(|path| &path[..])
            != Some(&Self::path(root, ready.generation)?[..])
        {
            return Ok(false);
        }
        let Some(instance) = ready.instances.iter().find(|instance| {
            instance.id == local && instance.incarnation == incarnation
        }) else {
            return Ok(false);
        };
        let hostname =
            fs::read(&PathBuf::try_from(consts::HOSTNAME_PATH)?).await?;
        Ok(instance.pod == core::str::from_utf8(&hostname)?.trim())
    }

    pub async fn current(root: &str) -> Result<Option<Self>> {
        match Self::latest(root, consts::PLAN_PREFIX).await? {
            Some(path) => {
                Ok(Some(serde_json::from_slice(&fs::read(&path).await?)?))
            }
            None => Ok(None),
        }
    }

    // 교시: "각 인스턴스는 독자적인 상태 관리를 하지 못 하고"
    // Queued lookups share one fresh authoritative generation read. The
    // immutable parsed publication is reused only for that exact filename.
    pub(crate) async fn owner(
        root: &str,
        queue: TypedRx<Read, RawFd>,
        lookups: lookup::Reader,
        local: u64,
        incarnation: &str,
    ) -> Result<()> {
        // 교시: "KV 가 항상 20 쓰레드 이상에서 60초간 무한한 동시 부하
        // 요청에서도 90% 가 10ms 내에, 99% 가 20ms 내에"
        // The immutable publication owns each assignment once. Queue replies
        // retain that exact publication without copying its previous paths.
        let mut current = None::<(
            PathBuf,
            Generation,
            Vec<Arc<Assignment>>,
            Vec<Arc<Instance>>,
        )>;
        let received = queue.next().fuse();
        futures::pin_mut!(received);
        loop {
            let request = match received.as_mut().await {
                Ok(request) => request,
                Err(error) if error.kind() == &ErrorKind::ConnectionReset => {
                    return Ok(());
                }
                Err(error) => return Err(error),
            };
            received.set(queue.next().fuse());
            let mut requests = Vec::with_capacity(consts::PLAN_READ_BATCH);
            requests.push(request);
            let mut closed = None;
            // 교시: "KV 가 항상 20 쓰레드 이상에서 60초간 무한한 동시 부하
            // 요청에서도 90% 가 10ms 내에, 99% 가 20ms 내에"
            // Collect only requests already submitted before the fresh read.
            // Keep a pending receive alive and never wait to fill the batch.
            while requests.len() < consts::PLAN_READ_BATCH {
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
            let loaded: Result<()> = async {
                let path = Self::selected(root)
                    .await?
                    .ok_or(ErrorKind::Interrupted)?;
                if current
                    .as_ref()
                    .is_none_or(|(previous, _, _, _)| previous[..] != path[..])
                {
                    let plan: Self =
                        serde_json::from_slice(&fs::read(&path).await?)?;
                    let assignments: Vec<_> =
                        plan.assignments.into_iter().map(Arc::new).collect();
                    // 교시: "즉시 새로운 업무를 맡을 수 있도록 하는 것을
                    // 원칙으로 함". The slot's ordinary queue serializes
                    // initialization with live shared identity registration.
                    for assignment in &assignments {
                        if assignment.instance == local
                            && assignment.incarnation == incarnation
                        {
                            lookups.initialize(assignment.clone()).await?;
                        }
                    }
                    if Self::selected(root)
                        .await?
                        .as_ref()
                        .map(|value| &value[..])
                        != Some(&path[..])
                    {
                        return Err(ErrorKind::Interrupted.into());
                    }
                    current = Some((
                        path,
                        plan.generation,
                        assignments,
                        plan.instances.into_iter().map(Arc::new).collect(),
                    ));
                }
                Ok(())
            }
            .await;
            for request in requests {
                let answer = (|| {
                    if let Err(error) = &loaded {
                        return Err(error.kind().clone().into());
                    }
                    let (_, generation, assignments, instances) =
                        current.as_ref().ok_or(ErrorKind::Interrupted)?;
                    let Some(slot) = request.slot else {
                        return Ok(Selection {
                            generation: *generation,
                            placement: None,
                        });
                    };
                    let assignment = assignments
                        .iter()
                        .find(|assignment| assignment.slot == slot)
                        .ok_or(ErrorKind::NotFound)?
                        .clone();
                    let instance = instances
                        .iter()
                        .find(|instance| instance.id == assignment.instance)
                        .ok_or(ErrorKind::NotFound)?
                        .clone();
                    Ok(Selection {
                        generation: *generation,
                        placement: Some(Placement {
                            assignment,
                            instance,
                        }),
                    })
                })();
                let _ = request.reply.send(answer).await;
            }
            // 교시: "각 task 는 ... 각각의 전문분야를 가지는 서브시스템"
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

    async fn latest(root: &str, prefix: &str) -> Result<Option<PathBuf>> {
        let path = PathBuf::try_from(format!(
            "{}/{}",
            root.trim_end_matches('/'),
            consts::SHARED_CONTROL
        ))?;
        match Self::newest(&path, prefix).await? {
            Some(name) => {
                Ok(Some(PathBuf::try_from(format!("{}/{}", &path[..], name))?))
            }
            None => Ok(None),
        }
    }

    // 교시: "각 인스턴스는 독자적인 상태 관리를 하지 못 하고"
    // Every lookup reads the shared selector. Full immutable publications
    // stay available after their older selector entries have been removed.
    async fn selected(root: &str) -> Result<Option<PathBuf>> {
        let directory = Self::selectors(root)?;
        match Self::newest(&directory, consts::PLAN_PREFIX).await? {
            Some(name) => Ok(Some(PathBuf::try_from(format!(
                "{}/{}/{}",
                root.trim_end_matches('/'),
                consts::SHARED_CONTROL,
                name,
            ))?)),
            None => Ok(None),
        }
    }

    fn selectors(root: &str) -> Result<PathBuf> {
        PathBuf::try_from(format!(
            "{}/{}/{}",
            root.trim_end_matches('/'),
            consts::SHARED_CONTROL,
            consts::PLAN_SELECTORS,
        ))
    }

    fn path(root: &str, generation: Generation) -> Result<PathBuf> {
        PathBuf::try_from(format!(
            "{}/{}/{}{:020}-{:020}{}",
            root.trim_end_matches('/'),
            consts::SHARED_CONTROL,
            consts::PLAN_PREFIX,
            generation.term,
            generation.sequence,
            consts::JSON_SUFFIX,
        ))
    }

    // 교시: "대표가 사라졌을 때 즉시 재선출하는 역할만 맡는다."
    // Records above the quorum-confirmed term come from a retired election
    // history of this shared volume. The confirmed representative removes
    // them, selectors first, so its own term publishes the next records.
    pub(crate) async fn retire(root: &str, term: u64) -> Result<()> {
        let control = PathBuf::try_from(format!(
            "{}/{}",
            root.trim_end_matches('/'),
            consts::SHARED_CONTROL
        ))?;
        for directory in [Self::selectors(root)?, control] {
            let mut entries =
                match builtins::fs_stream::listdir(&directory).await {
                    Ok(entries) => entries,
                    Err(error) if error.kind() == &ErrorKind::NotFound => {
                        continue;
                    }
                    Err(error) => return Err(error),
                };
            while let Some(entry) = entries.try_next().await? {
                let name = entry.name().map_err(|_| ErrorKind::InvalidData)?;
                let name = name.to_str().map_err(|_| ErrorKind::InvalidData)?;
                let Some(prefix) =
                    [consts::PLAN_PREFIX, consts::ELECTORS_PREFIX]
                        .into_iter()
                        .find(|prefix| name.starts_with(prefix))
                else {
                    continue;
                };
                if name.ends_with(consts::JSON_SUFFIX)
                    && name
                        .get(
                            prefix.len()
                                ..prefix.len() + consts::GENERATION_DIGITS,
                        )
                        .and_then(|digits| digits.parse::<u64>().ok())
                        .is_some_and(|retired| retired > term)
                {
                    match builtins::fs::unlink(&PathBuf::try_from(format!(
                        "{}/{}",
                        &directory[..],
                        name,
                    ))?)
                    .await
                    {
                        Ok(()) => {}
                        Err(error) if error.kind() == &ErrorKind::NotFound => {}
                        Err(error) => return Err(error),
                    }
                }
            }
        }
        Ok(())
    }

    async fn newest(path: &PathBuf, prefix: &str) -> Result<Option<String>> {
        let mut entries = match builtins::fs_stream::listdir(&path).await {
            Ok(entries) => entries,
            Err(error) if error.kind() == &ErrorKind::NotFound => {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        let mut latest = None::<String>;
        while let Some(entry) = entries.try_next().await? {
            let name = entry.name().map_err(|_| ErrorKind::InvalidData)?;
            let name = name.to_str().map_err(|_| ErrorKind::InvalidData)?;
            if name.starts_with(prefix)
                && name.ends_with(consts::JSON_SUFFIX)
                && latest
                    .as_ref()
                    .is_none_or(|previous| name > previous.as_str())
            {
                latest = Some(name.to_string());
            }
        }
        Ok(latest)
    }

    // 교시: "공동 저장 공간 자체의 관리는 제어 평면이므로 대표가 함"
    pub async fn publish(&self, root: &str) -> Result<()> {
        shared::Shared::initialize(root).await?;
        for pool in &self.pools {
            shared::Shared::initialize(&pool.path).await?;
            for slot in 0..consts::SHARD_SLOTS {
                builtins::fs::mkdir(
                    &PathBuf::try_from(format!(
                        "{}/{}/{:02x}",
                        pool.path.trim_end_matches('/'),
                        consts::SHARED_OBJECTS,
                        slot
                    ))?,
                    consts::SHARED_DIRECTORY_MODE,
                    true,
                )
                .await?;
            }
        }
        let path = Self::path(root, self.generation)?;
        shared::publish(&path, &serde_json::to_vec(self)?).await?;
        // 교시: "공동 저장 공간 자체의 관리는 제어 평면이므로 대표가 함"
        // Publish before pruning. A delayed older representative can add its
        // own lower entry but always preserves every greater generation.
        let directory = Self::selectors(root)?;
        builtins::fs::mkdir(&directory, consts::SHARED_DIRECTORY_MODE, true)
            .await?;
        let name = path[..].rsplit('/').next().ok_or(ErrorKind::InvalidData)?;
        shared::publish(
            &PathBuf::try_from(format!("{}/{}", &directory[..], name))?,
            &[],
        )
        .await?;
        let mut entries = builtins::fs_stream::listdir(&directory).await?;
        while let Some(entry) = entries.try_next().await? {
            let previous = entry.name().map_err(|_| ErrorKind::InvalidData)?;
            let previous =
                previous.to_str().map_err(|_| ErrorKind::InvalidData)?;
            if previous.starts_with(consts::PLAN_PREFIX)
                && previous.ends_with(consts::JSON_SUFFIX)
                && previous < name
            {
                match builtins::fs::unlink(&PathBuf::try_from(format!(
                    "{}/{}",
                    &directory[..],
                    previous,
                ))?)
                .await
                {
                    Ok(()) => {}
                    Err(error) if error.kind() == &ErrorKind::NotFound => {}
                    Err(error) => return Err(error),
                }
            }
        }
        Ok(())
    }

    pub fn assignment(&self, slot: usize) -> Result<&Assignment> {
        self.assignments
            .iter()
            .find(|assignment| assignment.slot == slot)
            .ok_or_else(|| ErrorKind::NotFound.into())
    }

    pub fn instance(&self, id: u64) -> Result<&Instance> {
        self.instances
            .iter()
            .find(|instance| instance.id == id)
            .ok_or_else(|| ErrorKind::NotFound.into())
    }

    pub fn pool(&self, name: &str) -> Result<&Pool> {
        self.pools
            .iter()
            .find(|pool| pool.name == name)
            .ok_or_else(|| ErrorKind::NotFound.into())
    }
}
