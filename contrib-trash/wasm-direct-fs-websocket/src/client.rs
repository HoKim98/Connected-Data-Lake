//! Native submission and completion progress on the core runtime.

use crate::{
    Parameters,
    consts::{HANDOFF_ACK, HANDOFF_READY, HANDOFF_REQUEST},
    nvme::Namespace,
    wire::{Command, Completion, MAX_DATA, MAX_MESSAGE, Submission},
};
use alloc::{
    collections::{BTreeMap, VecDeque},
    rc::Rc,
    vec::Vec,
};
use core::{
    cell::RefCell,
    mem,
    pin::pin,
    task::{Poll, Waker},
};
use serde_json::Value;
use wasm_direct_core::{
    error::{Error, ErrorKind, bail},
    future::yield_now,
    futures::{
        channel::oneshot,
        future::{Either, poll_fn, select},
    },
    result::Result,
};
use wasm_direct_tls::websocket::{Receiver, Sender};

struct Pending {
    result: oneshot::Sender<Result<Completion>>,
    sent: bool,
}

struct Queue {
    parameters: Parameters,
    submissions: VecDeque<(u16, Vec<u8>)>,
    pending: BTreeMap<u16, Pending>,
    next: u16,
    head: u16,
    phase: bool,
    running: bool,
    pausing: bool,
    drained: bool,
    error: Option<Error>,
    space: Vec<Waker>,
    available: Option<Waker>,
    stopping: Option<Waker>,
}

/// One queue pair on an authenticated filesystem connection.
///
/// The caller polls `run` beside its requests and closes the transport after
/// `run` returns or is dropped. Queue handles stay within that core runtime.
#[derive(Clone)]
pub struct Client {
    queue: Rc<RefCell<Queue>>,
    namespace: Option<Namespace>,
}

impl Client {
    pub fn new(parameters: Parameters) -> Result<Self> {
        Self::with_namespace(parameters, None)
    }

    // 교시: "마운트 드라이버는 NVMe-over-WebSocket, FS-over-WebSocket 만
    // 허용하고, 예외는 없다."
    pub fn with_namespace(
        parameters: Parameters,
        namespace: Option<Namespace>,
    ) -> Result<Self> {
        parameters.validate()?;
        if let Some(namespace) = &namespace {
            namespace.validate()?;
        }
        Ok(Self {
            namespace,
            queue: Rc::new(RefCell::new(Queue {
                parameters,
                submissions: VecDeque::new(),
                pending: BTreeMap::new(),
                next: 0,
                head: 0,
                phase: true,
                running: false,
                pausing: false,
                drained: false,
                error: None,
                space: Vec::new(),
                available: None,
                stopping: None,
            })),
        })
    }

    pub fn outstanding(&self) -> usize {
        self.queue.borrow().pending.len()
    }

    /// Waits for both a submission slot and room for its largest completion.
    /// Cancelling the caller keeps its CID reserved until the peer completes
    /// it.
    pub async fn execute(
        &self,
        metadata: &Value,
        data: &[u8],
    ) -> Result<Completion> {
        if !metadata.is_object() || data.len() > MAX_DATA {
            bail!(InvalidInput, "invalid filesystem command payload");
        }
        if self.namespace.is_some() {
            bail!(InvalidInput, "filesystem command names an NVMe queue");
        }
        self.submit(|cid| Command::encode(cid, metadata, data))
            .await
    }

    pub async fn nvme(
        &self,
        entry: Submission,
        data: &[u8],
    ) -> Result<Completion> {
        let namespace =
            self.namespace.as_ref().ok_or(ErrorKind::InvalidInput)?;
        let length = namespace.transfer(&entry)?;
        let payload = if entry.opcode == crate::nvme::WRITE {
            length
        } else {
            0
        };
        if data.len() != payload {
            bail!(InvalidInput, "NVMe payload differs from its block count");
        }
        let completion = self
            .submit(|cid| Ok(Command::encode_nvme(cid, entry, data)))
            .await?;
        let length = if entry.opcode == crate::nvme::READ {
            length
        } else {
            0
        };
        if completion.data().len() != length {
            bail!(InvalidData, "NVMe completion differs from its block count");
        }
        Ok(completion)
    }

    async fn submit(
        &self,
        encode: impl FnOnce(u16) -> Result<Vec<u8>>,
    ) -> Result<Completion> {
        poll_fn(|cx| {
            let mut queue = self.queue.borrow_mut();
            if let Some(error) = &queue.error {
                return Poll::Ready(Err(error.clone()));
            }
            let count = queue.pending.len();
            if count < usize::from(queue.parameters.depth)
                && (count + 1) * MAX_MESSAGE <= queue.parameters.bytes as usize
            {
                return Poll::Ready(Ok(()));
            }
            if !queue.space.iter().any(|waker| waker.will_wake(cx.waker())) {
                queue.space.push(cx.waker().clone());
            }
            Poll::Pending
        })
        .await?;
        let (result, receiver) = oneshot::channel();
        let waker = {
            let mut queue = self.queue.borrow_mut();
            let mut cid = queue.next;
            while queue.pending.contains_key(&cid) {
                cid = cid.wrapping_add(1);
            }
            let bytes = encode(cid)?;
            queue.next = cid.wrapping_add(1);
            queue.pending.insert(
                cid,
                Pending {
                    result,
                    sent: false,
                },
            );
            queue.submissions.push_back((cid, bytes));
            queue.available.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
        let completion =
            receiver.await.map_err(|_| ErrorKind::ConnectionAborted)??;
        completion.result()?;
        Ok(completion)
    }

    pub fn close(&self) {
        self.fail(ErrorKind::ConnectionAborted.into());
    }

    fn fail(&self, error: Error) {
        let (pending, space, available, stopping) = {
            let mut queue = self.queue.borrow_mut();
            if queue.error.is_some() {
                return;
            }
            queue.error = Some(error.clone());
            queue.submissions.clear();
            (
                mem::take(&mut queue.pending),
                mem::take(&mut queue.space),
                queue.available.take(),
                queue.stopping.take(),
            )
        };
        for pending in pending.into_values() {
            let _ = pending.result.send(Err(error.clone()));
        }
        for waker in space
            .into_iter()
            .chain([available, stopping].into_iter().flatten())
        {
            waker.wake();
        }
    }

    fn complete(&self, completion: Completion) -> Result<()> {
        let (pending, space, available) = {
            let mut queue = self.queue.borrow_mut();
            let entry = completion.entry;
            // The phase transition follows core's NVMe ring completion head.
            if entry.sqid != queue.parameters.id
                || entry.sqhead >= queue.parameters.depth
                || entry.status & 1 != u16::from(queue.phase)
                || !queue
                    .pending
                    .get(&entry.cid)
                    .is_some_and(|pending| pending.sent)
            {
                bail!(
                    InvalidData,
                    "filesystem completion does not name an outstanding command"
                );
            }
            let pending = queue
                .pending
                .remove(&entry.cid)
                .ok_or(ErrorKind::InvalidData)?;
            queue.head = (queue.head + 1) % queue.parameters.depth;
            queue.phase ^= queue.head == 0;
            // A paused queue sends its drained answer after this CQ.
            let available = if queue.pausing {
                queue.available.take()
            } else {
                None
            };
            (pending, mem::take(&mut queue.space), available)
        };
        let _ = pending.result.send(Ok(completion));
        for waker in space.into_iter().chain(available) {
            waker.wake();
        }
        Ok(())
    }

    /// Drives both directions without waiting for earlier CIDs to complete.
    /// Returns once the serving controller retains this queue for its
    /// successor; the caller then runs it on the successor's connection.
    pub async fn run(
        &self,
        receiver: &mut Receiver<'_>,
        sender: Sender<'_>,
    ) -> Result<()> {
        {
            let mut queue = self.queue.borrow_mut();
            if let Some(error) = &queue.error {
                return Err(error.clone());
            }
            if queue.running {
                bail!(AlreadyExists, "filesystem queue already has a receiver");
            }
            queue.running = true;
        }
        struct Active<'a>(&'a Client);
        impl Drop for Active<'_> {
            fn drop(&mut self) {
                if self.0.queue.borrow().running {
                    self.0.close();
                }
            }
        }
        let _active = Active(self);
        let send = async {
            loop {
                let (text, bytes) = poll_fn(|cx| {
                    let mut queue = self.queue.borrow_mut();
                    if let Some(error) = &queue.error {
                        return Poll::Ready(Err(error.clone()));
                    }
                    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등
                    // 일체 연결이 끊기지 않게 하는 것을 포함한다."
                    // Only an acknowledged handoff reconnects a queue. No
                    // submitted write is replayed: every sent CQ arrives
                    // before the driver acknowledges the pause.
                    if queue.pausing {
                        if !queue.drained
                            && !queue
                                .pending
                                .values()
                                .any(|pending| pending.sent)
                        {
                            queue.drained = true;
                            return Poll::Ready(Ok((
                                true,
                                HANDOFF_ACK.to_vec(),
                            )));
                        }
                    } else if let Some((cid, bytes)) =
                        queue.submissions.pop_front()
                    {
                        queue.pending.get_mut(&cid).unwrap().sent = true;
                        return Poll::Ready(Ok((false, bytes)));
                    }
                    queue.available = Some(cx.waker().clone());
                    Poll::Pending
                })
                .await?;
                sender.send(text, &bytes).await?;
                yield_now().await;
            }
            #[allow(unreachable_code)]
            Ok::<(), Error>(())
        };
        let receive = async {
            loop {
                let message = receiver
                    .recv_limit(MAX_MESSAGE)
                    .await?
                    .ok_or(ErrorKind::UnexpectedEof)?;
                if message.text {
                    let mut queue = self.queue.borrow_mut();
                    if message.bytes == HANDOFF_REQUEST {
                        // The queue keeps its CIDs paused until the
                        // successor serves this queue.
                        queue.pausing = true;
                        let available = queue.available.take();
                        drop(queue);
                        if let Some(waker) = available {
                            waker.wake();
                        }
                        continue;
                    }
                    if queue.drained && message.bytes == HANDOFF_READY {
                        break Ok(());
                    }
                    bail!(
                        InvalidData,
                        "filesystem queues require binary completions"
                    );
                }
                let completion = if self.namespace.is_some() {
                    Completion::decode_nvme(message.bytes)?
                } else {
                    Completion::decode(message.bytes)?
                };
                self.complete(completion)?;
                yield_now().await;
            }
        };
        let transfer = async {
            match select(pin!(send), pin!(receive)).await {
                Either::Left((answer, _)) | Either::Right((answer, _)) => {
                    answer
                }
            }
        };
        let stopping = poll_fn(|cx| {
            let mut queue = self.queue.borrow_mut();
            if let Some(error) = &queue.error {
                return Poll::Ready(Err(error.clone()));
            }
            queue.stopping = Some(cx.waker().clone());
            Poll::Pending
        });
        let result = match select(pin!(transfer), pin!(stopping)).await {
            Either::Left((answer, _)) | Either::Right((answer, _)) => answer,
        };
        match &result {
            Ok(()) => {
                // The successor's queue starts at its first SQ slot.
                let mut queue = self.queue.borrow_mut();
                queue.head = 0;
                queue.phase = true;
                queue.running = false;
                queue.pausing = false;
                queue.drained = false;
            }
            Err(error) => self.fail(error.clone()),
        }
        result
    }
}
