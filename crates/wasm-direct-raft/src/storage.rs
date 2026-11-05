use alloc::{collections::BTreeMap, format, string::String, vec, vec::Vec};
use base64::{Engine, engine::general_purpose::STANDARD};
use core::net::SocketAddr;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fs::{self, File, FileOptions},
    path::PathBuf,
    result::Result,
};

use crate::{
    Config, HardState, Journal, Position, consts,
    engine::{Bootstrap, Node, Record, Snapshot},
    transport::Catalog,
};

// 교시: "모든 기능이 바로 수행되고"
// Catalog discovery consumes the published consensus metadata. The owner
// replays complete records, including every saved application and reply.
#[derive(Deserialize)]
struct CatalogRecord {
    bootstrap: Bootstrap,
    hard: HardState,
    journal: Journal,
}

// 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
// Each frame persists all consensus fields. An unchanged applied position
// inherits its already durable snapshot; a new applied position supplies it.
#[derive(Deserialize)]
struct StoredRecord {
    bootstrap: Bootstrap,
    hard: HardState,
    journal: Journal,
    snapshot: Option<Snapshot>,
    packed: Option<String>,
}

#[derive(Serialize)]
struct StoredFrame<'a> {
    bootstrap: Bootstrap,
    hard: &'a HardState,
    journal: &'a Journal,
    #[serde(skip_serializing_if = "Option::is_none")]
    snapshot: Option<&'a Snapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    packed: Option<String>,
}

// 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
// Lossless snapshot encoding changes only journal bytes. The complete applied
// state and retry outcome are flushed before the same consensus reply.
impl<'a> StoredFrame<'a> {
    fn new(node: &'a Node, snapshot: bool) -> Result<Self> {
        let record = &node.record;
        // 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을
        // 보장해라." Persist every current voter, successor, learner
        // and local identity. A historical address outside those sets
        // changes no current quorum; the durable vote still retains its
        // exact identity and address.
        let mut bootstrap = node.bootstrap(None)?;
        if let Some(voted) = record.hard.voted_for
            && !bootstrap.replicas.iter().any(|replica| replica.id == voted)
            && let Some(replica) = record
                .bootstrap
                .replicas
                .iter()
                .find(|replica| replica.id == voted)
        {
            bootstrap.replicas.push(replica.clone());
        }
        let mut frame = Self {
            bootstrap,
            hard: &record.hard,
            journal: &record.journal,
            snapshot: snapshot.then_some(&record.snapshot),
            packed: None,
        };
        if snapshot {
            let bytes = serde_json::to_vec(&record.snapshot)?;
            if bytes.len() >= consts::SNAPSHOT_PACK_BYTES {
                let packed = lz4_flex::block::compress_prepend_size(&bytes);
                let encoded = STANDARD.encode(packed);
                if encoded.len() < bytes.len() {
                    frame.snapshot = None;
                    frame.packed = Some(encoded);
                }
            }
        }
        Ok(frame)
    }
}

// 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
// The current journal stays authoritative while bounded checkpoint frames
// copy its state. Later changes to copied partitions follow those frames.
struct Checkpoint {
    file: File,
    length: usize,
    allocated: usize,
    after: Option<u64>,
}

// 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능하고,
// 예외는 없다."
// One guest owner writes one node journal. A shared volume uses a separate
// directory for each Pod endpoint, preserving independent Raft votes.
pub(crate) struct Storage {
    directory: PathBuf,
    committed: PathBuf,
    pending: PathBuf,
    length: usize,
    // 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
    // Durable whitespace reserves the inode length ahead of later frames.
    // Every request still flushes its complete consensus changes.
    allocated: usize,
    // 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
    // The journal owner retains its current inode between durable appends.
    // Checkpoint replacement closes this descriptor before publishing another.
    append: Option<File>,
    // 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
    // The owner remembers only positions acknowledged by durable storage.
    // A checkpoint retains complete records and the atomic directory flush.
    applied: BTreeMap<u64, Position>,
    checkpoint_bytes: usize,
    checkpoint: Option<Checkpoint>,
    // 교시: "오류 등 중요 진단 정보만 포함해야 한다."
    slow_storage_reported: bool,
}

impl Storage {
    // 교시: "독립적인 단일 Deployment 로 동작해야 하고, DDoS 방어를 위해
    // 필요 시 단일 공유 PVC 를 사용할 수 있다."
    // The owner's journal also supplies its catalog. Complete frames expose
    // committed positions; the unfinished final frame stays with its writer.
    pub(crate) async fn catalog(
        root: &str,
        endpoint: SocketAddr,
    ) -> Result<Vec<Catalog>> {
        let path = PathBuf::try_from(format!(
            "{}/{}/{}",
            root.trim_end_matches('/'),
            endpoint,
            consts::JOURNAL_FILE,
        ))?;
        let mut catalog = BTreeMap::new();
        frames(&fs::read(&path).await?, |record: CatalogRecord| {
            // 교시: "견고성(RAFT)"
            // Apply the same term, journal and membership checks to the
            // catalog fields before publishing their committed position.
            let record = Record {
                bootstrap: record.bootstrap,
                hard: record.hard,
                journal: record.journal,
                snapshot: Snapshot {
                    application: Vec::new(),
                    completed: Vec::new(),
                    sequences: Vec::new(),
                },
                commands: Default::default(),
            };
            record.check()?;
            catalog.insert(
                record.bootstrap.partition,
                Catalog {
                    committed: record.journal.base(),
                    bootstrap: record.bootstrap,
                },
            );
            Ok(())
        })?;
        Ok(catalog.into_values().collect())
    }

    pub(crate) async fn open(
        config: &Config,
        endpoint: SocketAddr,
    ) -> Result<(Self, Vec<Record>)> {
        let root =
            format!("{}/{}", config.storage.trim_end_matches('/'), endpoint,);
        let directory = PathBuf::try_from(root.as_str())?;
        builtins::fs::mkdir(&directory, consts::DIRECTORY_MODE, true).await?;
        let committed =
            PathBuf::try_from(format!("{}/{}", root, consts::JOURNAL_FILE,))?;
        let pending =
            PathBuf::try_from(
                format!("{}/{}", root, consts::JOURNAL_PENDING,),
            )?;
        let bytes = match fs::read(&committed).await {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == &ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(error),
        };
        let mut records = BTreeMap::<u64, Record>::new();
        let length = frames(&bytes, |stored: StoredRecord| {
            let partition = stored.bootstrap.partition;
            let snapshot = match (stored.snapshot, stored.packed) {
                (Some(snapshot), None) => snapshot,
                (None, Some(packed)) => {
                    let packed = STANDARD
                        .decode(packed)
                        .map_err(|_| ErrorKind::InvalidData)?;
                    let bytes =
                        lz4_flex::block::decompress_size_prepended(&packed)
                            .map_err(|_| ErrorKind::InvalidData)?;
                    serde_json::from_slice(&bytes)?
                }
                (None, None) => {
                    let previous = records
                        .get(&partition)
                        .ok_or(ErrorKind::InvalidData)?;
                    if previous.journal.base() != stored.journal.base() {
                        return Err(ErrorKind::InvalidData.into());
                    }
                    previous.snapshot.clone()
                }
                (Some(_), Some(_)) => {
                    return Err(ErrorKind::InvalidData.into());
                }
            };
            let record = Record {
                bootstrap: stored.bootstrap,
                hard: stored.hard,
                journal: stored.journal,
                snapshot,
                commands: Default::default(),
            };
            record.check()?;
            records.insert(partition, record);
            Ok(())
        })?;
        let mut storage = Self {
            directory,
            committed,
            pending,
            length,
            allocated: bytes.len(),
            append: None,
            applied: BTreeMap::new(),
            checkpoint_bytes: 0,
            checkpoint: None,
            slow_storage_reported: false,
        };
        if bytes[length..]
            .iter()
            .any(|byte| !byte.is_ascii_whitespace())
        {
            // A torn, unacknowledged final frame leaves the complete durable
            // prefix intact. Publish that prefix before appending another one.
            storage.replace(&bytes[..length]).await?;
        }
        Ok((storage, records.into_values().collect()))
    }

    pub(crate) async fn save(
        &mut self,
        nodes: &BTreeMap<u64, Node>,
    ) -> Result<()> {
        // 교시: "견고성(RAFT)"
        // Dirty terms, votes, entries, membership, snapshots and replies all
        // reach durable storage before the owner clears their flags. A frame
        // with an unchanged applied position reuses only its persisted state.
        let replace = self.checkpoint_bytes == 0;
        let records: Vec<_> = nodes
            .iter()
            .filter(|(_, node)| replace || node.dirty)
            .map(|(partition, node)| {
                StoredFrame::new(
                    node,
                    replace
                        || self.applied.get(partition)
                            != Some(&node.record.journal.base()),
                )
            })
            .collect::<Result<_>>()?;
        let bytes = serde_json::to_vec(&records)?;
        if replace {
            self.replace(&bytes).await?;
            self.checkpoint_bytes = bytes.len();
        } else {
            self.append(&bytes).await?;
        }
        for (partition, node) in nodes {
            if replace || node.dirty {
                self.applied.insert(*partition, node.record.journal.base());
            }
        }
        if !replace
            && (self.checkpoint.is_some()
                || self.length
                    >= self
                        .checkpoint_bytes
                        .saturating_mul(consts::JOURNAL_COMPACT_MULTIPLIER)
                        .max(consts::JOURNAL_CHECKPOINT_BYTES))
        {
            self.advance_checkpoint(nodes).await?;
        }
        Ok(())
    }

    // 교시: "견고성(RAFT)"
    // Every admitted change has already reached the flushed current journal.
    // The replacement becomes authoritative only after its complete state,
    // including changes made during copying, is flushed and atomically named.
    async fn advance_checkpoint(
        &mut self,
        nodes: &BTreeMap<u64, Node>,
    ) -> Result<()> {
        if self.checkpoint.is_none() {
            self.checkpoint = Some(Checkpoint {
                file: File::open(
                    &self.pending,
                    FileOptions::default().create().truncate().write_only(),
                )
                .await?,
                length: 0,
                allocated: 0,
                after: None,
            });
        }
        let checkpoint =
            self.checkpoint.as_mut().ok_or(ErrorKind::InvalidData)?;
        // 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을
        // 보장해라." Prepare bounded extents while the current journal
        // remains durable. Copying and subsequent appends replace only
        // whitespace in that inode.
        let reserved = reserve_length(checkpoint.length)?;
        if checkpoint.allocated < reserved {
            let next = checkpoint
                .allocated
                .saturating_add(consts::JOURNAL_RESERVE_STEP)
                .min(reserved);
            reserve(&checkpoint.file, checkpoint.allocated, next).await?;
            checkpoint.allocated = next;
        }
        let next: Vec<_> = nodes
            .iter()
            .filter(|(partition, _)| {
                checkpoint.after.is_none_or(|after| **partition > after)
            })
            .take(consts::CHECKPOINT_RECORDS)
            .collect();
        if let Some((partition, _)) = next.last() {
            checkpoint.after = Some(**partition);
        }
        let records: Vec<_> = next
            .iter()
            .map(|(_, node)| StoredFrame::new(node, true))
            .chain(nodes.iter().filter_map(|(partition, node)| {
                (node.dirty
                    && checkpoint
                        .after
                        .is_some_and(|after| *partition <= after))
                .then(|| StoredFrame::new(node, true))
            }))
            .collect::<Result<_>>()?;
        let bytes = serde_json::to_vec(&records)?;
        write_bytes(&checkpoint.file, checkpoint.length, &bytes).await?;
        checkpoint.length += bytes.len();
        checkpoint.allocated = checkpoint.allocated.max(checkpoint.length);
        if checkpoint.allocated >= reserve_length(checkpoint.length)?
            && nodes.last_key_value().is_none_or(|(partition, _)| {
                Some(*partition) == checkpoint.after
            })
        {
            let checkpoint =
                self.checkpoint.take().ok_or(ErrorKind::InvalidData)?;
            if let Err(error) = checkpoint.file.flush().await {
                let _ = checkpoint.file.close().await;
                return Err(error);
            }
            self.publish(
                checkpoint.file,
                checkpoint.length,
                checkpoint.allocated,
            )
            .await?;
            self.checkpoint_bytes = checkpoint.length;
        }
        Ok(())
    }

    async fn append(&mut self, bytes: &[u8]) -> Result<()> {
        // 교시: "KV 와 Relay 가 항상 20 쓰레드 동시 부하 요청에서도
        // 5ms 내에 반응할 수 있도록 실시간성을 보장해라."
        // Persist changed partitions without rewriting unrelated records.
        // The existing owner waits for flush before any consensus reply.
        if self.append.is_none() {
            self.append = Some(
                File::open(
                    &self.committed,
                    FileOptions::default().write_only(),
                )
                .await?,
            );
        }
        let file = self.append.as_ref().ok_or(ErrorKind::InvalidData)?;
        let end = self
            .length
            .checked_add(bytes.len())
            .ok_or(ErrorKind::InvalidData)?;
        if end > self.allocated {
            let allocated = end
                .div_ceil(consts::JOURNAL_RESERVE_STEP)
                .checked_mul(consts::JOURNAL_RESERVE_STEP)
                .ok_or(ErrorKind::InvalidData)?;
            reserve(file, self.allocated, allocated).await?;
            self.allocated = allocated;
        }
        // 교시: "최악의 경우가 80ms 내에 반응할 수 있도록"
        // Report the first durable append exceeding the request budget.
        // Each owner emits at most one small storage diagnostic.
        let started = builtins::clock::wall_clock_now().await?.as_millisecond();
        write_bytes(file, self.length, bytes).await?;
        let written = builtins::clock::wall_clock_now().await?.as_millisecond();
        file.flush().await?;
        let finished =
            builtins::clock::wall_clock_now().await?.as_millisecond();
        self.length += bytes.len();
        if !self.slow_storage_reported
            && finished - started > consts::STORAGE_BUDGET_MILLISECONDS
        {
            self.slow_storage_reported = true;
            let message = format!(
                "Raft durable append exceeded {} ms: write={} ms, flush={} ms, bytes={}\n",
                consts::STORAGE_BUDGET_MILLISECONDS,
                written - started,
                finished - written,
                bytes.len(),
            );
            let mut bytes = message.as_bytes();
            while !bytes.is_empty() {
                let Ok(count) = builtins::pipe::write(
                    bytes,
                    consts::DIAGNOSTIC_FD,
                    bytes.len() as u64,
                    false,
                )
                .await
                else {
                    break;
                };
                if count == 0 {
                    break;
                }
                bytes = &bytes[count as usize..];
            }
        }
        Ok(())
    }

    pub(crate) async fn close(&mut self) -> Result<()> {
        if let Some(file) = self.append.take() {
            file.close().await?;
        }
        if let Some(checkpoint) = self.checkpoint.take() {
            checkpoint.file.close().await?;
        }
        Ok(())
    }

    async fn replace(&mut self, bytes: &[u8]) -> Result<()> {
        self.close().await?;
        let file = File::open(
            &self.pending,
            FileOptions::default().create().truncate().write_only(),
        )
        .await?;
        let allocated = reserve_length(bytes.len())?;
        let written = async {
            write_bytes(&file, 0, bytes).await?;
            reserve(&file, bytes.len(), allocated).await?;
            file.flush().await
        }
        .await;
        if let Err(error) = written {
            let _ = file.close().await;
            return Err(error);
        }
        self.publish(file, bytes.len(), allocated).await
    }

    // 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
    // Renaming a durable checkpoint preserves its already open inode owner.
    // Later appends reuse that descriptor after the directory is durable.
    async fn publish(
        &mut self,
        file: File,
        length: usize,
        allocated: usize,
    ) -> Result<()> {
        let published = async {
            self.close().await?;
            builtins::fs::rename(&self.pending, &self.committed).await?;
            let directory = File::open(
                &self.directory,
                FileOptions::default().directory().read_only(),
            )
            .await?;
            let flushed = directory.flush().await;
            let closed = directory.close().await;
            flushed?;
            closed
        }
        .await;
        if let Err(error) = published {
            let _ = file.close().await;
            return Err(error);
        }
        self.append = Some(file);
        self.length = length;
        self.allocated = allocated;
        Ok(())
    }
}

// 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
fn reserve_length(length: usize) -> Result<usize> {
    length
        .max(consts::JOURNAL_RESERVE_BYTES)
        .div_ceil(consts::JOURNAL_RESERVE_BYTES)
        .checked_mul(consts::JOURNAL_RESERVE_BYTES)
        .ok_or_else(|| ErrorKind::InvalidData.into())
}

// 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능하고"
async fn reserve(file: &File, mut start: usize, end: usize) -> Result<()> {
    let bytes = vec![consts::JOURNAL_PADDING; consts::JOURNAL_RESERVE_STEP];
    while start < end {
        let length = (end - start).min(bytes.len());
        write_bytes(file, start, &bytes[..length]).await?;
        start += length;
    }
    Ok(())
}

async fn write_bytes(file: &File, base: usize, bytes: &[u8]) -> Result<()> {
    let mut offset = 0;
    while offset < bytes.len() {
        let position =
            base.checked_add(offset).ok_or(ErrorKind::InvalidData)?;
        let position =
            i64::try_from(position).map_err(|_| ErrorKind::InvalidData)?;
        let count = file.write_to(position, &bytes[offset..]).await?;
        if count == 0 {
            return Err(ErrorKind::WriteZero.into());
        }
        offset += count as usize;
    }
    Ok(())
}

// 교시: "견고성(RAFT)"
// Each complete array publishes the latest records for its partitions. An
// incomplete trailing frame remains unacknowledged; corruption still fails.
fn frames<T: DeserializeOwned>(
    bytes: &[u8],
    mut apply: impl FnMut(T) -> Result<()>,
) -> Result<usize> {
    let mut stream =
        serde_json::Deserializer::from_slice(bytes).into_iter::<Vec<T>>();
    let mut length = 0;
    while let Some(frame) = stream.next() {
        match frame {
            Ok(records) => {
                for record in records {
                    apply(record)?;
                }
                length = stream.byte_offset();
            }
            Err(error) if error.is_eof() && length != 0 => return Ok(length),
            Err(error) => return Err(error.into()),
        }
    }
    Ok(length)
}
