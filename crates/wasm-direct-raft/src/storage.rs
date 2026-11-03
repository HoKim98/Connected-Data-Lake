use alloc::{collections::BTreeMap, format, vec::Vec};
use core::net::SocketAddr;
use serde::{Deserialize, de::DeserializeOwned};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fs::{self, File, FileOptions},
    path::PathBuf,
    result::Result,
};

use crate::{
    Config, HardState, Journal, consts,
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

// 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능하고,
// 예외는 없다."
// One guest owner writes one node journal. A shared volume uses a separate
// directory for each Pod endpoint, preserving independent Raft votes.
pub(crate) struct Storage {
    directory: PathBuf,
    committed: PathBuf,
    pending: PathBuf,
    length: usize,
    // 교시: "모든 기능이 바로 수행되고"
    // The storage owner retains encoded records between durable writes.
    // Every changed record is encoded again before its frame is flushed.
    // A complete checkpoint uses the same atomic rename and directory flush.
    encoded: BTreeMap<u64, Vec<u8>>,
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
                },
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
        let mut records = BTreeMap::new();
        let length = frames(&bytes, |record: Record| {
            record.check()?;
            records.insert(record.bootstrap.partition, record);
            Ok(())
        })?;
        let mut storage = Self {
            directory,
            committed,
            pending,
            length,
            encoded: BTreeMap::new(),
        };
        if length != bytes.len() {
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
        // enter a complete durable frame before the owner clears their flags.
        for (partition, node) in nodes {
            if node.dirty || !self.encoded.contains_key(partition) {
                self.encoded
                    .insert(*partition, serde_json::to_vec(&node.record)?);
            }
        }
        let capacity = self.encoded.values().map(Vec::len).sum::<usize>()
            + nodes.len()
            + consts::JOURNAL_FRAME_BYTES;
        let replace = self.length == 0
            || self.length
                >= capacity.saturating_mul(consts::JOURNAL_COMPACT_MULTIPLIER);
        let records: Vec<_> = nodes
            .iter()
            .filter(|(_, node)| replace || node.dirty)
            .map(|(partition, _)| &self.encoded[partition])
            .collect();
        let mut bytes = Vec::with_capacity(
            records.iter().map(|bytes| bytes.len()).sum::<usize>()
                + records.len()
                + consts::JOURNAL_FRAME_BYTES,
        );
        bytes.push(consts::JOURNAL_ARRAY_OPEN);
        for (index, record) in records.into_iter().enumerate() {
            if index != 0 {
                bytes.push(consts::JOURNAL_RECORD_SEPARATOR);
            }
            bytes.extend_from_slice(record);
        }
        bytes.push(consts::JOURNAL_ARRAY_CLOSE);
        if replace {
            return self.replace(&bytes).await;
        }
        // 교시: "KV 와 Relay 가 항상 20 쓰레드 동시 부하 요청에서도
        // 5ms 내에 반응할 수 있도록 실시간성을 보장해라."
        // Persist changed partitions without rewriting unrelated records.
        // The existing owner waits for flush before any consensus reply.
        let file =
            File::open(&self.committed, FileOptions::default().write_only())
                .await?;
        let written = write(&file, self.length, &bytes).await;
        let closed = file.close().await;
        written?;
        closed?;
        self.length += bytes.len();
        Ok(())
    }

    async fn replace(&mut self, bytes: &[u8]) -> Result<()> {
        let file = File::open(
            &self.pending,
            FileOptions::default().create().truncate().write_only(),
        )
        .await?;
        let written = write(&file, 0, bytes).await;
        let closed = file.close().await;
        written?;
        closed?;
        builtins::fs::rename(&self.pending, &self.committed).await?;
        let directory = File::open(
            &self.directory,
            FileOptions::default().directory().read_only(),
        )
        .await?;
        let flushed = directory.flush().await;
        let closed = directory.close().await;
        flushed?;
        closed?;
        self.length = bytes.len();
        Ok(())
    }
}

async fn write(file: &File, base: usize, bytes: &[u8]) -> Result<()> {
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
    file.flush().await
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
    Ok(bytes.len())
}
