use alloc::{collections::BTreeMap, format, vec::Vec};
use core::net::SocketAddr;
use serde::Deserialize;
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
    // 교시: "모든 기능이 바로 수행되고"
    // The storage owner retains encoded records between durable writes.
    // Every changed record is encoded again before the complete journal is
    // written, flushed and published through the same atomic rename.
    encoded: BTreeMap<u64, Vec<u8>>,
}

impl Storage {
    // 교시: "독립적인 단일 Deployment 로 동작해야 하고, DDoS 방어를 위해
    // 필요 시 단일 공유 PVC 를 사용할 수 있다."
    // The owner's atomic journal is also its durable catalog. Read only the
    // published file; pending writes and another member's votes stay owned.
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
        let records: Vec<CatalogRecord> =
            serde_json::from_slice(&fs::read(&path).await?)?;
        let mut catalog = Vec::with_capacity(records.len());
        for record in records {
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
            catalog.push(Catalog {
                committed: record.journal.base(),
                bootstrap: record.bootstrap,
            });
        }
        Ok(catalog)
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
        let records: Vec<Record> = match fs::read(&committed).await {
            Ok(bytes) => serde_json::from_slice(&bytes)?,
            Err(error) if error.kind() == &ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(error),
        };
        for record in &records {
            record.check()?;
        }
        Ok((
            Self {
                directory,
                committed,
                pending,
                encoded: BTreeMap::new(),
            },
            records,
        ))
    }

    pub(crate) async fn save(
        &mut self,
        nodes: &BTreeMap<u64, Node>,
    ) -> Result<()> {
        // 교시: "견고성(RAFT)"
        // Dirty terms, votes, entries, membership, snapshots and replies all
        // enter this complete journal before the owner clears their flags.
        for (partition, node) in nodes {
            if node.dirty || !self.encoded.contains_key(partition) {
                self.encoded
                    .insert(*partition, serde_json::to_vec(&node.record)?);
            }
        }
        let capacity = self.encoded.values().map(Vec::len).sum::<usize>()
            + nodes.len()
            + consts::JOURNAL_FRAME_BYTES;
        let mut bytes = Vec::with_capacity(capacity);
        bytes.push(consts::JOURNAL_ARRAY_OPEN);
        for (index, partition) in nodes.keys().enumerate() {
            if index != 0 {
                bytes.push(consts::JOURNAL_RECORD_SEPARATOR);
            }
            bytes.extend_from_slice(&self.encoded[partition]);
        }
        bytes.push(consts::JOURNAL_ARRAY_CLOSE);
        let file = File::open(
            &self.pending,
            FileOptions::default().create().truncate().write_only(),
        )
        .await?;
        let written = async {
            let mut offset = 0;
            while offset < bytes.len() {
                let count =
                    file.write_to(offset as i64, &bytes[offset..]).await?;
                if count == 0 {
                    return Err(ErrorKind::WriteZero.into());
                }
                offset += count as usize;
            }
            file.flush().await
        }
        .await;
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
        closed
    }
}
