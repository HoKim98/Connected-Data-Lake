use alloc::{collections::BTreeMap, format, vec::Vec};
use core::net::SocketAddr;
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fs::{self, File, FileOptions},
    path::PathBuf,
    result::Result,
};

use crate::{
    Config, consts,
    engine::{Node, Record},
};

// 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능하고,
// 예외는 없다."
// One guest owner writes one node journal. A shared volume uses a separate
// directory for each Pod endpoint, preserving independent Raft votes.
pub(crate) struct Storage {
    directory: PathBuf,
    committed: PathBuf,
    pending: PathBuf,
}

impl Storage {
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
            },
            records,
        ))
    }

    pub(crate) async fn save(&self, nodes: &BTreeMap<u64, Node>) -> Result<()> {
        let records: Vec<_> = nodes.values().map(|node| &node.record).collect();
        let bytes = serde_json::to_vec(&records)?;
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
