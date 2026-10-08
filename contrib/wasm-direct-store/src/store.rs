//! Revisioned JSON records: one file per record at
//! `collections/<collection>/<id>`.

use alloc::{format, string::String, sync::Arc, vec::Vec};

use serde_json::{Value, json};
use wasm_direct_core::{
    builtins,
    error::{Error, ErrorKind, bail},
    futures::{StreamExt, TryStreamExt},
    result::Result,
};
use wasm_direct_fs::Filesystem;

use crate::consts::store::{ATTEMPTS, HEAD, PAGE, PARALLEL, WHOLE};
use crate::{Volume, check_key};

fn missing(error: &Error) -> bool {
    *error.kind() == ErrorKind::NotFound
}

fn busy(error: &Error) -> bool {
    *error.kind() == ErrorKind::ResourceBusy
}

fn join(prefix: &str, rest: &str) -> String {
    if prefix.is_empty() {
        rest.into()
    } else {
        format!("{prefix}/{rest}")
    }
}

/// Reads the digits after the envelope's `key`: the first occurrence in an
/// `{"id":…}` record, the last one in a key-sorted record.
fn number_after(bytes: &[u8], key: &str) -> Option<(usize, u64)> {
    let mut windows = bytes.windows(key.len());
    let found = if bytes.starts_with(b"{\"id\":") {
        windows.position(|window| window == key.as_bytes())
    } else {
        windows.rposition(|window| window == key.as_bytes())
    };
    let start = found? + key.len();
    let digits = bytes[start..]
        .iter()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    let value = str::from_utf8(&bytes[start..start + digits])
        .ok()?
        .parse()
        .ok()?;
    Some((start, value))
}

/// Revisioned JSON records of one volume under the path `root`.
pub struct Store<'a> {
    volume: Volume,
    root: &'a str,
}

impl<'a> Store<'a> {
    /// The records of `volume` under the path `root`.
    pub const fn new(volume: Volume, root: &'a str) -> Self {
        Self { volume, root }
    }

    const fn fs(&self) -> Filesystem {
        self.volume.filesystem()
    }

    fn prefix(&self) -> String {
        self.volume.name(self.root)
    }

    fn record(&self, collection: &str, id: &str) -> Result<String> {
        check_key(collection)?;
        check_key(id)?;
        Ok(join(
            &self.prefix(),
            &format!("collections/{collection}/{id}"),
        ))
    }

    /// Returns the object key the row names and the parsed record, or
    /// `(None, null)` for an absent row.
    async fn stored(&self, name: &str) -> Result<(Option<String>, Value)> {
        match self.fs().read_keyed(name).await {
            Ok((bytes, object)) => {
                Ok((Some(object), serde_json::from_slice(&bytes)?))
            }
            Err(error) if missing(&error) => Ok((None, Value::Null)),
            Err(error) => Err(error),
        }
    }

    /// Reads one record, or `null` for an absent one.
    pub async fn get(&self, collection: &str, id: &str) -> Result<Value> {
        match self.fs().read(&self.record(collection, id)?).await {
            Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
            Err(error) if missing(&error) => Ok(Value::Null),
            Err(error) => Err(error),
        }
    }

    /// Reads `{id, collection, revision, updatedAt}` and skips the data body.
    pub async fn metadata(&self, collection: &str, id: &str) -> Result<Value> {
        let name = self.record(collection, id)?;
        let size = match self.fs().stat(&name).await {
            Ok(stat) => stat.size,
            Err(error) if missing(&error) => return Ok(Value::Null),
            Err(error) => return Err(error),
        };
        let (revision, updated) = if size <= WHOLE {
            let record: Value = match self.fs().read(&name).await {
                Ok(bytes) => serde_json::from_slice(&bytes)?,
                Err(error) if missing(&error) => return Ok(Value::Null),
                Err(error) => return Err(error),
            };
            (record["revision"].clone(), record["updatedAt"].clone())
        } else {
            let head = self.fs().read_range(&name, 0, HEAD).await?;
            let window = if head.starts_with(b"{\"id\":") {
                head
            } else {
                let mut tail = self
                    .fs()
                    .read_range(&name, size.saturating_sub(HEAD), HEAD)
                    .await?;
                tail.insert(0, b' ');
                tail
            };
            let revision = number_after(&window, "\"revision\":")
                .ok_or(ErrorKind::InvalidData)?
                .1;
            let updated = number_after(&window, "\"updatedAt\":")
                .ok_or(ErrorKind::InvalidData)?
                .1;
            (json!(revision), json!(updated))
        };
        Ok(json!({
            "id": id,
            "collection": collection,
            "revision": revision,
            "updatedAt": updated,
        }))
    }

    /// Writes `data` as the next revision of one record while its stored
    /// revision equals `expected_revision` (0 for an absent record), and
    /// answers the record written.
    pub async fn put(
        &self,
        collection: &str,
        id: &str,
        expected_revision: u64,
        data: Value,
    ) -> Result<Value> {
        let name = self.record(collection, id)?;
        for _ in 0..ATTEMPTS {
            let (object, previous) = self.stored(&name).await?;
            let revision = previous["revision"].as_u64().unwrap_or_default();
            if revision != expected_revision {
                bail!(ResourceBusy, "revision conflict: current {revision}");
            }
            let revision =
                revision.checked_add(1).ok_or(ErrorKind::InvalidData)?;
            let now = builtins::clock::wall_clock_now().await?;
            let record = json!({
                "id": id,
                "collection": collection,
                "revision": revision,
                "updatedAt": now.as_millisecond(),
                "data": data.clone(),
            });
            match self
                .fs()
                .write_if(
                    &name,
                    &serde_json::to_vec(&record)?,
                    object.as_deref(),
                )
                .await
            {
                Ok(_) => return Ok(record),
                Err(error) if busy(&error) => {}
                Err(error) => return Err(error),
            }
        }
        bail!(ResourceBusy, "record write contention")
    }

    /// Removes one record while its stored revision equals
    /// `expected_revision`, and answers the record removed.
    pub async fn remove(
        &self,
        collection: &str,
        id: &str,
        expected_revision: u64,
    ) -> Result<Value> {
        let name = self.record(collection, id)?;
        for _ in 0..ATTEMPTS {
            let (object, previous) = self.stored(&name).await?;
            let revision = previous["revision"].as_u64().unwrap_or_default();
            if revision != expected_revision {
                bail!(ResourceBusy, "revision conflict: current {revision}");
            }
            let Some(object) = object else {
                return Ok(previous);
            };
            match self.fs().delete_if(&name, &object).await {
                Ok(()) => return Ok(previous),
                Err(error) if busy(&error) || missing(&error) => {}
                Err(error) => return Err(error),
            }
        }
        bail!(ResourceBusy, "record write contention")
    }

    /// Lists every record id of a collection in byte order.
    pub async fn ids(&self, collection: &str) -> Result<Vec<String>> {
        check_key(collection)?;
        let directory =
            join(&self.prefix(), &format!("collections/{collection}"));
        match self.fs().names(&directory).await {
            Ok(names) => Ok(names),
            Err(error) if missing(&error) => Ok(Vec::new()),
            Err(error) => Err(error),
        }
    }

    async fn load(
        &self,
        collection: &str,
        ids: &[String],
        data: bool,
    ) -> Result<Vec<Value>> {
        let records: Vec<Value> = Filesystem::side_by_side(
            ids.iter().map(|id| async move {
                if data {
                    self.get(collection, id).await
                } else {
                    self.metadata(collection, id).await
                }
            }),
            PARALLEL,
        )
        .try_collect()
        .await?;
        Ok(records
            .into_iter()
            .filter(|record| !record.is_null())
            .collect())
    }

    async fn page(
        &self,
        collection: &str,
        offset: usize,
        limit: usize,
        data: bool,
    ) -> Result<Value> {
        let ids = self.ids(collection).await?;
        let total = ids.len();
        let start = offset.min(total);
        let end = start + limit.min(PAGE).min(total - start);
        let items = self.load(collection, &ids[start..end], data).await?;
        Ok(json!({
            "items": items,
            "total": total,
            "offset": offset,
        }))
    }

    /// Returns up to 100 records from `offset`: `{items, total, offset}`.
    pub async fn records(
        &self,
        collection: &str,
        offset: usize,
        limit: usize,
    ) -> Result<Value> {
        self.page(collection, offset, limit, true).await
    }

    /// Paginates record metadata like [`Self::records`].
    pub async fn records_metadata(
        &self,
        collection: &str,
        offset: usize,
        limit: usize,
    ) -> Result<Value> {
        self.page(collection, offset, limit, false).await
    }

    /// Lists up to `limit` (1..=100) record ids after `after`.
    pub async fn record_ids(
        &self,
        collection: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<String>> {
        if let Some(after) = after {
            check_key(after)?;
        }
        Ok(self
            .ids(collection)
            .await?
            .into_iter()
            .filter(|id| after.is_none_or(|after| id.as_str() > after))
            .take(limit.clamp(1, PAGE))
            .collect())
    }

    /// Reads the stored bytes of the records `ids` names as one batch,
    /// `width` reads in flight, and hands each record to `visit` in the
    /// order of `ids`; absent records pass over.
    pub async fn batch(
        &self,
        collection: &str,
        ids: &[String],
        width: usize,
        mut visit: impl FnMut(Vec<u8>) -> Result<()>,
    ) -> Result<()> {
        let mut reads = Filesystem::side_by_side(
            ids.iter().map(|id| async move {
                match self.fs().read(&self.record(collection, id)?).await {
                    Ok(bytes) => Ok(Some(bytes)),
                    Err(error) if missing(&error) => Ok(None),
                    Err(error) => Err(error),
                }
            }),
            width.max(1),
        );
        while let Some(read) = reads.next().await {
            if let Some(bytes) = read? {
                visit(bytes)?;
            }
        }
        Ok(())
    }

    /// Reads every record of a collection in id order.
    pub async fn all(&self, collection: &str) -> Result<Arc<Vec<Value>>> {
        let ids = self.ids(collection).await?;
        Ok(Arc::new(self.load(collection, &ids, true).await?))
    }
}
