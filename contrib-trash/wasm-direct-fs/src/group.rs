//! The rows of one group commit. A batch draws one random token and stages
//! its objects and the rows of its first [`OPEN`] files while it locks
//! every table directory its rows land in (in path order) and reads the
//! rows standing there side by side; then it settles each staged row on the
//! row it plans and commits the rows together with its staged objects
//! ([`object::commit`]): one barrier, then one rename per file.

use alloc::{
    collections::BTreeSet,
    string::{String, ToString},
    vec::Vec,
};
use core::future::Future;

use wasm_direct_core::{
    error::{Error, bail},
    futures::future::join3,
    result::Result,
};

pub(crate) use crate::consts::group::OPEN;
use crate::{
    layout,
    lock::Lock,
    object::{self, Pending},
    stage::{self, Hold, Staged, side},
    table::{self, Row},
};

/// One file of a group commit.
pub(crate) struct Entry<'a> {
    pub(crate) name: &'a str,
    /// The object key of its contents.
    pub(crate) key: String,
    pub(crate) size: u64,
    /// The row's `modified`, and `created` for a new name, in milliseconds.
    pub(crate) modified: i64,
    /// `Some(expected)`: the standing row names the object `expected`, and
    /// `Some(None)` an absent name; a mismatch answers `ResourceBusy`.
    pub(crate) expected: Option<Option<&'a str>>,
    /// A standing row that names `key` already stays as it is.
    pub(crate) keep: bool,
    /// The contents the row carries, up to [`table::INLINE`] bytes; `None`
    /// for contents under `objects/`.
    pub(crate) contents: Option<&'a [u8]>,
}

impl Entry<'_> {
    /// The row of this file with its first write at `created`.
    fn row(&self, created: i64) -> Row {
        Row {
            name: self.name.to_string(),
            algorithm: object::ALGORITHM.to_string(),
            object: self.key.clone(),
            size: self.size,
            created,
            modified: self.modified,
            contents: None,
        }
    }

    /// Stages the row file of this file as row `index` of the batch
    /// `token`, with its first write at `created`.
    async fn stage(
        &self,
        root: &str,
        token: &str,
        index: usize,
        created: i64,
        hold: Hold,
    ) -> Result<Staged> {
        let bytes = self.row(created).encode_with(self.contents);
        Staged::write(
            &layout::holder(root, self.name),
            &stage::stem(token, 'r', index),
            &bytes,
            hold,
        )
        .await
    }
}

/// Commits `objects` and the rows of `entries` as one batch of `token` and
/// answers each entry's new row, `None` for a row `keep` left standing. The
/// objects get staged while the batch takes its locks and reads the
/// standing rows, and so do the rows of the first [`OPEN`] entries as rows
/// of new names; a standing row rewrites the staged row with its `created`.
/// A failure removes every staged file of the batch it leaves unpublished.
pub(crate) async fn commit<F>(
    root: &str,
    token: &str,
    objects: F,
    entries: &[Entry<'_>],
) -> Result<Vec<Option<Row>>>
where
    F: Future<Output = Result<Vec<Pending>>>,
{
    let directories: BTreeSet<String> = entries
        .iter()
        .map(|entry| layout::table(root, layout::parent(entry.name)))
        .collect();
    let early = side(
        entries.iter().take(OPEN).enumerate().map(|(index, entry)| {
            entry.stage(root, token, index, entry.modified, Hold::Open)
        }),
        object::WIDTH,
    );
    let locked = async {
        let locks = lock(&directories).await?;
        match plan(root, entries).await {
            Ok(planned) => Ok((locks, planned)),
            Err(error) => {
                if let Err(error) = release(locks).await {
                    ::wasm_direct_core::tracing::warn!(
                        "failed to release the group locks: {error}"
                    );
                }
                Err(error)
            }
        }
    };
    let (objects, early, locked) = join3(objects, early, locked).await;
    let (staged, mut failure) = stage::split(early);
    let objects = objects.unwrap_or_else(|error| {
        failure.get_or_insert(error);
        Vec::new()
    });
    let (locks, planned) = locked.unwrap_or_else(|error| {
        failure.get_or_insert(error);
        (Vec::new(), Vec::new())
    });
    if let Some(error) = failure {
        discard(objects, staged).await;
        if let Err(error) = release(locks).await {
            ::wasm_direct_core::tracing::warn!(
                "failed to release the group locks: {error}"
            );
        }
        return Err(error);
    }
    let result = publish(root, token, objects, staged, entries, planned).await;
    let released = release(locks).await;
    let rows = result?;
    released?;
    Ok(rows)
}

/// Locks every directory of `directories` in path order; a failure
/// releases the locks it took.
async fn lock(directories: &BTreeSet<String>) -> Result<Vec<Lock>> {
    let mut locks = Vec::with_capacity(directories.len());
    for directory in directories {
        match Lock::directory(directory).await {
            Ok(lock) => locks.push(lock),
            Err(error) => {
                if let Err(error) = release(locks).await {
                    ::wasm_direct_core::tracing::warn!(
                        "failed to release the group locks: {error}"
                    );
                }
                return Err(error);
            }
        }
    }
    Ok(locks)
}

async fn release(locks: Vec<Lock>) -> Result<()> {
    let mut released = Ok(());
    for lock in locks.into_iter().rev() {
        released = released.and(lock.release().await);
    }
    released
}

async fn discard(objects: Vec<Pending>, rows: Vec<Staged>) {
    for pending in objects {
        pending.staged.discard().await;
    }
    for file in rows {
        file.discard().await;
    }
}

async fn publish(
    root: &str,
    token: &str,
    objects: Vec<Pending>,
    early: Vec<Staged>,
    entries: &[Entry<'_>],
    planned: Vec<Option<Row>>,
) -> Result<Vec<Option<Row>>> {
    let rows = match settle(root, token, early, entries, &planned).await {
        Ok(rows) => rows,
        Err(error) => {
            discard(objects, Vec::new()).await;
            return Err(error);
        }
    };
    object::commit(root, objects, rows).await?;
    Ok(planned)
}

/// The new row of every entry from the rows standing under the locks.
async fn plan(root: &str, entries: &[Entry<'_>]) -> Result<Vec<Option<Row>>> {
    let standing = side(
        entries
            .iter()
            .map(|entry| table::find(root, entry.name, false)),
        object::WIDTH,
    )
    .await;
    let mut planned = Vec::with_capacity(entries.len());
    for (entry, previous) in entries.iter().zip(standing) {
        let previous = previous?;
        if let Some(expected) = entry.expected
            && previous.as_ref().map(|row| row.object.as_str()) != expected
        {
            bail!(ResourceBusy, "file changed since it was read");
        }
        if entry.keep
            && previous.as_ref().is_some_and(|row| row.object == entry.key)
        {
            planned.push(None);
            continue;
        }
        planned.push(Some(
            entry.row(previous.map_or(entry.modified, |row| row.created)),
        ));
    }
    Ok(planned)
}

/// What one entry's staged row needs once its row stands planned.
enum Settle {
    /// Its early row stands as planned.
    Ready(Staged),
    /// Its early row takes the `created` of the standing row.
    Rewrite(Staged, i64),
    /// Its row gets staged at this point, durable right after its write.
    Late(i64),
    /// `keep` left the standing row: the early row goes away.
    Drop(Staged),
    Skip,
}

/// Brings every staged row in line with its planned row, side by side, and
/// answers each beside its table path. The rewrite of an early row keeps
/// its length, since `created` is a fixed-width value.
async fn settle(
    root: &str,
    token: &str,
    early: Vec<Staged>,
    entries: &[Entry<'_>],
    planned: &[Option<Row>],
) -> Result<Vec<(Staged, String)>> {
    let mut early = early.into_iter();
    let steps: Vec<(usize, Settle)> = planned
        .iter()
        .enumerate()
        .map(|(index, row)| {
            let file = early.next();
            let step = match (file, row) {
                (Some(file), None) => Settle::Drop(file),
                (None, None) => Settle::Skip,
                (Some(file), Some(row))
                    if row.created == entries[index].modified =>
                {
                    Settle::Ready(file)
                }
                (Some(file), Some(row)) => Settle::Rewrite(file, row.created),
                (None, Some(row)) => Settle::Late(row.created),
            };
            (index, step)
        })
        .collect();
    let outcomes = side(
        steps.into_iter().map(|(index, step)| async move {
            let entry = &entries[index];
            let file = match step {
                Settle::Ready(file) => file,
                Settle::Rewrite(file, created) => {
                    let bytes = entry.row(created).encode_with(entry.contents);
                    if let Err(error) = file.write_at(0, &bytes).await {
                        file.discard().await;
                        return Err(error);
                    }
                    file
                }
                Settle::Late(created) => {
                    entry
                        .stage(root, token, index, created, Hold::Synced)
                        .await?
                }
                Settle::Drop(file) => {
                    file.discard().await;
                    return Ok(None);
                }
                Settle::Skip => return Ok(None),
            };
            Ok::<_, Error>(Some((file, layout::row(root, entry.name))))
        }),
        object::WIDTH,
    )
    .await;
    let (outcomes, failure) = stage::split(outcomes);
    let staged = outcomes.into_iter().flatten();
    if let Some(error) = failure {
        for (file, _) in staged {
            file.discard().await;
        }
        return Err(error);
    }
    Ok(staged.collect())
}
