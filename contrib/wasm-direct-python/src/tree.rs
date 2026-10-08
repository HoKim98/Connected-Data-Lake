//! The names of the store, as the guest keeps them while the program runs.
//!
//! The work lists the store once, awaiting each listing in the work itself,
//! before the interpreter starts: a listing streams its entries through a
//! local work of the host, which runs while the work awaits. The program is
//! the one writer of the store while it runs, so every write, unlink, rename,
//! `mkdir` and `rmdir` of the guest updates these names, and every path call
//! reads them.

use alloc::{
    collections::BTreeSet,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use core::ops::Bound;

use serde_json::Value;
use wasm_direct_core::{error::ErrorKind, result::Result};
use wasm_direct_fs::Filesystem;

/// The store name of the entry `name` of the directory `directory`.
fn join(directory: &str, name: &str) -> String {
    if directory.is_empty() {
        name.to_string()
    } else {
        format!("{directory}/{name}")
    }
}

/// The names under `prefix` of `names`, in order.
fn under<'a>(
    names: &'a BTreeSet<String>,
    prefix: &'a str,
) -> impl Iterator<Item = &'a String> {
    names
        .range::<str, _>((Bound::Included(prefix), Bound::Unbounded))
        .take_while(move |name| name.starts_with(prefix))
}

/// The prefix every name inside the directory `name` starts with.
fn inside(name: &str) -> String {
    if name.is_empty() {
        String::new()
    } else {
        format!("{name}/")
    }
}

/// Every file and directory of the store, by store name.
#[derive(Default)]
pub(crate) struct Tree {
    files: BTreeSet<String>,
    directories: BTreeSet<String>,
}

impl Tree {
    /// Lists every directory of `fs`, the root first; a store without a
    /// table holds no names yet.
    pub(crate) async fn list(fs: &Filesystem) -> Result<Self> {
        let mut tree = Self::default();
        let mut pending = vec![String::new()];
        while let Some(directory) = pending.pop() {
            let entries = match fs.list(&directory).await {
                Ok(entries) => entries,
                Err(error)
                    if directory.is_empty()
                        && matches!(error.kind(), ErrorKind::NotFound) =>
                {
                    continue;
                }
                Err(error) => return Err(error),
            };
            for entry in entries {
                let Some(name) = entry.get("name").and_then(Value::as_str)
                else {
                    continue;
                };
                let name = join(&directory, name);
                if entry.get("directory").and_then(Value::as_bool) == Some(true)
                {
                    tree.directories.insert(name.clone());
                    pending.push(name);
                } else {
                    tree.files.insert(name);
                }
            }
        }
        Ok(tree)
    }

    /// Whether `name` is a file.
    pub(crate) fn is_file(&self, name: &str) -> bool {
        self.files.contains(name)
    }

    /// Whether `name` is a directory; the root always is.
    pub(crate) fn is_dir(&self, name: &str) -> bool {
        name.is_empty() || self.directories.contains(name)
    }

    /// The entry names of the directory `name`, in order.
    pub(crate) fn children(&self, name: &str) -> Vec<String> {
        let prefix = inside(name);
        let mut children: BTreeSet<&str> = BTreeSet::new();
        for entry in
            under(&self.files, &prefix).chain(under(&self.directories, &prefix))
        {
            let rest = &entry[prefix.len()..];
            if !rest.contains('/') {
                children.insert(rest);
            }
        }
        children.into_iter().map(ToString::to_string).collect()
    }

    /// Records the file `name` and every directory above it.
    pub(crate) fn add_file(&mut self, name: &str) {
        let mut parent = name;
        while let Some((above, _)) = parent.rsplit_once('/') {
            self.directories.insert(above.to_string());
            parent = above;
        }
        self.files.insert(name.to_string());
    }

    /// Records the directory `name`.
    pub(crate) fn add_dir(&mut self, name: &str) {
        self.directories.insert(name.to_string());
    }

    /// Drops the file `name`.
    pub(crate) fn remove_file(&mut self, name: &str) {
        self.files.remove(name);
    }

    /// Drops the directory `name`.
    pub(crate) fn remove_dir(&mut self, name: &str) {
        self.directories.remove(name);
    }

    /// The files inside the directory `name`, at any depth.
    pub(crate) fn files_inside(&self, name: &str) -> Vec<String> {
        under(&self.files, &inside(name)).cloned().collect()
    }

    /// Moves the directory `from`, with everything inside it, to `to`.
    pub(crate) fn move_dir(&mut self, from: &str, to: &str) {
        let prefix = inside(from);
        let files: Vec<String> = under(&self.files, &prefix).cloned().collect();
        let directories: Vec<String> =
            under(&self.directories, &prefix).cloned().collect();
        for file in files {
            self.files.remove(&file);
            self.add_file(&format!("{to}{}", &file[from.len()..]));
        }
        for directory in directories {
            self.directories.remove(&directory);
            self.directories
                .insert(format!("{to}{}", &directory[from.len()..]));
        }
        self.directories.remove(from);
        self.directories.insert(to.to_string());
    }
}
