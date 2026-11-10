//! Owned row handles across Windows reads and publications.

use alloc::{
    collections::BTreeMap,
    string::String,
    sync::{Arc, Weak},
};

use wasm_direct_core::futures::lock::Mutex;
use wasm_direct_fs::Filesystem;

static RECORDS: Mutex<BTreeMap<String, Weak<Mutex<()>>>> =
    Mutex::new(BTreeMap::new());

pub(super) async fn record(fs: Filesystem, path: &str) -> Arc<Mutex<()>> {
    let path = fs.table_path(path);
    let mut records = RECORDS.lock().await;
    if let Some(record) = records.get(&path).and_then(Weak::upgrade) {
        return record;
    }

    // An open reader can keep Windows from replacing its row. Keep that
    // reader and the publication apart until the descriptor has closed.
    // Other records have separate locks; unused entries retain no owner.
    records.retain(|_, record| record.strong_count() != 0);
    let record = Arc::new(Mutex::new(()));
    records.insert(path, Arc::downgrade(&record));
    record
}
