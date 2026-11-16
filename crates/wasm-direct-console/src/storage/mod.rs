//! The JSON files of the console in the file store of wasm-direct-fs.

use alloc::string::String;

use serde::{Serialize, de::DeserializeOwned};
use wasm_direct_core::{
    digest::{SHA256, digest},
    error::ErrorKind,
    result::Result,
    serde::{BytesDeserialize, BytesSerialize},
};
use wasm_direct_fs::{filesystem::Filesystem, hex::Hex, store::Store};

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라 wasm-direct-core
// task spawn + pipe2 로 io_uring 이나 NVMe 와 같이 해당 작업담당자 task 를
// 전용으로 만들어 작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해
// 처리해야 한다."
/// The JSON files of the console in a root: each read answers the value of a
/// file with the object key of the bytes of that read, and each write lands
/// on the condition of that key through the owner work of the store.
pub struct Storage<'a> {
    filesystem: Filesystem<'a>,
    store: &'a Store,
}

impl<'a> Storage<'a> {
    // 교시: "원칙을 위반한 인터페이스들은 모두 원칙을 준수하는 구조로
    // 재정립한다."
    /// Takes the JSON files of the root directory `root` and the store `store`
    /// of that root.
    pub fn new(root: &'a str, store: &'a Store) -> Self {
        Self {
            filesystem: Filesystem::new(root),
            store,
        }
    }

    /// Answers the value of the JSON file `name` with the object key of its
    /// bytes, or zero values and zero keys for a name with zero rows.
    pub async fn read<T>(
        &self,
        name: &str,
    ) -> Result<(Option<T>, Option<String>)>
    where
        T: DeserializeOwned,
    {
        let bytes = match self.filesystem.read(name).await {
            Ok(bytes) => bytes,
            Err(error) if *error.kind() == ErrorKind::NotFound => {
                return Ok((None, None));
            }
            Err(error) => return Err(error),
        };
        let key = Hex::of(digest(&SHA256, &bytes).as_ref());
        Ok((Some(bytes.parse_json_bytes().await?), Some((*key).into())))
    }

    /// Writes `value` as the JSON file `name` once the standing row names the
    /// object key `key`, or once the name holds zero rows for zero keys.
    pub async fn write<T>(
        &self,
        name: &str,
        value: &T,
        key: Option<&str>,
    ) -> Result<()>
    where
        T: Serialize,
    {
        let bytes = value.to_json_bytes().await?;
        self.store.write(name, &bytes, key).await?;
        Ok(())
    }
}

#[cfg(test)]
mod cases {
    use alloc::format;

    use wasm_direct_core::{
        RuntimeBuilder, builtins::fs, default::TryDefault, error::ErrorKind,
        futures::future::join, path::PathBuf,
    };
    use wasm_direct_fs::{
        name::Name, row_path::RowPath, stat::Stat, store::Store,
    };

    use super::Storage;

    #[test]
    fn keyed_files() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/.storages");
        let busy = Some(ErrorKind::ResourceBusy);
        runtime.block_on(async {
            let (store, owner) = Store::new(root).await.unwrap();
            let files = async move {
                let storage = Storage::new(root, &store);
                let (value, key) = storage.read::<[u64; 1]>("a").await.unwrap();
                assert_eq!((value, key), (None, None));
                storage.write("a", &[1, 2], None).await.unwrap();
                let (value, key) = storage.read::<[u64; 2]>("a").await.unwrap();
                let key = key.unwrap();
                let stat = Stat::of(root, "a").await.unwrap();
                assert_eq!((value, key.as_str()), (Some([1, 2]), stat.key()));
                let written = storage.write("a", &[3], None).await;
                assert_eq!(written.err().map(|error| *error.kind()), busy);
                storage.write("a", &[3], Some(&key)).await.unwrap();
                let written = storage.write("a", &[4], Some(&key)).await;
                assert_eq!(written.err().map(|error| *error.kind()), busy);
                let (value, _) = storage.read::<[u64; 1]>("a").await.unwrap();
                assert_eq!(value, Some([3]));
                assert!(storage.read::<[u64; 2]>("a").await.is_err());
                store.delete("a").await.unwrap();
            };
            let (owned, ()) = join(owner, files).await;
            owned.unwrap();
            let path = RowPath::new(root, &Name::new("a").unwrap()).unwrap();
            let path = path.row().unwrap();
            let parent = PathBuf::try_from(path.parent().unwrap());
            fs::rmdir(&parent.unwrap()).await.unwrap();
            for directory in ["/table", ""] {
                let directory = PathBuf::try_from(format!("{root}{directory}"));
                fs::rmdir(&directory.unwrap()).await.unwrap();
            }
        });
    }
}
