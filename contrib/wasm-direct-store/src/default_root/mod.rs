//! The Default Root of the file store on wasm-direct-core eDMA.

mod consts;

use alloc::{format, string::String};
use core::{future::Future, ops::Deref};

use wasm_direct_core::{builtins, fs::DIR_MODE, path::PathBuf, result::Result};
use wasm_direct_fs::store::Store;

use self::consts::{CACHE, NAME};

// 교시: "wasm-direct-store, wasm-direct-tls, wasm-direct-webui 도 다 니놈들이
// 만든 것이다. 원칙을 적용하도록 처음부터 다시 작성해라."
/// The Default Root of the file store: the directory of the file store in the
/// cache directory of the user, the root of a process naming zero roots.
pub struct DefaultRoot {
    root: String,
}

impl DefaultRoot {
    // 교시: "모든 환경변수와 CLI 인자는 Clap 을 통해서 받아야만 한다."
    /// Answers the Default Root in the Cache Home setting `cache_home`, else
    /// in the cache directory of the Home setting `home`, and zero roots once
    /// both settings stand empty or absent. The Clap fields of the caller
    /// carry both settings.
    pub fn new(cache_home: Option<&str>, home: Option<&str>) -> Option<Self> {
        let root = match (cache_home, home) {
            (Some(cache_home), _) if !cache_home.is_empty() => {
                format!("{cache_home}/{NAME}")
            }
            (_, Some(home)) if !home.is_empty() => {
                format!("{home}/{CACHE}/{NAME}")
            }
            _ => return None,
        };
        Some(Self { root })
    }

    // 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
    // wasm-direct-core task spawn + pipe2 로 io_uring 이나 NVMe 와 같이 해당
    // 작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기하는 식으로
    // 작업 큐를 구성해 처리해야 한다."
    /// Creates the directory of the root with each parent directory through
    /// one eDMA mkdir, and answers the store of the root with the owner work
    /// of its queue. The caller holds the store for the life of the process
    /// and spawns the owner work.
    pub async fn attach(
        &self,
    ) -> Result<(Store, impl Future<Output = Result<()>> + use<>)> {
        let root = PathBuf::try_from(self.root.as_str())?;
        builtins::fs::mkdir(&root, DIR_MODE, true).await?;
        Store::new(&self.root).await
    }
}

impl Deref for DefaultRoot {
    type Target = str;

    fn deref(&self) -> &str {
        &self.root
    }
}

#[cfg(test)]
mod cases {
    use alloc::format;

    use wasm_direct_core::{
        RuntimeBuilder, builtins::fs, default::TryDefault, path::PathBuf,
    };

    use super::DefaultRoot;

    #[test]
    fn roots_of_settings() {
        for (cache_home, home, root) in [
            (Some("/c"), Some("/h"), Some("/c/wasm-direct-fs")),
            (Some("/c"), None, Some("/c/wasm-direct-fs")),
            (Some(""), Some("/h"), Some("/h/.cache/wasm-direct-fs")),
            (None, Some("/h"), Some("/h/.cache/wasm-direct-fs")),
            (Some(""), Some(""), None),
            (None, None, None),
        ] {
            assert_eq!(DefaultRoot::new(cache_home, home).as_deref(), root);
        }
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        let home = concat!(env!("CARGO_MANIFEST_DIR"), "/.cases");
        let root = DefaultRoot::new(None, Some(home)).unwrap();
        runtime.block_on(async {
            for _ in 0..2 {
                let (store, owner) = root.attach().await.unwrap();
                drop(store);
                owner.await.unwrap();
            }
            for directory in ["/.cache/wasm-direct-fs", "/.cache", ""] {
                let directory = PathBuf::try_from(format!("{home}{directory}"));
                fs::rmdir(&directory.unwrap()).await.unwrap();
            }
        });
    }
}
