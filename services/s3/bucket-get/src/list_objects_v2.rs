extern crate alloc;

use alloc::{format, string::String, vec, vec::Vec};

use cdl::prelude::{
    models::api::list_objects_v2::{
        CommonPrefix, Delimiter, ListObjectsResult, ObjectContent, StorageClass,
    },
    *,
};
use futures::TryStreamExt;
use serde::Deserialize;

#[derive(Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EncodingType {
    #[default]
    #[serde(rename = "")]
    None,
    Url,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Versions {
    #[default]
    #[serde(rename = "")]
    None,
}

pub(super) struct Api {
    pub(super) delimiter: Delimiter,
    #[allow(dead_code)]
    pub(super) encoding_type: EncodingType,
    pub(super) handle: HttpHandle,
    pub(super) prefix: String,
    pub(super) versions: Versions,
}

impl Api {
    pub(super) async fn handle(self) -> Result<HttpResponse> {
        let Self {
            delimiter,
            encoding_type: _,
            handle,
            prefix,
            versions: Versions::None,
        } = self;

        // Validate prefix
        let name = handle.path().into();
        if prefix.starts_with('/') || prefix.contains("//") {
            bail!(InvalidInput, "Invalid prefix");
        }
        let is_dir = prefix.is_empty() || prefix.ends_with('/');
        let recursive = matches!(delimiter, Delimiter::None);

        // Sign in
        let cdl = ConnectedDataLake::login(&handle).await?;
        let bucket = cdl.target_bucket().await?;
        let object = bucket.object(&prefix)?;
        let object_path = object.path();

        let metadata = object.metadata().await?;
        let body = match metadata.ty() {
            fs::FileType::Directory => {
                if is_dir || recursive {
                    let mut common_prefixes = Vec::new();
                    let mut contents = Vec::new();

                    let mut listdir = object.listdir().await?;
                    while let Some(entry) = listdir.try_next().await? {
                        // Do nothing if the entry is not a real path.
                        let name = match entry.name().ok().and_then(|name| {
                            str::from_utf8(name.to_bytes()).ok()
                        }) {
                            Some("." | "..") | None => continue,
                            Some(name) => name,
                        };

                        // Collect
                        if matches!(delimiter, Delimiter::Slash)
                            && entry.is_dir()
                        {
                            // Directory
                            common_prefixes.push(CommonPrefix {
                                prefix: {
                                    let mut key: String = name.into();
                                    key.push('/');
                                    key
                                },
                            })
                        } else {
                            // File
                            let object = object.join(name);
                            let metadata = object.metadata().await?;
                            contents.push(into_object_content(
                                metadata,
                                object.path(),
                            ))
                        }
                    }
                    let key_count = common_prefixes.len() + contents.len();

                    // TODO: Collect the maximum ahead `O(1)`.
                    let max_keys = key_count;

                    ListObjectsResult {
                        name,
                        prefix,
                        key_count,
                        max_keys,
                        delimiter,
                        is_truncated: false,
                        contents,
                        common_prefixes: match delimiter {
                            Delimiter::None => None,
                            Delimiter::Slash => Some(common_prefixes),
                        },
                    }
                } else {
                    let key = format!("{prefix}/");
                    ListObjectsResult {
                        name,
                        prefix,
                        key_count: 1,
                        max_keys: 1,
                        delimiter,
                        is_truncated: false,
                        contents: vec![ObjectContent {
                            key,
                            last_modified: None,
                            etag: None,
                            size: 0,
                            storage_class: StorageClass::default(),
                        }],
                        common_prefixes: None,
                    }
                }
            }
            fs::FileType::File => {
                let contents = vec![into_object_content(metadata, object_path)];
                ListObjectsResult {
                    name,
                    prefix,
                    key_count: 1,
                    max_keys: 1,
                    delimiter,
                    is_truncated: false,
                    contents,
                    common_prefixes: None,
                }
            }
            _ => bail!(NotFound, "unsupported file"),
        };
        handle.ok().await?.xml(&body).await
    }
}

fn into_object_content(
    metadata: ObjectMetadata,
    object_path: &str,
) -> ObjectContent {
    let is_dir = metadata.is_dir();
    ObjectContent {
        // etag: metadata.etag,
        etag: None,
        key: {
            let mut key: String = object_path.trim_start_matches('/').into();
            if is_dir {
                key.push('/');
            }
            key
        },
        last_modified: metadata.last_modified().ok(),
        size: if is_dir { 0 } else { metadata.size },
        storage_class: StorageClass::default(),
    }
}
