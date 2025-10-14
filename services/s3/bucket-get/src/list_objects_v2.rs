use cdl::ConnectedDataLake;
use cdl_model_s3::api::list_objects_v2::{
    CommonPrefix, Delimiter, ListObjectsResult, ObjectContent, StorageClass,
};
use chrono::DateTime;
use serde::Deserialize;
use wasm_direct_sdk::{prelude::*, proto::http::*};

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

pub struct Api {
    pub delimiter: Delimiter,
    #[allow(dead_code)]
    pub encoding_type: EncodingType,
    pub prefix: String,
    pub request: Request,
    pub response: Response,
    pub versions: Versions,
}

impl Api {
    pub fn handle(self) -> Result<Response> {
        let Self {
            delimiter,
            encoding_type: _,
            prefix,
            request,
            response,
            versions: Versions::None,
        } = self;

        // Validate prefix
        let name = request.path();
        if prefix.starts_with('/') || prefix.contains("//") {
            let kind = ErrorKind::Io(IoErrorKind::InvalidInput);
            let message = Some("Invalid prefix".into());
            return Err(Error { kind, message });
        }
        let is_dir = prefix.is_empty() || prefix.ends_with('/');
        let recursive = matches!(delimiter, Delimiter::None);

        // Login
        let cdl = ConnectedDataLake::login(&request)?;
        let bucket = cdl.target_bucket()?;
        let object = bucket.object(&prefix);

        let bucket_len = bucket.name().full_len() + 1;
        let object_len = object.full_len();

        let options = EntryOptions {
            max_entries: 1000,
            prefix: None,
            recursive,
            sorted: false,
        };
        let body = match object.get()?.entry(&options)? {
            FileEntry::Dir(list) => {
                if is_dir || recursive {
                    let key_count = list.len() - 1;
                    let list = list
                        .into_iter()
                        .filter(|metadata| metadata.key.len() != object_len);
                    let (contents, common_prefixes) = match delimiter {
                        Delimiter::None => {
                            let contents = list
                                .map(|metadata| into_object_content(bucket_len, metadata))
                                .collect();
                            let common_prefixes = None;
                            (contents, common_prefixes)
                        }
                        Delimiter::Slash => {
                            let mut contents = Vec::default();
                            let mut common_prefixes = Vec::default();
                            for metadata in list {
                                if metadata.is_dir() {
                                    common_prefixes.push(CommonPrefix {
                                        prefix: {
                                            let mut key: String = metadata.key[bucket_len..].into();
                                            key.push('/');
                                            key
                                        },
                                    })
                                } else {
                                    contents.push(into_object_content(bucket_len, metadata))
                                }
                            }
                            (contents, Some(common_prefixes))
                        }
                    };

                    ListObjectsResult {
                        name,
                        prefix,
                        key_count,
                        max_keys: key_count,
                        delimiter,
                        is_truncated: false,
                        contents,
                        common_prefixes,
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
            FileEntry::File(metadata) => ListObjectsResult {
                name,
                prefix,
                key_count: 1,
                max_keys: 1,
                delimiter,
                is_truncated: false,
                contents: vec![into_object_content(bucket_len, metadata)],
                common_prefixes: None,
            },
        };
        response.with_body(&body, FileType::Xml)
    }
}

fn into_object_content(bucket_len: usize, metadata: Metadata) -> ObjectContent {
    let is_dir = metadata.is_dir();
    ObjectContent {
        key: {
            let mut key: String = metadata.key[bucket_len..].into();
            if is_dir {
                key.push('/');
            }
            key
        },
        last_modified: metadata.last_modified.map(DateTime::from_timestamp_nanos),
        etag: metadata.etag,
        size: if is_dir { 0 } else { metadata.size },
        storage_class: StorageClass::default(),
    }
}
