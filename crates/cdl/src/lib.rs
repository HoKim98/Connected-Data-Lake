#![cfg(target_wasm)]

use std::{
    borrow::Cow,
    ops,
    time::{SystemTime, UNIX_EPOCH},
};

use cdl_model_s3::api::list_buckets::{BucketContainer, BucketInfo};
use chrono::{DateTime, Utc};
use wasm_direct_sdk::{prelude::*, proto};

const TABLE_BUCKETS: &str = "buckets";
const TABLE_OBJECTS: &str = "objects";

fn attach_metadata(response: &proto::http::Response, metadata: &Metadata) {
    // response.insert_header("accept-ranges", "bytes");
    response.insert_header("content-type", "application/octat-stream");
    if let Some(etag) = metadata.etag.as_deref() {
        response.insert_header("etag", etag);
    }
    if let Some(timestamp) = metadata.last_modified {
        let mut datetime = DateTime::from_timestamp_nanos(timestamp).to_rfc2822();
        const GMT_OFFSET: &str = "+0000";
        if datetime.ends_with(GMT_OFFSET) {
            datetime.truncate(datetime.len() - GMT_OFFSET.len());
            datetime.push_str("GMT");
        }
        response.insert_header("last-modified", &datetime);
    }
    response.set_content_length(metadata.size);
}

fn current_timestamp() -> DateTime<Utc> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time before Unix epoch");
    DateTime::from_timestamp(now.as_secs() as i64, now.subsec_nanos()).unwrap()
}

pub struct ConnectedDataLake<'a> {
    access_key: String,
    fs: Filesystem,
    request: &'a proto::http::Request,
}

impl<'a> ConnectedDataLake<'a> {
    pub fn login(request: &'a proto::http::Request) -> Result<Self> {
        // 각 연산은 lazy 하며, 연산의 상태는 WASM 이 아닌 wasmtime store 등 외부에서 들고 있음
        // 즉 여기서 보이는 연산의 결과물들은 WIT 의 resource 이며 WASM 는 이를 직접 제어할 수 없음
        // 이는 entrypoint 의 전체 연산 과정에서 소비되는 syscall 들을 사전에 추적, 검증, 교체 (lazy 연산 -> 아키텍처 별 실제 구현), 최적화하기 위함임

        // 각 lazy 연산의 어댑터 구현은 opentelemetry 기반 logging, tracing, metrics 를 지원함
        // 수집한 관측가능한 데이터는 적절한 스토리지로 전달함
        // 전달 주기, 전달 방식, 캐싱 방식은 마찬가지로 WASM 함수로 짤 수 있고, Prometheus 등의 기능과 프로토콜만 사용해도 됨

        // 아래의 access_key 와 같이 값을 WASM 에서 알아야만 하는 경우에만 호출 그래프가 실행됨
        // 보안 검사 탈락 등 조건 미충족 시 보고 없이 중단됨
        let auth = request.s3v4()?;
        Ok(Self {
            access_key: auth.access_key(),
            fs: Filesystem::current()?,
            request,
        })
    }

    #[inline]
    pub fn into_access_key(self) -> String {
        self.access_key
    }

    pub fn bucket(&self, path: &str, create: bool) -> Result<Bucket<'_, 'a>> {
        // Get bucket key
        let mut paths = path
            .trim_start_matches('/')
            .trim_end_matches('/')
            .split('/');
        let bucket_key = paths.next().unwrap().into();
        let object_key = paths.collect::<Vec<_>>().join("/");

        // Load bucket info
        let access_key = &self.access_key;
        let key = format!("{TABLE_BUCKETS}/{access_key}/{bucket_key}");
        let bucket_info = match self.fs.get(&key) {
            Ok(file) => file.parse_file(FileType::Json)?,
            Err(error) if matches!(&error.kind, ErrorKind::Io(IoErrorKind::NotFound)) && create => {
                // Create an object root directory
                let creation_date = current_timestamp();
                let bucket_name = ::uuid::Uuid::now_v7().to_string();
                {
                    let key = format!("{TABLE_OBJECTS}/{bucket_name}/");
                    let recursive = false;
                    self.fs.mkdir(&key, recursive)?
                };

                // Register the object root
                let bucket_info = BucketInfo {
                    name: bucket_name,
                    creation_date,
                };
                let bytes = bucket_info.to_bytes(FileType::Json)?;

                // Commit
                let mkdir = false;
                let file = self.fs.create(&key, mkdir)?;
                let flush = true;
                file.write(&bytes, flush)?;
                bucket_info
            }
            Err(error) => return Err(error),
        };

        Ok(Bucket {
            bucket_info,
            bucket_key,
            cdl: self,
            object_key,
        })
    }

    #[inline]
    pub fn create_target_bucket(&self) -> Result<Bucket<'_, 'a>> {
        let path = self.request.path();
        let create = true;
        self.bucket(&path, create)
    }

    pub fn list_buckets(&self, options: &EntryOptions) -> Result<BucketContainer> {
        // lazy 연산은 chaining 될 수 있음.
        // 다만 실제로 체이닝할지는 어댑터 구현에 따라 달렸음.

        // Get bucket root
        let access_key = &self.access_key;
        let key = format!("{TABLE_BUCKETS}/{access_key}");

        // 아래 연산과 같이 WASM 단계에서 값 전체를 확보해야 하는 경우에 연산이 진행됨
        // 단, 단말기 모드에서는 각 라인이 lazy 처리 없이 즉시 실행될 수 있고, 어댑터 구현마다 다를 수 있음

        // List buckets
        match self.fs.entry(&key, options)? {
            FileEntry::Dir(list) => Ok(BucketContainer {
                bucket: list
                    .into_iter()
                    .filter(|metadata| metadata.is_file())
                    .map(|metadata| {
                        self.fs
                            .get(&metadata.key)
                            .and_then(|file| file.parse_file(FileType::Json))
                            .map(|bucket| BucketInfo {
                                name: metadata.key.split('/').next_back().unwrap().into(),
                                ..bucket
                            })
                    })
                    .collect::<Result<_, _>>()?,
            }),
            FileEntry::File(_) => Err(Error {
                kind: ErrorKind::Io(IoErrorKind::NotADirectory),
                message: None,
            }),
        }
    }

    #[inline]
    pub fn target_bucket(&self) -> Result<Bucket<'_, 'a>> {
        let path = self.request.path();
        let create = false;
        self.bucket(&path, create)
    }
}

pub struct BucketName<'a> {
    bucket_name: &'a str,
}

impl BucketName<'_> {
    #[inline]
    pub const fn full_len(&self) -> usize {
        TABLE_OBJECTS.len() + 1 + self.bucket_name.len() + 1
    }
}

pub struct Bucket<'a, 'b> {
    bucket_info: BucketInfo,
    bucket_key: String,
    cdl: &'a ConnectedDataLake<'b>,
    object_key: String,
}

impl<'a, 'b> Bucket<'a, 'b> {
    #[inline]
    pub fn name(&self) -> BucketName<'_> {
        BucketName {
            bucket_name: &self.bucket_info.name,
        }
    }

    #[inline]
    pub fn delete(self) -> Result<()> {
        let Self {
            bucket_info: BucketInfo {
                name: bucket_name, ..
            },
            ref bucket_key,
            cdl,
            object_key: _,
        } = self;

        // Unregister the object root
        let access_key = &cdl.access_key;
        let key = format!("{TABLE_BUCKETS}/{access_key}/{bucket_key}");
        let options = RemoveOptions::File;
        cdl.fs.remove(&key, options)?;

        // Remove the object root directory
        let key = format!("{TABLE_OBJECTS}/{bucket_name}/");
        let options = RemoveOptions::All;
        cdl.fs.remove(&key, options)
    }

    pub fn object(&self, key: &str) -> ObjectPath<'a, 'b, 'static> {
        let Self {
            bucket_info: BucketInfo {
                name: bucket_name, ..
            },
            bucket_key: _,
            cdl,
            object_key: _,
        } = self;

        let key = format!("{TABLE_OBJECTS}/{bucket_name}/{key}");
        ObjectPath {
            cdl,
            key: Cow::Owned(key),
        }
    }

    /// Get the target object
    pub fn target_object(&self) -> ObjectPath<'a, 'b, 'static> {
        let Self {
            bucket_info: BucketInfo {
                name: bucket_name, ..
            },
            bucket_key: _,
            cdl,
            object_key,
        } = self;

        let key = format!("{TABLE_OBJECTS}/{bucket_name}/{object_key}");
        ObjectPath {
            cdl,
            key: Cow::Owned(key),
        }
    }
}

pub struct ObjectPath<'a, 'b, 'c> {
    cdl: &'a ConnectedDataLake<'b>,
    key: Cow<'c, str>,
}

impl<'a, 'b, 'c> ObjectPath<'a, 'b, 'c> {
    #[inline]
    pub fn create(self) -> Result<Object<'a, 'b, 'c>> {
        let Self { cdl, key } = &self;
        let mkdir = true;
        let file = cdl.fs.create(key, mkdir)?;
        Ok(Object { file, path: self })
    }

    #[inline]
    pub fn delete(self, options: RemoveOptions) -> Result<()> {
        let Self { cdl, key } = &self;
        cdl.fs.remove(key, options)
    }

    #[inline]
    pub fn entry(&self, options: &EntryOptions) -> Result<FileEntry> {
        self.cdl.fs.entry(&self.key, options)
    }

    #[inline]
    pub fn full_len(&self) -> usize {
        self.key.len()
    }

    #[inline]
    pub fn get(self) -> Result<Object<'a, 'b, 'c>> {
        let Self { cdl, key } = &self;
        let file = cdl.fs.get(key)?;
        Ok(Object { file, path: self })
    }

    #[inline]
    pub fn metadata(&self) -> Result<Metadata> {
        let Self { cdl, key } = &self;
        cdl.fs.metadata(key)
    }
}

pub struct ObjectMetadata<'a, 'b, 'c> {
    metadata: Metadata,
    path: ObjectPath<'a, 'b, 'c>,
}

impl<'a, 'b, 'c> ops::Deref for ObjectMetadata<'a, 'b, 'c> {
    type Target = ObjectPath<'a, 'b, 'c>;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.path
    }
}

impl ObjectMetadata<'_, '_, '_> {
    #[inline]
    pub fn attach_metadata(
        &self,
        response: proto::http::Response,
    ) -> Result<proto::http::Response> {
        let Self { metadata, path: _ } = self;
        attach_metadata(&response, metadata);
        Ok(response)
    }
}

pub struct Object<'a, 'b, 'c> {
    file: File,
    path: ObjectPath<'a, 'b, 'c>,
}

impl<'a, 'b, 'c> ops::Deref for Object<'a, 'b, 'c> {
    type Target = ObjectPath<'a, 'b, 'c>;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.path
    }
}

impl Object<'_, '_, '_> {
    #[inline]
    pub fn attach_data(self, response: proto::http::Response) -> Result<proto::http::Response> {
        response.body(self.file)?;
        Ok(response)
    }

    pub fn attach_metadata(
        &self,
        response: proto::http::Response,
    ) -> Result<proto::http::Response> {
        let metadata = self.path.metadata()?;
        attach_metadata(&response, &metadata);
        Ok(response)
    }

    #[inline]
    pub fn copy_from(self, src: &Object) -> Result<u64> {
        let src = &src.file;
        self.copy_from_file(src)
    }

    #[inline]
    pub fn copy_from_file(self, src: &File) -> Result<u64> {
        let dst = &self.file;
        let filled = src.copy(dst)?;
        self.file.sync()?;
        Ok(filled)
    }
}
