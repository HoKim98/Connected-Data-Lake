#![feature(const_convert)]
#![feature(const_trait_impl)]
#![no_std]

pub extern crate wasm_direct_core;

mod bucket_uuid;
mod consts;

/// The items every connected data lake service names.
pub mod prelude {
    pub use cdl_model_s3 as models;
    pub use wasm_direct_core::{self, error::bail, export, fs, result::Result};
    pub use wasm_direct_http::{
        HttpHandle, HttpResponse, LazyHttpHandle, offload,
    };

    pub use super::{ConnectedDataLake, ObjectMetadata};
}

use alloc::{
    borrow::Cow,
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::{fmt, ops, pin::pin};

use cdl_model_s3::api::list_buckets::{BucketContainer, BucketInfo};
use jiff::{Timestamp, fmt::rfc2822::DateTimePrinter};
use uuid::Uuid;
use wasm_direct_core::{
    builtins::{clock, fs, fs_stream},
    edma::stream::WorkStream,
    error::ErrorKind,
    fs::{DirEntry, File, FileMetadata, FileOptions},
    futures::{StreamExt, TryFutureExt, TryStreamExt},
    path::{Path, PathBuf},
    primitive::SignedPrimitive,
    result::Result,
    serde::BytesSerialize,
};
use wasm_direct_http::{HttpHandle, HttpResponse, HttpResponseBuilder};
use wasm_direct_s3v4::{Auth, login};

use self::consts::{PREFIX, TABLE_BUCKETS, TABLE_KMS, TABLE_OBJECTS};

extern crate alloc;

/// Attaches the metadata into the response: the content type, the
/// modification time when `modified` holds, and the content length.
fn append_metadata(
    response: &mut HttpResponseBuilder,
    metadata: &FileMetadata,
    modified: bool,
) -> Result<()> {
    response.append_header("content-type", "application/octet-stream");
    if modified {
        // `RFC 9110`
        let timestamp = Timestamp::try_from(metadata.mtime)?;
        let datetime =
            DateTimePrinter::new().timestamp_to_rfc9110_string(&timestamp)?;
        response.append_header("last-modified", &datetime);
    }
    response.set_content_length(metadata.size);
    Ok(())
}

/// Answers the directory holding every bucket record of one access key.
#[inline]
fn get_bucket_info_root(access_key: &str) -> Result<PathBuf> {
    format!("{PREFIX}/{TABLE_BUCKETS}/{access_key}").try_into()
}

/// Answers the bucket record of one access key and bucket name.
#[inline]
fn get_bucket_info_path<S>(access_key: &str, bucket_name: S) -> Result<PathBuf>
where
    S: fmt::Display,
{
    format!("{PREFIX}/{TABLE_BUCKETS}/{access_key}/{bucket_name}").try_into()
}

/// Answers the secret key record of one access key.
#[inline]
fn get_kms_path(access_key: &str) -> Result<PathBuf> {
    format!("{PREFIX}/{TABLE_KMS}/{access_key}").try_into()
}

/// Answers the object root directory of one bucket key.
#[inline]
fn get_object_root_path(bucket_key: &Uuid) -> Result<PathBuf> {
    format!("{PREFIX}/{TABLE_OBJECTS}/{bucket_key}").try_into()
}

/// Answers the path of one object under one bucket key.
#[inline]
fn get_object_key(bucket_key: &Uuid, object_path: &str) -> Result<PathBuf> {
    format!("{PREFIX}/{TABLE_OBJECTS}/{bucket_key}/{object_path}").try_into()
}

/// Reads one bucket record.
async fn get_bucket_info(path: &Path) -> Result<BucketInfo<Uuid>> {
    // Open a file
    let options = FileOptions::default().read_only();
    let file = File::open(path, options).await?;

    // Read
    let value = file.read_to_json().await;

    // Close
    if let Err(error) = file.close().await {
        ::wasm_direct_core::tracing::warn!("failed to close a file: {error}");
    }

    // Complete
    value
}

/// Reads the secret key of one access key, or `None` when it stays
/// unreadable.
async fn get_secret_key(access_key: &str) -> Option<String> {
    // Configure a path
    let path = get_kms_path(access_key).ok()?;

    // Open a file
    let options = FileOptions::default().read_only();
    let file = File::open(&path, options).await.ok()?;

    // Read
    let value = file.read_to_string().await.ok();

    // Close
    file.close().await.ok()?;

    // Complete
    value
}

/// A general connected data lake instance.
pub struct ConnectedDataLake<'a> {
    auth: Auth<'a>,
    handle: &'a HttpHandle,
}

impl<'a> ConnectedDataLake<'a> {
    /// Signs in using the `s3v4` credentials.
    pub async fn login(handle: &'a HttpHandle) -> Result<Self> {
        let url = handle.url();
        let method = handle.method();
        let headers = handle.headers();
        let auth = login(&url, method, headers, get_secret_key).await?;
        Ok(Self { auth, handle })
    }

    /// Returns the inner access key.
    #[inline]
    pub const fn access_key(&'a self) -> &'a str {
        self.auth.access_key()
    }

    /// Opens the bucket the leading segment of `path` names, with the rest as
    /// its object path, registering it first when `create` asks for a missing
    /// one.
    pub async fn bucket<'b>(
        &'a self,
        path: &'b str,
        create: bool,
    ) -> Result<Bucket<'a, 'b>>
    where
        'a: 'b,
    {
        // Get bucket key
        let path = path.trim_start_matches('/').trim_end_matches('/');
        let (bucket_name, object_path) = match path.split_once('/') {
            Some((bucket_name, object_path)) => (bucket_name, object_path),
            None => (path, ""),
        };

        let access_key = self.access_key();
        let path = get_bucket_info_path(access_key, bucket_name)?;

        // Load bucket info
        let bucket_info = match get_bucket_info(&path).await {
            Ok(info) => info,
            Err(error)
                if matches!(error.kind(), ErrorKind::NotFound) && create =>
            {
                // Create a bucket entry
                let creation_date = clock::wall_clock_now().await?;
                let bucket_key = {
                    let seconds = creation_date.as_second().to_unsigned();
                    let subsec_nanos =
                        creation_date.subsec_nanosecond().to_unsigned();
                    let mut random = [0; 10];
                    clock::fill_random(&mut random).await?;
                    self::bucket_uuid::new_v7(seconds, subsec_nanos, random)
                };

                // Create an object root directory
                {
                    // Configure a path
                    let path = get_object_root_path(&bucket_key)?;
                    let mode = 0o700;
                    let recursive = true;
                    fs::mkdir(&path, mode, recursive).await?
                };

                // Register the object root
                let bucket_info = BucketInfo {
                    name: bucket_key,
                    creation_date,
                };
                let bytes = bucket_info.to_json_bytes().await?;

                // Commit
                let mkdir = true;
                let file = File::create(&path, mkdir).await?;
                let result =
                    file.write_all(&bytes).and_then(|_| file.flush()).await;
                if let Err(error) = file.close().await {
                    ::wasm_direct_core::tracing::warn!(
                        "failed to close a file: {error}"
                    );
                }

                // Complete
                result?;
                bucket_info
            }
            Err(error) => return Err(error),
        };

        Ok(Bucket {
            bucket_info,
            bucket_name,
            cdl: self,
            object_path,
        })
    }

    /// Opens the target bucket, registering it first when it is missing.
    #[inline]
    pub async fn create_target_bucket(&'a self) -> Result<Bucket<'a, 'a>> {
        let path = self.handle.path();
        let create = true;
        self.bucket(path, create).await
    }

    /// Returns the whole bucket information.
    pub async fn list_buckets(&self) -> Result<BucketContainer> {
        // Get bucket root
        let access_key = self.access_key();
        let path = get_bucket_info_root(access_key)?;

        // List buckets
        let mut entries = fs_stream::listdir(&path).await?;

        // Collect
        let mut bucket = Vec::new();
        while let Some(entry) = entries.try_next().await? {
            // Keep regular files alone
            if !entry.is_file() {
                continue;
            }

            // Skip invalid file names
            let bucket_name = match entry.name() {
                Ok(name) => name,
                Err(_) => continue,
            };

            // Get bucket key
            let access_key = self.access_key();
            let path = get_bucket_info_path(access_key, bucket_name.display())?;

            // Read
            let BucketInfo {
                name: _, // hide internal ID
                creation_date,
            } = get_bucket_info(&path).await?;

            // Push
            bucket.push(BucketInfo {
                name: bucket_name.display().to_string(),
                creation_date,
            })
        }

        // Return
        Ok(BucketContainer { bucket })
    }

    /// Returns a target bucket.
    #[inline]
    pub async fn target_bucket(&'a self) -> Result<Bucket<'a, 'a>> {
        let path = self.handle.path();
        let create = false;
        self.bucket(path, create).await
    }
}

/// An object store bucket.
pub struct Bucket<'a, 'b> {
    bucket_info: BucketInfo<Uuid>,
    bucket_name: &'b str,
    cdl: &'b ConnectedDataLake<'a>,
    object_path: &'b str,
}

impl<'a, 'b> Bucket<'a, 'b> {
    /// Deletes the bucket. Fails if some files still exist in the bucket.
    #[inline]
    pub async fn delete(self) -> Result<()> {
        let Self {
            bucket_info:
                BucketInfo {
                    name: ref bucket_key,
                    ..
                },
            bucket_name,
            cdl,
            object_path: _,
        } = self;

        // Remove the object root directory
        let path = get_object_root_path(bucket_key)?;
        fs::rmdir(&path).await?;

        // Unregister the object root
        let access_key = cdl.access_key();
        let path = get_bucket_info_path(access_key, bucket_name)?;
        fs::unlink(&path).await?;
        Ok(())
    }

    /// Returns a bucket name.
    #[inline]
    pub const fn name(&self) -> BucketName<'_> {
        BucketName {
            bucket_name: self.bucket_name,
        }
    }

    /// Returns an [`ObjectKey`].
    #[inline]
    pub fn object(&'b self, object_path: &'b str) -> Result<ObjectKey<'b>> {
        let bucket_key = &self.bucket_info.name;
        let key = get_object_key(bucket_key, object_path)?;
        let path = Cow::Borrowed(object_path);
        Ok(ObjectKey { key, path })
    }

    /// Returns a target [`ObjectKey`].
    #[inline]
    pub fn target_object(&'b self) -> Result<ObjectKey<'b>> {
        let object_path = self.object_path;
        self.object(object_path)
    }
}

/// A bucket name.
pub struct BucketName<'a> {
    bucket_name: &'a str,
}

impl<'a> BucketName<'a> {
    /// Returns the full bucket name size.
    #[inline]
    pub const fn full_len(&self) -> usize {
        // /{TABLE_OBJECTS}/{bucket_name}
        1 + TABLE_OBJECTS.len() + 1 + self.bucket_name.len()
    }
}

/// An object key.
pub struct ObjectKey<'a> {
    key: PathBuf,
    path: Cow<'a, str>,
}

impl<'a> ObjectKey<'a> {
    /// Writes the request body of `handle` into a fresh object at this key.
    pub async fn copy_from_handle(
        &self,
        handle: &mut HttpHandle,
    ) -> Result<()> {
        // Create
        let object = self.create().await?;
        let mut offset = 0;

        // Download
        let chunks = handle.chunks();
        let mut chunks = pin!(chunks);
        let result = loop {
            match chunks.next().await {
                Some(Ok(chunk)) => {
                    match object.file.write_to(offset, chunk).await {
                        Ok(write) => {
                            offset = offset.saturating_add_unsigned(write)
                        }
                        Err(error) => break Err(error),
                    }
                }
                Some(Err(error)) => break Err(error),
                None => break object.file.flush().await,
            }
        };

        // Close
        let closed = object.close().await;

        // Return
        result?;
        closed
    }

    /// Creates a new [`Object`], replacing an old one.
    #[inline]
    pub async fn create(&self) -> Result<Object> {
        // Create
        let mkdir = true;
        let file = File::create(&self.key, mkdir).await?;
        Ok(Object { file })
    }

    /// Removes an [`Object`].
    #[inline]
    pub async fn delete(self) -> Result<()> {
        fs::unlink(&self.key).await
    }

    /// Returns the full object path size.
    #[inline]
    pub fn full_len(&self) -> usize {
        // {TABLE_OBJECTS}/{bucket_name}/{object_path}
        self.key.len_without_nul() - PREFIX.len()
    }

    /// Returns the directory entries.
    #[inline]
    pub async fn listdir(&self) -> Result<WorkStream<DirEntry>> {
        fs_stream::listdir(&self.key).await
    }

    /// Returns the metadata through one `statx` call on the key.
    #[inline]
    pub async fn metadata(&'a self) -> Result<ObjectMetadata> {
        let metadata = fs::statx(&self.key).await?;
        Ok(ObjectMetadata { metadata })
    }

    /// Opens an [`Object`] with a read-only permission.
    #[inline]
    pub async fn open(&self) -> Result<Object> {
        Object::open(&self.key).await
    }

    /// Returns the object path.
    #[inline]
    pub fn path(&'a self) -> &'a str {
        &self.path
    }

    /// Moves the path relative to the current object.
    #[inline]
    pub fn join(&self, name: &str) -> ObjectKey<'static> {
        let Self { key, path } = self;
        let key = key.join(name);

        let mut path = path.to_string();
        if !path.ends_with('/') {
            path.push('/')
        }
        path.push_str(name);

        ObjectKey {
            key,
            path: Cow::Owned(path),
        }
    }

    /// Creates an owned [`ObjectKey`].
    #[inline]
    pub fn to_owned(&self) -> ObjectKey<'static> {
        ObjectKey {
            key: self.key.clone(),
            path: match &self.path {
                &Cow::Borrowed(path) => Cow::Owned(path.into()),
                Cow::Owned(path) => Cow::Owned(path.clone()),
            },
        }
    }
}

/// An object metadata.
pub struct ObjectMetadata {
    metadata: FileMetadata,
}

const impl ops::Deref for ObjectMetadata {
    type Target = FileMetadata;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.metadata
    }
}

impl ObjectMetadata {
    /// Attaches the metadata into the response.
    #[inline]
    pub fn append_to(&self, response: &mut HttpResponseBuilder) -> Result<()> {
        append_metadata(response, &self.metadata, true)
    }
}

/// An object.
pub struct Object {
    file: File,
}

impl Object {
    /// Opens the file at `path` with a read-only permission.
    #[inline]
    pub async fn open(path: &Path) -> Result<Self> {
        let options = FileOptions::default().read_only();
        let file = File::open(path, options).await?;
        Ok(Self { file })
    }

    /// Appends the data and metadata into the response.
    #[inline]
    pub async fn append_to(
        self,
        response: HttpResponseBuilder,
    ) -> Result<HttpResponse> {
        self.send(response, true).await
    }

    /// Appends the data with its content type and length into the response.
    #[inline]
    pub async fn stream_to(
        self,
        response: HttpResponseBuilder,
    ) -> Result<HttpResponse> {
        self.send(response, false).await
    }

    /// Appends the data and metadata into the response, the modification
    /// time when `modified` holds.
    async fn send(
        self,
        mut response: HttpResponseBuilder,
        modified: bool,
    ) -> Result<HttpResponse> {
        let Self { file } = self;

        // Append metadata
        append_metadata(&mut response, &file.metadata, modified)?;

        // Attach data
        response.copy_from_file(file).await
    }

    /// Closes the file.
    #[inline]
    pub async fn close(self) -> Result<()> {
        self.file.close().await
    }

    /// Copies the object to the corresponding `dst`.
    #[inline]
    pub async fn copy_to(&self, dst: &ObjectKey<'_>) -> Result<u64> {
        self.file.copy_to(&dst.key).await
    }
}
