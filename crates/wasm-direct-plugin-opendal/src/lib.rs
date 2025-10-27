#![feature(unsafe_cell_access)]

use std::{
    borrow::Cow, cell::UnsafeCell, env, fmt, io, mem::transmute, pin::Pin, str::FromStr, sync::Arc,
};

use futures::AsyncWriteExt;
use opendal::{
    EntryMode, Metadata, Operator, Result,
    options::{ListOptions, ReadOptions, WriteOptions},
    raw::BytesRange,
};
use wasm_direct_async_runtime::{buf::BufDyn, dma::DMAKind, ops};
use wasm_direct_plugin_sdk::{
    fs::{self, DynFile, FileState},
    utils::{
        dma_len,
        file::{DEFAULT_MODE, set_dir, set_file},
        host_len,
    },
};

const CHUNK_SIZE: u64 = 1 << 20; // 1048576; 1MiB
const ENV_PREFIX: &str = "OPENDAL";
const ENV_PREFIX_S3: &str = "AWS_";
const SEP: char = '/';

#[inline]
fn parse_error(error: ::opendal::Error) -> io::Error {
    error.into()
}

fn parse_metadata(key: &str, metadata: &Metadata) -> io::Result<fs::Metadata> {
    try_parse_metadata(key, metadata).ok_or_else(|| {
        let kind = io::ErrorKind::NotFound;
        let error = format!("No such object: {key}");
        io::Error::new(kind, error)
    })
}

fn try_parse_metadata(key: &str, metadata: &Metadata) -> Option<fs::Metadata> {
    Some(fs::Metadata {
        etag: metadata.etag().map(Into::into),
        key: format!("{SEP}{}", key.trim_end_matches(SEP)),
        last_modified: metadata
            .last_modified()
            .and_then(|t| t.timestamp_nanos_opt()),
        mode: match metadata.mode() {
            EntryMode::FILE => set_file(DEFAULT_MODE),
            EntryMode::DIR => set_dir(DEFAULT_MODE),
            EntryMode::Unknown => return None,
        },
        size: metadata.content_length(),
    })
}

struct Writer(UnsafeCell<::opendal::FuturesAsyncWriter>);

/// # Safety
///
/// - The writer is single-thread only.
///
unsafe impl Send for Writer {}
unsafe impl Sync for Writer {}

impl fmt::Debug for Writer {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Writer").finish()
    }
}

impl Writer {
    #[inline]
    fn new(writer: ::opendal::Writer) -> Self {
        Self(UnsafeCell::new(writer.into_futures_async_write()))
    }

    async fn sync(&self) -> io::Result<()> {
        // SAFETY: The writer should be locked
        let writer = unsafe { self.0.as_mut_unchecked() };
        writer.close().await?;
        Ok(())
    }

    #[inline]
    fn write(&self, src: &[u8]) -> impl Future<Output = io::Result<()>> {
        // SAFETY: The writer should be locked
        let writer = unsafe { self.0.as_mut_unchecked() };
        // SAFETY: The buffer is bound to the file
        let item = unsafe { transmute(src) };
        writer.write_all(item)
    }
}

#[derive(Debug)]
pub struct File<B> {
    buf: B,
    buf_pos: u64,
    handle: ::tokio::runtime::Handle,
    kind: fs::FileKind,
    metadata: fs::Metadata,
    mode: fs::FileMode,
    offset: u64,
    op: Arc<Operator>,
    path: String,
    writer: Option<Writer>,
}

impl<B> ::wasm_direct_plugin_sdk::fs::FileState for File<B>
where
    B: fmt::Debug + Send + Sync,
{
    type External = ();

    #[inline]
    fn kind(&self) -> &fs::FileKind<Self::External> {
        &self.kind
    }

    #[inline]
    fn metadata(&self) -> Option<Cow<'_, fs::Metadata>> {
        Some(Cow::Borrowed(&self.metadata))
    }

    #[inline]
    fn mode(&self) -> &fs::FileMode {
        &self.mode
    }

    #[inline]
    fn offset(&self) -> u64 {
        self.offset
    }

    #[inline]
    fn set_len_unchecked(&mut self, len: u64) {
        self.metadata.size = len
    }

    #[inline]
    fn set_offset_unchecked(&mut self, pos: u64) {
        self.offset = pos
    }
}

impl<B> ::wasm_direct_plugin_sdk::fs::BufFile<B> for File<B>
where
    B: fmt::Debug + Default + BufDyn + ops::BufOp + Send + Sync,
{
    fn buf_mut_raw(&mut self) -> &mut B {
        &mut self.buf
    }

    fn buf_pos(&self) -> u64 {
        self.buf_pos
    }

    fn buf_raw(&self) -> &B {
        &self.buf
    }

    fn set_buf_pos_unchecked(&mut self, pos: u64) {
        self.buf_pos = pos
    }
}

impl<B> ::wasm_direct_plugin_sdk::fs::File<B> for File<B>
where
    B: fmt::Debug + Default + BufDyn + ops::BufOp + Send + Sync,
{
    fn read_external<'a>(
        &'a mut self,
        count: u64,
        nonblock: bool,
    ) -> Pin<Box<dyn Future<Output = io::Result<u64>> + Send + 'a>> {
        Box::pin(async move {
            use wasm_direct_plugin_sdk::fs::BufFile;

            // Calculate the proper size
            let mut size = count.min(self.remaining().unwrap_or(self.len()));
            if nonblock {
                // pseudo-nonblocking
                size = size.min(CHUNK_SIZE)
            }

            let path = &self.path;
            let opts = ReadOptions {
                chunk: Some(host_len(CHUNK_SIZE)),
                range: BytesRange::new(self.offset(), Some(size)),
                ..Default::default()
            };

            let mut recv: u64 = 0;
            for buf in self
                .handle
                .block_on(self.op.read_options(path, opts))
                .map_err(parse_error)?
            {
                let count = dma_len(buf.len());
                self.add_offset(count);
                self.buf.extend_from_slice(&buf);
                recv = recv.saturating_add(count);
            }
            Ok(recv)
        })
    }

    fn sync_external<'a>(
        &'a mut self,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            let writer = self.writer.as_ref().expect("Read-only object");
            self.handle.block_on(writer.sync())
        })
    }

    fn write_external<'a, 'b>(
        &'a self,
        src: &'b [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<u64>> + Send + 'a>>
    where
        'b: 'a,
    {
        // TODO: Implement partial-write (like. `ops::write`)
        Box::pin(async move {
            let writer = self.writer.as_ref().expect("Read-only object");
            self.handle.block_on(writer.write(src))?;

            let sent = dma_len(src.len());
            Ok(sent)
        })
    }
}

impl<B> File<B> {
    fn new(
        handle: ::tokio::runtime::Handle,
        op: Arc<Operator>,
        path: String,
        metadata: fs::Metadata,
        writer: Option<Writer>,
    ) -> Self
    where
        B: Default,
    {
        Self {
            buf: Default::default(),
            buf_pos: 0,
            handle,
            kind: fs::FileKind::External { data: () },
            metadata,
            mode: match writer.as_ref() {
                Some(_) => fs::FileMode::write_only(),
                None => fs::FileMode::read_only(),
            },
            offset: 0,
            op,
            path,
            writer,
        }
    }
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
enum OpenDALKind {
    #[default]
    Fs,
    S3,
}

impl FromStr for OpenDALKind {
    type Err = io::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "filesystem" | "fs" => Ok(Self::Fs),
            "s3" => Ok(Self::S3),
            s => {
                let kind = io::ErrorKind::InvalidInput;
                let error = format!("Invalid OpenDAL storage provider: {s:?}");
                Err(io::Error::new(kind, error))
            }
        }
    }
}

impl fmt::Display for OpenDALKind {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_str().fmt(f)
    }
}

impl OpenDALKind {
    #[inline]
    const fn as_str(&self) -> &str {
        match self {
            Self::Fs => "fs",
            Self::S3 => "s3",
        }
    }

    #[inline]
    const fn env_prefix(&self) -> &str {
        match self {
            Self::Fs => "FS",
            Self::S3 => "S3",
        }
    }
}

#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(::clap::Parser))]
#[cfg_attr(feature = "clap", group(skip))]
pub struct Builder {
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "opendal-kind",
            env = "OPENDAL_KIND",
            value_name = "KIND",
            default_value_t = OpenDALKind::default(),
        )
    )]
    opendal_kind: OpenDALKind,
}

impl ::wasm_direct_plugin_sdk::builder::Builder for Builder {
    type Target = Plugin;

    async fn build(self) -> io::Result<Self::Target> {
        let Self { opendal_kind: kind } = self;

        fn build_with<B>(kind: OpenDALKind) -> io::Result<Operator>
        where
            B: ::opendal::Builder,
        {
            let prefix = format!("{ENV_PREFIX}_{}_", kind.env_prefix());
            let mut iter = vec![];
            for (mut key, value) in env::vars() {
                let key = if key.starts_with(&prefix) {
                    key.split_off(prefix.len())
                } else if matches!(kind, OpenDALKind::S3) && key.starts_with(ENV_PREFIX_S3) {
                    key
                } else {
                    continue;
                };
                iter.push((key, value));
            }

            Operator::from_iter::<B>(iter)
                .map(|builder| builder.finish())
                .map_err(|error| {
                    let kind = io::ErrorKind::InvalidInput;
                    io::Error::new(kind, error)
                })
        }

        Ok(Plugin {
            op: Arc::new(match kind {
                OpenDALKind::Fs => build_with::<::opendal::services::Fs>(kind)?,
                OpenDALKind::S3 => build_with::<::opendal::services::S3>(kind)?,
            }),
            rt: ::tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?,
        })
    }

    #[inline]
    fn dma(&self) -> DMAKind {
        DMAKind::Tokio
    }
}

#[derive(Debug)]
pub struct Plugin {
    op: Arc<Operator>,
    rt: ::tokio::runtime::Runtime,
}

impl Plugin {
    fn parse_path<'a>(&self, s: impl Into<Cow<'a, str>>) -> Cow<'a, str> {
        s.into()
    }
}

impl<B> ::wasm_direct_plugin_sdk::fs::Filesystem<B> for Plugin
where
    B: fmt::Debug + Default + BufDyn + ops::BufOp + Send + Sync,
{
    type File = File<B>;

    async fn create(&self, key: String, _mkdir: bool) -> io::Result<DynFile<B, Self::File>> {
        let path = self.parse_path(&key).into_owned();
        let opts = WriteOptions {
            append: false,
            chunk: Some(host_len(CHUNK_SIZE)),
            ..Default::default()
        };
        let writer = self
            .rt
            .block_on(self.op.writer_options(&path, opts))
            .map_err(parse_error)?;

        let handle = self.rt.handle().clone();
        let op = self.op.clone();
        let metadata = fs::Metadata {
            etag: None,
            key,
            last_modified: None,
            mode: set_file(DEFAULT_MODE),
            size: 0,
        };
        let writer = Some(Writer::new(writer));
        Ok(DynFile::from_external(File::new(
            handle, op, path, metadata, writer,
        )))
    }

    async fn entry(&self, key: String, options: fs::EntryOptions) -> io::Result<fs::FileEntry> {
        let fs::EntryOptions {
            max_entries,
            prefix,
            recursive,
            sorted,
        } = options;

        // Get a file metadata
        let metadata =
            <Self as ::wasm_direct_plugin_sdk::fs::Filesystem<B>>::metadata(self, key.clone())
                .await?;

        // Is it a directory?
        if metadata.is_dir() {
            // Get a file path
            let path = self.parse_path(&key);
            let path = match prefix {
                Some(prefix) => format!("{path}{SEP}{prefix}{SEP}"),
                None => format!("{path}{SEP}"),
            };

            // Fill buffers
            let opts = ListOptions {
                limit: Some(max_entries as usize),
                recursive,
                start_after: None,
                ..Default::default()
            };
            let mut entries = self
                .rt
                .block_on(self.op.list_options(&path, opts))
                .map_err(parse_error)?;

            if sorted {
                // TODO: Sort recursively (=> convert the alg to DFS)
                entries.sort_by(|a, b| a.path().cmp(&b.path()));
            }
            let objects = entries
                .into_iter()
                .skip(1)
                .filter_map(|entry| {
                    let (key, metadata) = entry.into_parts();
                    try_parse_metadata(&key, &metadata)
                })
                .collect();
            Ok(fs::FileEntry::Dir(objects))
        } else {
            Ok(fs::FileEntry::File(metadata))
        }
    }

    async fn exists(&self, key: String) -> io::Result<()> {
        let path = self.parse_path(&key);
        match self.rt.block_on(self.op.exists(&path)) {
            Ok(true) => Ok(()),
            Ok(false) => {
                let kind = io::ErrorKind::NotFound;
                let error = format!("No such object: {path}");
                Err(io::Error::new(kind, error))
            }
            Err(error) => Err(parse_error(error)),
        }
    }

    async fn get(&self, key: String) -> io::Result<DynFile<B, Self::File>> {
        let path = self.parse_path(&key).into_owned();
        let handle = self.rt.handle().clone();
        let op = self.op.clone();
        let metadata =
            <Self as ::wasm_direct_plugin_sdk::fs::Filesystem<B>>::metadata(self, key.clone())
                .await?;
        let writer = None;
        Ok(DynFile::from_external(File::new(
            handle, op, path, metadata, writer,
        )))
    }

    async fn metadata(&self, key: String) -> io::Result<fs::Metadata> {
        let path = self.parse_path(&key);
        self.rt
            .block_on(self.op.stat(&path))
            .map_err(parse_error)
            .and_then(|metadata| parse_metadata(&key, &metadata))
    }

    #[inline]
    async fn mkdir(&self, key: String, recursive: bool) -> io::Result<()> {
        // OpenDAL does not support atomic `mkdir`
        let _ = recursive;

        let path = self.parse_path(&key);
        self.rt
            .block_on(self.op.create_dir(&path))
            .map_err(parse_error)
    }

    async fn remove(&self, key: String, options: fs::RemoveOptions) -> io::Result<()> {
        let path = self.parse_path(&key);
        match options {
            fs::RemoveOptions::All | fs::RemoveOptions::Directory => self
                .rt
                .block_on(self.op.remove_all(&path))
                .map_err(parse_error),
            fs::RemoveOptions::File => self.rt.block_on(self.op.delete(&path)).map_err(parse_error),
        }
    }

    async fn rename(&self, src: String, dst: String) -> io::Result<()> {
        let from = self.parse_path(&src);
        let to = self.parse_path(&dst);
        self.rt
            .block_on(self.op.rename(&from, &to))
            .map_err(parse_error)
    }
}
