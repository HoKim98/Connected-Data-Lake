use std::{
    borrow::Cow,
    collections::VecDeque,
    fmt, io,
    path::{Path, PathBuf},
};

use wasm_direct_async_runtime::{
    buf::BufDyn,
    fd::{self, IntoAnyFd},
    fs, ops,
};
use wasm_direct_plugin_sdk::{
    broker::{BrokerProperties, Channel, ConnectOptions, models::UniqueAddr},
    fs::{
        DynFile, EntryOptions, FileEntry, FileKind, FileMode, Metadata, RemoveOptions,
        convert_metadata,
    },
    utils::file::is_dir,
};

fn parse_path(root: &Path, uaddr: &UniqueAddr) -> PathBuf {
    let mut path = match uaddr.name() {
        Some(name) => root.join(name),
        None => root.into(),
    };
    path.set_extension(uaddr.format());
    path
}

#[derive(Debug)]
pub struct File<B> {
    buf: B,
    buf_pos: u64,
    direct: bool,
    fd: Option<fd::AnyFd>,
    kind: FileKind<()>,
    metadata: Option<fs::FileMetadata>,
    mode: FileMode,
    offset: u64,
    permanent: bool,
}

impl<B> ::wasm_direct_plugin_sdk::fs::FileState for File<B>
where
    B: fmt::Debug + Default + BufDyn + ops::BufOp + Send + Sync,
{
    type External = ();

    #[inline]
    fn direct(&self) -> bool {
        self.direct
    }

    #[inline]
    fn fd(&self) -> Option<fd::AnyFd> {
        self.fd
    }

    #[inline]
    fn len_opt(&self) -> Option<u64> {
        self.metadata.as_ref().map(|metadata| metadata.size)
    }

    #[inline]
    fn kind(&self) -> &FileKind<Self::External> {
        &self.kind
    }

    fn metadata(&self) -> Option<Cow<'_, Metadata>> {
        match self.kind() {
            FileKind::File { key } => {
                let metadata = self.metadata.as_ref()?;
                Some(Cow::Owned(convert_metadata(key.clone(), metadata)))
            }
            FileKind::Buffer
            | FileKind::External { data: () }
            | FileKind::Pipe
            | FileKind::Socket => None,
        }
    }

    #[inline]
    fn mode(&self) -> &FileMode {
        &self.mode
    }

    #[inline]
    fn offset(&self) -> u64 {
        self.offset
    }

    #[inline]
    fn set_len_unchecked(&mut self, len: u64) {
        self.metadata.get_or_insert(fs::FileMetadata::PIPE).size = len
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
    #[inline]
    fn buf_mut_raw(&mut self) -> &mut B {
        &mut self.buf
    }

    #[inline]
    fn buf_pos(&self) -> u64 {
        self.buf_pos
    }

    #[inline]
    fn buf_raw(&self) -> &B {
        &self.buf
    }

    #[inline]
    fn set_buf_pos_unchecked(&mut self, pos: u64) {
        self.buf_pos = pos
    }
}

impl<B> ::wasm_direct_plugin_sdk::fs::File<B> for File<B>
where
    B: fmt::Debug + Default + BufDyn + ops::BufOp + Send + Sync,
{
    fn from_bytes(bytes: B, mode: FileMode) -> Self {
        Self {
            buf: bytes,
            direct: false,
            fd: None,
            kind: FileKind::Buffer,
            metadata: None,
            mode,
            offset: 0,
            permanent: false,
            buf_pos: 0,
        }
    }

    #[inline]
    fn from_file<T>(data: fs::File<T>, key: String, direct: bool, mode: FileMode) -> Self
    where
        B: Default,
        T: fd::IntoAnyFd,
    {
        let permanent = !data.fd.is_owned();
        let data = data.forget();

        Self {
            buf: Default::default(),
            buf_pos: 0,
            direct,
            fd: Some(data.fd),
            kind: FileKind::File { key },
            metadata: Some(data.metadata),
            mode,
            offset: 0,
            permanent,
        }
    }

    fn from_pipe_persistent(fd: fd::AnyFd, mode: FileMode) -> Self
    where
        B: Default,
    {
        Self {
            buf: Default::default(),
            buf_pos: 0,
            direct: false,
            fd: Some(fd),
            kind: FileKind::Pipe,
            metadata: None,
            mode,
            offset: 0,
            permanent: true,
        }
    }

    fn from_pipe_socket(fd: fd::AnyFd, mode: FileMode) -> Self
    where
        B: Default,
    {
        Self {
            buf: Default::default(),
            buf_pos: 0,
            direct: false,
            fd: Some(fd),
            kind: FileKind::Socket,
            metadata: None,
            mode,
            offset: 0,
            permanent: true, // Do not close the fd
        }
    }
}

impl<B> Drop for File<B> {
    fn drop(&mut self) {
        if !self.permanent
            && let Some(fd) = self.fd.take()
        {
            // Cleanup
            self.kind = FileKind::Buffer;
            ops::spawn_local_anonymous(async move {
                if let Err(error) = ops::close(fd).await {
                    #[cfg(feature = "tracing")]
                    ::tracing::warn!("Failed to close a file: {error}");
                    let _ = error;
                }
            })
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
            long = "fs-local-root",
            env = "FS_LOCAL_ROOT",
            value_name = "PATH",
            default_value = "./root",
        )
    )]
    fs_local_root: PathBuf,
}

impl ::wasm_direct_plugin_sdk::builder::Builder for Builder {
    type Target = Plugin;

    async fn build(self) -> io::Result<Self::Target> {
        let Self {
            fs_local_root: root,
        } = self;
        Ok(Plugin {
            prefix: root.to_string_lossy().len(),
            root,
        })
    }
}

#[derive(Debug)]
pub struct Plugin {
    prefix: usize,
    root: PathBuf,
}

impl Plugin {
    fn parse_path(&self, s: &str) -> PathBuf {
        let path = self.root.join(s.trim_start_matches('/'));

        #[cfg(debug_assertions)]
        if !path.starts_with(&self.root) {
            panic!("Cannot take absolute path");
        }
        path
    }
}

impl ::wasm_direct_plugin_sdk::broker::Broker for Plugin {
    type Properties<'a> = BrokerProperties<'a>;

    async fn connect(&self, uaddr: UniqueAddr, options: &ConnectOptions) -> io::Result<Channel> {
        debug_assert_eq!(uaddr.protocol(), "kafka", "Invalid protocol");
        let Self { prefix: _, root } = self;
        let ConnectOptions { src, sink } = *options;

        let options = match (src, sink) {
            (false, false) => return Ok(Channel::builder(uaddr).build()),
            (false, true) => fs::FileOptions::default().create().write_only(),
            (true, false) => fs::FileOptions::default().read_only(),
            (true, true) => fs::FileOptions::default().append(),
        };
        let path = parse_path(root, &uaddr);

        #[cfg(feature = "tracing")]
        ::tracing::debug!("File path: {}", path.display());

        let file = ops::open_file(&path, options).await?.into_any_fd();

        let src = if src { Some(file) } else { None };
        let sink = if sink { Some(file) } else { None };
        Ok(Channel::builder(uaddr).src(src).sink(sink).build())
    }

    #[inline]
    fn properties(&self) -> Self::Properties<'_> {
        Self::Properties {
            connect: Some(true),
            persistent: Some(true),
            protocol: Some(Cow::Borrowed("fs")),
            sink: Some(true),
            src: Some(true),
            stream: Some(false),
            // TODO: Migrate `wasm-direct-watcher-fs` into `subscribe`
            subscribe: Some(false),
            versioning: Some(false),
        }
    }
}

impl<B> ::wasm_direct_plugin_sdk::fs::Filesystem<B> for Plugin
where
    B: fmt::Debug + Default + BufDyn + ops::BufOp + Send + Sync,
{
    type File = File<B>;

    async fn create(&self, key: String, mkdir: bool) -> io::Result<DynFile<B, Self::File>> {
        let path = self.parse_path(&key);
        let options = fs::FileOptions::default().create().write_only();
        if mkdir && let Some(path) = path.parent() {
            let recursive = true;
            ops::mkdir(path, recursive).await?;
        }
        let file = ops::open_file_with_statx(&path, options).await?;
        let direct = false;
        let mode = FileMode::write_only();
        Ok(DynFile::from_file(file, key, direct, mode))
    }

    async fn entry(&self, key: String, options: EntryOptions) -> io::Result<FileEntry> {
        let EntryOptions {
            max_entries,
            prefix,
            recursive,
            sorted,
        } = options;

        let max_entries = max_entries as usize;

        // Get a file path
        let mut path = self.parse_path(&key);
        if let Some(prefix) = prefix {
            path = path.join(prefix);
        }

        // Get a file metadata
        let fs::FileMetadata { mode, mtime, size } = ops::statx(&path).await?;

        // Hide the base path
        let path_to_key = |path: &Path| -> String {
            #[cfg(debug_assertions)]
            if !path.starts_with(&self.root) {
                panic!("Cannot take absolute path");
            }

            path.to_string_lossy()[self.prefix..].into()
        };

        // Is it a directory?
        if is_dir(mode) {
            // Prepare buffers
            let mut entries = Vec::with_capacity(max_entries);
            let mut next = VecDeque::with_capacity(max_entries);
            let mut outputs = Vec::with_capacity(max_entries);

            // Fill buffers
            next.push_back(path);
            while let Some(path) = next.pop_front() {
                if entries.len() >= max_entries {
                    entries.truncate(max_entries);
                    break;
                }

                ops::read_dir(&path, &mut entries).await?;
                if sorted {
                    // TODO: Sort recursively (=> convert the alg to DFS)
                    entries.sort_by(|a, b| a.path.cmp(&b.path));
                }
                for entry in entries.drain(..) {
                    let fs::DirEntry {
                        metadata: fs::FileMetadata { mode, mtime, size },
                        path,
                    } = entry;

                    let key = path_to_key(&path);

                    if recursive && is_dir(mode) {
                        next.push_back(path);
                    }

                    outputs.push(Metadata {
                        etag: None,
                        key,
                        last_modified: mtime.timestamp_nanos_opt(),
                        mode,
                        size,
                    });
                }
            }
            Ok(FileEntry::Dir(outputs))
        } else {
            let key = path_to_key(&path);

            Ok(FileEntry::File(Metadata {
                etag: None,
                key,
                last_modified: mtime.timestamp_nanos_opt(),
                mode,
                size,
            }))
        }
    }

    async fn exists(&self, key: String) -> io::Result<()> {
        let path = self.parse_path(&key);
        ops::statx(&path).await?;
        Ok(())
    }

    async fn get(&self, key: String) -> io::Result<DynFile<B, Self::File>> {
        let path = self.parse_path(&key);
        let options = fs::FileOptions::default().read_only();
        let file = ops::open_file_with_statx(&path, options).await?;
        let direct = false;
        let mode = FileMode::read_only();
        Ok(DynFile::from_file(file, key, direct, mode))
    }

    async fn metadata(&self, key: String) -> io::Result<Metadata> {
        let path = self.parse_path(&key);
        let metadata = ops::statx(&path).await?;
        Ok(convert_metadata(key, &metadata))
    }

    async fn mkdir(&self, key: String, recursive: bool) -> io::Result<()> {
        let path = self.parse_path(&key);
        ops::mkdir(&path, recursive).await?;
        Ok(())
    }

    async fn remove(&self, key: String, options: RemoveOptions) -> io::Result<()> {
        let path = self.parse_path(&key);
        let options = match options {
            RemoveOptions::All => fs::UnlinkOptions::All,
            RemoveOptions::Directory => fs::UnlinkOptions::Directory,
            RemoveOptions::File => fs::UnlinkOptions::File,
        };
        ops::unlink(&path, options).await?;
        Ok(())
    }

    async fn rename(&self, src: String, dst: String) -> io::Result<()> {
        let src = self.parse_path(&src);
        let dst = self.parse_path(&dst);
        ops::rename(&src, &dst).await?;
        Ok(())
    }
}
