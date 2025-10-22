use std::{borrow::Cow, env, fmt, io, str::FromStr};

use opendal::{Buffer, Operator, options::WriteOptions};
use wasm_direct_async_runtime::dma::DMAKind;
use wasm_direct_fs_sdk::{
    EntryOptions, Error, FileEntry, Metadata, RemoveOptions,
    file::{DynFile, BuiltinFileMode},
};

const ENV_PREFIX: &str = "OPENDAL_";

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
    const fn as_str(&self) -> &str {
        match self {
            Self::Fs => "fs",
            Self::S3 => "s3",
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
            env = "FS_LOCAL_ROOT",
            value_name = "PATH",
            default_value_t = OpenDALKind::default(),
        )
    )]
    opendal_kind: OpenDALKind,
}

impl ::wasm_direct_fs_sdk::FilesystemBuilder for Builder {
    type Target = Filesystem;

    async fn build(self) -> io::Result<Self::Target> {
        let Self { opendal_kind: kind } = self;

        fn build_with<B>() -> io::Result<Operator>
        where
            B: ::opendal::Builder,
        {
            let iter = env::vars()
                .filter(|(k, _)| k.starts_with(ENV_PREFIX))
                .map(|(mut k, v)| (k.split_off(ENV_PREFIX.len()), v));

            Operator::from_iter::<B>(iter)
                .map(|builder| builder.finish())
                .map_err(|error| {
                    let kind = io::ErrorKind::InvalidInput;
                    io::Error::new(kind, error)
                })
        }

        Ok(Filesystem {
            op: match kind {
                OpenDALKind::Fs => build_with::<::opendal::services::Fs>()?,
                OpenDALKind::S3 => build_with::<::opendal::services::S3>()?,
            },
        })
    }

    #[inline]
    fn dma(&self) -> DMAKind {
        DMAKind::Tokio
    }
}

#[derive(Debug)]
pub struct Filesystem {
    op: Operator,
}

impl Filesystem {
    fn parse_path<'a>(&self, s: impl Into<Cow<'a, str>>) -> Cow<'a, str> {
        s.into()
    }
}

impl ::wasm_direct_fs_sdk::Filesystem for Filesystem {
    async fn create(&self, key: String, _mkdir: bool) -> Result<DynFile, Error> {
        let path = self.parse_path(&key);

        let buf = Buffer::new();
        let options = WriteOptions {
            append: false,
            ..Default::default()
        };
        let metadata = self
            .op
            .write_options(&path, buf, options)
            .await
            .map_err(io::Error::other)?;

        let mode = BuiltinFileMode::bidirect();
        Ok(DynFile::from_key(key, mode))
    }

    async fn entry(&self, key: String, options: EntryOptions) -> Result<FileEntry, Error> {
        todo!()
    }

    async fn exists(&self, key: String) -> Result<(), Error> {
        todo!()
    }

    async fn get(&self, key: String) -> Result<DynFile, Error> {
        todo!()
    }

    async fn metadata(&self, key: String) -> Result<Metadata, Error> {
        todo!()
    }

    async fn mkdir(&self, key: String, recursive: bool) -> Result<(), Error> {
        todo!()
    }

    async fn remove(&self, key: String, options: RemoveOptions) -> Result<(), Error> {
        todo!()
    }

    async fn rename(&self, src: String, dst: String) -> Result<(), Error> {
        todo!()
    }
}
