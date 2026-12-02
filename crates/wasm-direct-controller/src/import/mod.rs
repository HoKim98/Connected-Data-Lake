//! The one-shot import of a file into a file store of wasm-direct-fs.

mod consts;

use alloc::string::String;

use wasm_direct_core::{
    clap::{Arg, ArgMatches, Command},
    fs,
    path::PathBuf,
    result::Result,
};
use wasm_direct_fs::writer::Writer;

use self::consts::{
    ID, NAME_ENV, NAME_ID, ROOT_ENV, ROOT_ID, SOURCE_ENV, SOURCE_ID,
};

// 교시: "HTTP 307 로 https://get.mobilex.kr/downloads/blobs/<sha256sum>.blob
// 를 실제로 다운로드하게 하고, 사용자 입장에서의 파일명은
// wasm-direct-installer-windows-11-x86_64.winget 처럼 downloads/ 뒤의 파일명을
// 그대로 사용하게 한다. deb 등 나머지 OS 패키지도 동일하게 한다." and "Web 배포
// 시 static 및 public 에 해당하는 리소스는 별도의 빈 SCRATCH 컨테이너 이미지에
// 단순 ADD/COPY 로 모두 담아 Pod 에서 image volume 형태로 마운트해 서빙해야
// 한다." and "모든 환경변수와 CLI 인자는 Clap 을 통해서 받아야만 한다."
/// The one-shot import of the controller: the command `store-import` writes
/// the file `--source` as the file `--name` of the file store at the root
/// directory `--root`, through one eDMA read of the source and one
/// `Writer::write` of wasm-direct-fs. The release store of the downloads
/// takes this form: the object key of each row is the SHA-256 of its
/// contents, the key `/downloads/blobs/<key>.blob` names.
pub struct Import {
    name: String,
    root: String,
    source: PathBuf,
}

impl Import {
    /// Adds the command `store-import` with its three arguments, each also
    /// taken from its environment value, to the Clap command.
    pub fn switch(command: Command) -> Command {
        let arg = |id, env| Arg::new(id).long(id).env(env).required(true);
        let import = Command::new(ID)
            .arg(arg(NAME_ID, NAME_ENV))
            .arg(arg(ROOT_ID, ROOT_ENV))
            .arg(arg(SOURCE_ID, SOURCE_ENV));
        command.subcommand(import)
    }

    /// Takes the import out of `switches` when the command stands there,
    /// else answers `None`.
    pub fn open(switches: &ArgMatches) -> Result<Option<Self>> {
        let Some(matches) = switches.subcommand_matches(ID) else {
            return Ok(None);
        };
        Self::from_args(|id| {
            matches.get_one::<String>(id).cloned().unwrap_or_default()
        })
        .map(Some)
    }

    /// Moves the import arguments out of the selected subcommand.
    pub(crate) fn take(switches: &mut ArgMatches) -> Result<Option<Self>> {
        if switches.subcommand_name() != Some(ID) {
            return Ok(None);
        }
        switches
            .remove_subcommand()
            .map(|(_, mut matches)| {
                Self::from_args(|id| {
                    matches.remove_one::<String>(id).unwrap_or_default()
                })
            })
            .transpose()
    }

    fn from_args(mut take: impl FnMut(&str) -> String) -> Result<Self> {
        Ok(Self {
            name: take(NAME_ID),
            root: take(ROOT_ID),
            source: PathBuf::try_from(take(SOURCE_ID))?,
        })
    }

    /// Writes the contents of the source as the file of the name, and
    /// answers the fault of the read or of the write.
    pub async fn run(self) -> Result<()> {
        let contents = fs::read(&self.source).await?;
        Writer::new(&self.root).write(&self.name, &contents).await?;
        Ok(())
    }
}

#[cfg(test)]
mod cases {
    use alloc::{format, string::String};

    use wasm_direct_core::{
        RuntimeBuilder, builtins::fs, clap::Command, default::TryDefault,
        error::ErrorKind, fs::File, path::PathBuf,
    };
    use wasm_direct_fs::{
        deleter::Deleter, filesystem::Filesystem, name::Name, row_path::RowPath,
    };

    use super::{Import, consts::ID};

    /// The name of the controller binary.
    const NAME: &str = "wasm-direct-controller";

    /// The root directory of the store of the case.
    const ROOT: &str = ".imports";

    /// The file the case imports.
    const SOURCE: &str = ".imports-source";

    /// The command takes its three arguments, a command short of one ends
    /// the parse, and a controller without the command answers `None`; the
    /// import writes the bytes of its source as the file of its name, a
    /// source that stands nowhere answers `NotFound` with zero files
    /// written, and a name out of the form of the store answers an error.
    #[test]
    fn imported_files() {
        let command = || Import::switch(Command::new(NAME));
        let parse = |name, source| {
            let given = [NAME, ID, "--root", ROOT, "--source", source];
            let given = given.into_iter().chain(["--name", name]);
            let matches = command().try_get_matches_from(given).unwrap();
            Import::open(&matches).unwrap().unwrap()
        };
        let short = [NAME, ID, "--root", ROOT, "--source", SOURCE];
        assert!(command().try_get_matches_from(short).is_err());
        let matches = command().try_get_matches_from([NAME]).unwrap();
        assert!(Import::open(&matches).unwrap().is_none());
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        let contents: &[u8] = b"Data Pond";
        runtime.block_on(async {
            let source = PathBuf::try_from(String::from(SOURCE)).unwrap();
            let file = File::create(&source, false).await.unwrap();
            file.write_all(contents).await.unwrap();
            file.close().await.unwrap();
            parse("downloads/a.deb", SOURCE).run().await.unwrap();
            let store = Filesystem::new(ROOT);
            let read = store.read("downloads/a.deb").await.unwrap();
            assert_eq!(read, contents);
            let absent = parse("downloads/b.deb", ".imports-absent");
            let error = absent.run().await.unwrap_err();
            assert_eq!(*error.kind(), ErrorKind::NotFound);
            let error = store.read("downloads/b.deb").await.unwrap_err();
            assert_eq!(*error.kind(), ErrorKind::NotFound);
            let error = parse("/a.deb", SOURCE).run().await.unwrap_err();
            assert_eq!(*error.kind(), ErrorKind::InvalidInput);
            fs::unlink(&source).await.unwrap();
            Deleter::new(ROOT).delete("downloads").await.unwrap();
            let name = Name::new("downloads").unwrap();
            let table = RowPath::new(ROOT, &name).unwrap();
            let bucket = PathBuf::try_from(String::from(&*table)).unwrap();
            let bucket = PathBuf::try_from(bucket.parent().unwrap());
            fs::rmdir(&bucket.unwrap()).await.unwrap();
            for directory in ["/table", ""] {
                let directory = format!("{ROOT}{directory}");
                let directory = PathBuf::try_from(directory).unwrap();
                fs::rmdir(&directory).await.unwrap();
            }
        });
    }
}
