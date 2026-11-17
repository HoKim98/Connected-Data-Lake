//! The controller side of the file command set over WebSocket: each command of
//! a mount answered through the eDMA file works of wasm-direct-core.

mod consts;

use alloc::vec::Vec;
use core::str;

use wasm_direct_core::{
    builtins,
    error::bail,
    fd::AsRawFd,
    fs::{DIR_MODE, File, FileOptions},
    futures::TryStreamExt,
    path::PathBuf,
    primitive::UnsignedPrimitive,
    result::Result,
};

use crate::{command::Command, completion::Completion, record::Record};

use self::consts::{DOTS, NAME, PARENTS, VALUE};

// 교시: "마운트 드라이버는 NVMe-over-WebSocket, FS-over-WebSocket 만 허용하고,
// 예외는 없다." and "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만
// 가능하고, 예외는 없다." and "NVMe-over-WebSocket 과 FS-over-WebSocket 은
// 로컬에서의 벤치마킹 시 각각 H/W 성능과 드라이버 성능을 거의 동일하게 최대한
// 낼 수 있어야 하며, 여기서 성능이란 대역폭과 지연시간을 의미한다."
/// The controller side of a mount: it answers each command a mount driver
/// submits with its completion, the way an NVMe controller answers the
/// entries of its submission queue, each through the eDMA file works of
/// wasm-direct-core. A read appends the bytes of the file straight after the
/// entry of its completion, so its bytes take one read and zero copies here.
/// It holds no task, timer or poll: the side that serves the mount awaits
/// each message on its eDMA socket recv, so a mount at rest spends zero CPU.
pub struct Controller;

impl Controller {
    /// Answers the command of `message`, appending its completion to
    /// `completion`: the completion of the command with its data, or the
    /// fault of the kind of the error of its work. Every path the work
    /// names, the path of the command, the target of a rename and each
    /// entry of a listing, goes through `reach` first, so the side that
    /// serves the mount places each path where its work runs, and a fault
    /// of `reach` answers as a fault of the work. A message out of form
    /// answers its error and appends nothing, so the side that serves the
    /// mount ends its connection.
    pub async fn answer<R>(
        message: &[u8],
        completion: &mut Vec<u8>,
        reach: &R,
    ) -> Result<()>
    where
        R: AsyncFn(PathBuf) -> Result<PathBuf>,
    {
        let command = Command::decode(message)?;
        let start = completion.len();
        Completion::new(command.cid(), VALUE, &[]).encode(completion);
        if let Err(error) = Self::work(&command, completion, reach).await {
            completion.truncate(start);
            Completion::fault(command.cid(), *error.kind()).encode(completion);
        }
        Ok(())
    }

    /// Runs the work of `command` through the eDMA works of wasm-direct-core
    /// on each path as `reach` answers it, appending its answer to `data`.
    /// `RESIZE` sets the size through the os item of its platform, since
    /// wasm-direct-core holds no work that sets the size of a file.
    async fn work<R>(
        command: &Command<'_>,
        data: &mut Vec<u8>,
        reach: &R,
    ) -> Result<()>
    where
        R: AsyncFn(PathBuf) -> Result<PathBuf>,
    {
        let path = reach(PathBuf::try_from(command.path())?).await?;
        let offset = command.offset().to_signed();
        match command.opcode() {
            Command::CREATE => {
                File::create(&path, PARENTS).await?.close().await
            }
            Command::DIRECTORY => {
                builtins::fs::mkdir(&path, DIR_MODE, PARENTS).await
            }
            Command::FLUSH => {
                let options = FileOptions::default().write_only();
                let file = File::open(&path, options).await?;
                let flushed = file.flush().await;
                file.close().await?;
                flushed
            }
            Command::LIST => Self::list(&path, data, reach).await,
            Command::READ => {
                let options = FileOptions::default().read_only();
                let file = File::open(&path, options).await?;
                let count = u64::from(command.length());
                let read = file.read_buf(data, offset, count).await;
                file.close().await?;
                read.map(drop)
            }
            Command::REMOVE => {
                if builtins::fs::statx(&path).await?.is_dir() {
                    builtins::fs::rmdir(&path).await
                } else {
                    builtins::fs::unlink(&path).await
                }
            }
            Command::RENAME => {
                let Ok(target) = str::from_utf8(command.data()) else {
                    bail!(InvalidData, "target path outside UTF-8");
                };
                let target = reach(PathBuf::try_from(target)?).await?;
                builtins::fs::rename(&path, &target).await
            }
            Command::RESIZE => {
                let options = FileOptions::default().write_only();
                let file = File::open(&path, options).await?;
                let resized = Self::resize(&file, offset);
                file.close().await?;
                resized
            }
            Command::STAT => {
                let metadata = builtins::fs::statx(&path).await?;
                Record::new(metadata, NAME)?.encode(data);
                Ok(())
            }
            Command::WRITE => {
                let options = FileOptions::default().write_only();
                let file = File::open(&path, options).await?;
                let written = file.write_to(offset, command.data()).await;
                file.close().await?;
                written.map(drop)
            }
            opcode => bail!(InvalidData, "command {opcode:?} outside the set"),
        }
    }

    /// Appends one record to `data` for each entry of the directory `path`
    /// without its own two dots, each with the metadata of its own entry as
    /// `reach` places it, the link itself for a link.
    async fn list<R>(path: &PathBuf, data: &mut Vec<u8>, reach: &R) -> Result<()>
    where
        R: AsyncFn(PathBuf) -> Result<PathBuf>,
    {
        let entries = builtins::fs_stream::listdir(path).await?;
        let entries: Vec<_> = entries.try_collect().await?;
        for entry in &entries {
            let name = entry.name().unwrap_or_default().to_string_lossy();
            if DOTS.contains(&&*name) {
                continue;
            }
            let entry = reach(path.join(&name)).await?;
            let metadata = builtins::fs::statx(&entry).await?;
            Record::new(metadata, &name)?.encode(data);
        }
        Ok(())
    }
}

// 교시: "당연히 브라우저에서 '마운트'를 누르고 읽기/쓰기가 잘 작동되는지
// 검증해야 하며" and "반드시 사용해야만 하는 OS-의존성 외부 함수들, extern
// import 등은 모두 그 "반드시" 사용해야 하는 근거를, 특히 wasm-direct-core
// 로는 절대 불가능하거나 비용이 비싼 (성능을 해치는) 경우임을 명확히 입증한
// 다음 src/os/<platform>.rs 에서 근거 주석과 함께 정의되어야 한다."
cfg_select! {
    unix => {
        cfg_select! {
            target_os = "linux" => {
                use crate::os::linux::ftruncate;
            }
            target_os = "macos" => {
                use crate::os::macos::ftruncate;
            }
        }

        impl Controller {
            /// Sets the size of `file` to `size` bytes through ftruncate(2):
            /// the bytes past it leave and a larger size reads as zeros.
            fn resize(file: &File, size: i64) -> Result<()> {
                // SAFETY: `file` holds its descriptor open past the call.
                let resized = unsafe { ftruncate(file.as_raw_fd(), size) };
                if resized != 0 {
                    bail!(InvalidInput, "size {size}, status {resized}");
                }
                Ok(())
            }
        }
    }
    windows => {
        use core::ptr;

        use wasm_direct_core::primitive::ShortPrimitive;

        use crate::os::windows::SetFileInformationByHandle;

        use self::consts::{END_OF_FILE, END_OF_FILE_BYTES};

        impl Controller {
            /// Sets the end of `file` at `size` bytes through
            /// SetFileInformationByHandle: the bytes past it leave and a
            /// larger size reads as zeros.
            fn resize(file: &File, size: i64) -> Result<()> {
                let handle = file.as_raw_fd().cast_unsigned().to_usize();
                // SAFETY: `file` holds its handle open past the call, and
                // `size` is the one field of a `FILE_END_OF_FILE_INFO`.
                let resized = unsafe {
                    SetFileInformationByHandle(
                        ptr::without_provenance_mut(handle),
                        END_OF_FILE,
                        (&raw const size).cast(),
                        END_OF_FILE_BYTES,
                    )
                };
                if resized == 0 {
                    bail!(InvalidInput, "size {size}, status {resized}");
                }
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod cases {
    use alloc::vec::Vec;

    use wasm_direct_core::{
        RuntimeBuilder,
        default::TryDefault,
        error::{ErrorKind, bail},
        path::PathBuf,
        result::Result,
        sys::device::nvme::squeue::NvmeCommandOpcode,
    };

    use crate::{command::Command, completion::Completion, record::Record};

    use super::Controller;

    /// Answers one command of `opcode` over `path`, each of its paths
    /// through `reach`, and answers its completion message.
    async fn ask<R>(
        reach: &R,
        opcode: NvmeCommandOpcode,
        path: &str,
        offset: u64,
        length: u32,
        data: &[u8],
    ) -> Vec<u8>
    where
        R: AsyncFn(PathBuf) -> Result<PathBuf>,
    {
        let mut message = Vec::new();
        Command::new(opcode, 7, path, offset, length, data)
            .unwrap()
            .encode(&mut message);
        let mut completion = Vec::new();
        Controller::answer(&message, &mut completion, reach).await.unwrap();
        completion
    }

    /// Each command of a mount runs on a directory of the working directory
    /// of the case: the directory and a file come to be, a write lands at
    /// its offsets, a read answers the bytes from its offset up to its
    /// length and short at the end of the file, a stat and a listing answer
    /// the size, a resize cuts the file and then extends it with zeros, a
    /// size past `i64::MAX` answers the fault `InvalidInput`, a rename moves
    /// the file, a flush stands, and a remove ends
    /// the file and the directory; a reach that places the file at the
    /// directory gives its stat and its listed entry the metadata of the
    /// directory, and a fault of the reach answers its kind; a command on
    /// an absent path answers the fault `NotFound` with zero data, and a
    /// message out of form answers `InvalidData` and appends nothing.
    #[test]
    fn commands_of_a_mount() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let same = async |path| Ok(path);
            let placed = async |path: PathBuf| {
                let at: &str = &path;
                match at {
                    ".mount/b.bin" => PathBuf::try_from(".mount"),
                    _ => Ok(path),
                }
            };
            let lost = async |_| -> Result<PathBuf> {
                bail!(NotFound, "a path without its place")
            };
            let ok = |message: &Vec<u8>| {
                let completion = Completion::decode(message).unwrap();
                assert_eq!(completion.cid(), 7);
                completion.status().unwrap();
                Vec::from(completion.data())
            };
            let (directory, file) = (".mount", ".mount/a.bin");
            let renamed = ".mount/b.bin";
            ok(&ask(&same, Command::DIRECTORY, directory, 0, 0, &[]).await);
            ok(&ask(&same, Command::CREATE, file, 0, 0, &[]).await);
            ok(&ask(&same, Command::WRITE, file, 0, 0, b"hello").await);
            ok(&ask(&same, Command::WRITE, file, 5, 0, b" mount").await);
            let read = ask(&same, Command::READ, file, 6, 3, &[]).await;
            assert_eq!(ok(&read), b"mou");
            let read = ask(&same, Command::READ, file, 6, 64, &[]).await;
            assert_eq!(ok(&read), b"mount");
            let stat = ok(&ask(&same, Command::STAT, file, 0, 0, &[]).await);
            let (record, rest) = Record::decode(&stat).unwrap();
            assert_eq!((record.metadata().size, record.name()), (11, ""));
            assert!(record.metadata().is_file() && rest.is_empty());
            ok(&ask(&same, Command::RESIZE, file, 5, 0, &[]).await);
            let read = ask(&same, Command::READ, file, 0, 64, &[]).await;
            assert_eq!(ok(&read), b"hello");
            ok(&ask(&same, Command::RESIZE, file, 8, 0, &[]).await);
            let read = ask(&same, Command::READ, file, 0, 64, &[]).await;
            assert_eq!(ok(&read), b"hello\0\0\0");
            let huge = ask(&same, Command::RESIZE, file, u64::MAX, 0, &[]).await;
            let fault =
                Completion::decode(&huge).unwrap().status().unwrap_err();
            assert_eq!(*fault.kind(), ErrorKind::InvalidInput);
            ok(&ask(&same, Command::RENAME, file, 0, 0, renamed.as_bytes()).await);
            ok(&ask(&same, Command::FLUSH, renamed, 0, 0, &[]).await);
            let listing = ok(&ask(&same, Command::LIST, directory, 0, 0, &[]).await);
            let (record, rest) = Record::decode(&listing).unwrap();
            assert_eq!((record.metadata().size, record.name()), (8, "b.bin"));
            assert!(rest.is_empty());
            let stat = ask(&placed, Command::STAT, renamed, 0, 0, &[]).await;
            let (record, _) = Record::decode(&ok(&stat)).unwrap();
            assert!(record.metadata().is_dir());
            let listing = ask(&placed, Command::LIST, directory, 0, 0, &[]);
            let listing = ok(&listing.await);
            let (record, _) = Record::decode(&listing).unwrap();
            assert!(record.metadata().is_dir() && record.name() == "b.bin");
            let lost = ask(&lost, Command::STAT, renamed, 0, 0, &[]).await;
            let fault = Completion::decode(&lost).unwrap().status();
            assert_eq!(*fault.unwrap_err().kind(), ErrorKind::NotFound);
            ok(&ask(&same, Command::REMOVE, renamed, 0, 0, &[]).await);
            ok(&ask(&same, Command::REMOVE, directory, 0, 0, &[]).await);

            let absent = ask(&same, Command::READ, file, 0, 4, &[]).await;
            let completion = Completion::decode(&absent).unwrap();
            let fault = completion.status().unwrap_err();
            assert_eq!(*fault.kind(), ErrorKind::NotFound);
            assert!(completion.data().is_empty());
            let mut completion = Vec::new();
            let fault =
                Controller::answer(&[0; 63], &mut completion, &same).await;
            assert_eq!(*fault.unwrap_err().kind(), ErrorKind::InvalidData);
            assert!(completion.is_empty());
        })
    }
}
