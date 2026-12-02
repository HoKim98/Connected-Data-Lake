//! The log owner of the controller: one plain log file per controller life.

mod consts;

use alloc::{format, string::String, vec::Vec};

use wasm_direct_core::{
    builtins::{self, pipe},
    fs::{DIR_MODE, File, FileOptions, FileType},
    futures::{TryStreamExt, future::join},
    path::Path,
    pipe::{TypedRx, TypedTx},
    primitive::{U64Primitive, UnsignedPrimitive},
    result::Result,
};

use self::consts::{LIMIT, QUEUE, SUFFIX};

// 교시: "로그 파일은 실행 시 1개가 자동 생성되며, 생애주기와 함께해야 하며,
// plain 으로 저장해야 하고, 용량이 MiB 로 가는 일이 없어야 하며, 오류 등 중요
// 진단 정보만 포함해야 한다." and "로그 파일은 최대 5개까지 존재할 수 있으며,
// 즉 오래된 6번째 컨트롤러 로그는 삭제한다." and "동기화나 lock 이 필요한 모든
// 작업은 lock 이 아니라 wasm-direct-core task spawn + pipe2 로 ... 해당
// 작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기하는 식으로 작업
// 큐를 구성해 처리해야 한다."
/// The log owner of the controller: it holds the one plain log file of this
/// controller life, waits on the eDMA recv of its pipe for the error and
/// diagnostic lines the subsystem owners hand it, and appends each line
/// after its wall clock instant while the file stays within 64 KiB. The log
/// ends with its file when every sending end of its pipe closes.
pub struct Log {
    file: File,
    offset: u64,
    rx: TypedRx<String>,
}

impl Log {
    /// Opens the log of this controller life in the directory `directory`,
    /// creating the directory when absent: the oldest log files leave so that
    /// `files` log files stand with the new one, and the new one takes the
    /// name of the start millisecond. Answers the log owner and the sending
    /// end of its pipe.
    pub async fn open(
        directory: &Path,
        files: usize,
    ) -> Result<(Self, TypedTx<String>)> {
        let recursive = true;
        builtins::fs::mkdir(directory, DIR_MODE, recursive).await?;
        let directory = directory.to_path_buf();
        let entries = builtins::fs_stream::listdir(&directory).await?;
        let entries: Vec<_> = entries.try_collect().await?;
        let mut logs: Vec<(i64, &str)> = entries
            .iter()
            .filter(|entry| matches!(entry.ty(), FileType::File))
            .filter_map(|entry| entry.name().ok()?.to_str().ok())
            .filter_map(|name| {
                Some((name.strip_suffix(SUFFIX)?.parse().ok()?, name))
            })
            .collect();
        logs.sort_unstable();
        let older = logs.len().saturating_sub(files.saturating_sub(1));
        for &(_, name) in &logs[..older] {
            builtins::fs::unlink(&directory.join(name)).await?;
        }
        let start = builtins::clock::wall_clock_now().await?.as_millisecond();
        let path = directory.join(&format!("{start}{SUFFIX}"));
        let options = FileOptions::default().create().truncate().write_only();
        let file = File::open(&path, options).await?;
        let queue = pipe::pipe2(QUEUE).await?;
        let log = Self {
            file,
            offset: 0,
            rx: queue.rx,
        };
        Ok((log, queue.tx))
    }

    /// Waits on the eDMA recv of the pipe and appends each line until every
    /// sending end closes, then closes its receiving end and the log file,
    /// each through one eDMA work, on every path.
    pub async fn run(mut self) -> Result<()> {
        let appended = async {
            while let Ok(line) = self.rx.next().await {
                self.append(line).await?;
            }
            Result::Ok(())
        };
        let appended = appended.await;
        // The pipe and the file close independently, so their eDMA works run
        // at once rather than one after another.
        let (rx, file) = join(self.rx.close(), self.file.close()).await;
        appended.and(rx).and(file)
    }

    /// Appends `line` after its wall clock instant through one eDMA write
    /// when the file stays within 64 KiB with it.
    async fn append(&mut self, line: String) -> Result<()> {
        let now = builtins::clock::wall_clock_now().await?;
        let entry = format!("{now} {line}\n");
        let end = self.offset.saturating_add(entry.len().to_u64());
        if end <= LIMIT {
            let offset = self.offset.to_signed();
            self.file.write_to(offset, entry.into_bytes()).await?;
            self.offset = end;
        }
        Ok(())
    }
}

#[cfg(test)]
mod cases {
    use alloc::{format, string::String, vec::Vec};

    use wasm_direct_core::{
        RuntimeBuilder, builtins,
        default::TryDefault,
        fs::{self, DIR_MODE, File, FileType},
        futures::{TryStreamExt, future::join},
        path::PathBuf,
    };

    use super::{
        Log,
        consts::{LIMIT, SUFFIX},
    };

    /// The names of the log files in `directory`, in byte order.
    async fn logs(directory: &PathBuf) -> Vec<String> {
        let entries = builtins::fs_stream::listdir(directory).await.unwrap();
        let entries: Vec<_> = entries.try_collect().await.unwrap();
        let mut names: Vec<String> = entries
            .iter()
            .filter(|entry| matches!(entry.ty(), FileType::File))
            .map(|entry| String::from(entry.name().unwrap().to_str().unwrap()))
            .filter(|name| name.ends_with(SUFFIX))
            .collect();
        names.sort_unstable();
        names
    }

    /// The first start makes the log directory and its log file, each start
    /// leaves the newest log files up to the count of the settings with its
    /// own among them, each line lands after its instant, a line beyond
    /// 64 KiB stays out, and the log ends once every sender closes.
    #[test]
    fn logs_of_starts() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        let directory = PathBuf::try_from(".logs").unwrap();
        runtime.block_on(async {
            let (log, tx) = Log::open(&directory, 5).await.unwrap();
            let first = logs(&directory).await;
            assert_eq!(first.len(), 1);
            let (ran, sent) = join(log.run(), async move {
                tx.send("first".into()).await.unwrap();
                tx.send("second".into()).await.unwrap();
                tx.close().await
            })
            .await;
            ran.unwrap();
            sent.unwrap();
            let path = directory.join(&first[0]);
            let text = fs::read_to_string(&path).await.unwrap();
            let lines: Vec<&str> = text.lines().collect();
            assert_eq!(lines.len(), 2);
            for (line, words) in lines.into_iter().zip(["first", "second"]) {
                let (instant, rest) = line.split_once(' ').unwrap();
                assert!(instant.ends_with('Z'));
                assert_eq!(rest, words);
            }
            builtins::fs::unlink(&directory.join(&first[0]))
                .await
                .unwrap();

            for start in ["001", "2", "3", "4", "5", "6"] {
                let name = format!("{start}{SUFFIX}");
                let file = File::create(&directory.join(&name), false).await;
                file.unwrap().close().await.unwrap();
            }
            let notes = directory.join("notes.txt");
            File::create(&notes, false)
                .await
                .unwrap()
                .close()
                .await
                .unwrap();
            let folder = directory.join(&format!("7{SUFFIX}"));
            builtins::fs::mkdir(&folder, DIR_MODE, false).await.unwrap();
            let (log, tx) = Log::open(&directory, 5).await.unwrap();
            let names = logs(&directory).await;
            assert_eq!(names.len(), 5);
            // The start millisecond of this start sorts ahead of `3.log`.
            assert_eq!(names[1..], ["3.log", "4.log", "5.log", "6.log"]);
            let own = names[0].clone();
            let wide = "a".repeat(1_024);
            let (ran, sent) = join(log.run(), async move {
                for _ in 0..80 {
                    tx.send(wide.clone()).await.unwrap();
                }
                tx.close().await
            })
            .await;
            ran.unwrap();
            sent.unwrap();
            let size = fs::read(&directory.join(&own)).await.unwrap().len();
            let size = u64::try_from(size).unwrap();
            assert!(size <= LIMIT && size > LIMIT - 1_100);

            let (log, tx) = Log::open(&directory, 0).await.unwrap();
            assert_eq!(logs(&directory).await.len(), 1);
            let (ran, sent) = join(log.run(), tx.close()).await;
            ran.unwrap();
            sent.unwrap();
            assert!(Log::open(&notes, 5).await.is_err());

            for name in logs(&directory).await {
                builtins::fs::unlink(&directory.join(&name)).await.unwrap();
            }
            builtins::fs::unlink(&notes).await.unwrap();
            builtins::fs::rmdir(&folder).await.unwrap();
            builtins::fs::rmdir(&directory).await.unwrap();
        })
    }
}
