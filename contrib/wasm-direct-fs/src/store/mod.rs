//! The owner of the mutating commands of the file store of a root on
//! wasm-direct-core eDMA.

mod consts;

use alloc::{string::String, vec::Vec};
use core::future::Future;

use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    pipe::{Pipe2, TypedRx, TypedTx},
    result::Result,
};

use crate::{deleter::Deleter, renamer::Renamer, stat::Stat, writer::Writer};

use self::consts::{QUEUE, REPLY};

/// A mutating command of the file store with the reply sender of the caller.
enum Command {
    Delete {
        name: String,
        reply: TypedTx<Result<()>>,
    },
    Rename {
        destination: String,
        name: String,
        reply: TypedTx<Result<()>>,
    },
    Write {
        condition: Option<String>,
        contents: Vec<u8>,
        name: String,
        reply: TypedTx<Result<Vec<u8>>>,
    },
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라 wasm-direct-core
// task spawn + pipe2 로 io_uring 이나 NVMe 와 같이 해당 작업담당자 task 를
// 전용으로 만들어 작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해
// 처리해야 한다."
/// The command queue of the file store of a root: a single owner work runs
/// every mutating command of the root in arrival order, so each command reads
/// the standing row and publishes its rows with zero locks.
pub struct Store {
    commands: TypedTx<Command>,
}

impl Store {
    // 교시: "원칙을 위반한 인터페이스들은 모두 원칙을 준수하는 구조로
    // 재정립한다."
    /// Opens the command queue of the file store of the root directory `root`
    /// through an eDMA pipe2 and answers the store with the owner work of the
    /// queue. The caller spawns the owner work, and the owner work ends once
    /// the store ends.
    pub async fn new(
        root: &str,
    ) -> Result<(Self, impl Future<Output = Result<()>> + use<>)> {
        let Pipe2 { rx, tx } = builtins::pipe::pipe2(QUEUE).await?;
        Ok((Self { commands: tx }, own(root.into(), rx)))
    }

    /// Runs the Delete command of the file `name`.
    pub async fn delete(&self, name: &str) -> Result<()> {
        let name = name.into();
        self.submit(|reply| Command::Delete { name, reply }).await
    }

    /// Runs the Rename command of the file `name` to `destination`.
    pub async fn rename(&self, name: &str, destination: &str) -> Result<()> {
        let (destination, name) = (destination.into(), name.into());
        let command = |reply| Command::Rename {
            destination,
            name,
            reply,
        };
        self.submit(command).await
    }

    /// Runs the Write command of `contents` as the file `name` once the
    /// standing row of the name names the object key `condition`, or once the
    /// name holds zero rows for zero condition keys, and answers the row file
    /// of the file. A standing row of another key answers a busy resource.
    pub async fn write(
        &self,
        name: &str,
        contents: &[u8],
        condition: Option<&str>,
    ) -> Result<Vec<u8>> {
        let (condition, name) = (condition.map(Into::into), name.into());
        let contents = contents.into();
        let command = |reply| Command::Write {
            condition,
            contents,
            name,
            reply,
        };
        self.submit(command).await
    }

    // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
    /// Submits the command of a fresh reply pipe2 and awaits the answer of
    /// the owner work with an eDMA read of the pipe.
    async fn submit<T>(
        &self,
        command: impl FnOnce(TypedTx<Result<T>>) -> Command,
    ) -> Result<T>
    where
        T: Send + Unpin,
    {
        let Pipe2 { rx, tx } = builtins::pipe::pipe2(REPLY).await?;
        self.commands.send(command(tx)).await?;
        let answer = rx.next().await;
        rx.close().await?;
        answer?
    }
}

/// Runs each command of the queue `commands` on the file store of the root
/// directory `root` in arrival order, and answers each command on its reply
/// pipe. The owner work ends once every sender of the queue ends.
async fn own(root: String, commands: TypedRx<Command>) -> Result<()> {
    loop {
        let answered = match commands.next().await {
            Err(error) if *error.kind() == ErrorKind::ConnectionReset => {
                return commands.close().await;
            }
            command => match command? {
                Command::Delete { name, reply } => {
                    let deleter = Deleter::new(&root);
                    answer(reply, deleter.delete(&name).await).await
                }
                Command::Rename {
                    destination,
                    name,
                    reply,
                } => {
                    let renamer = Renamer::new(&root);
                    answer(reply, renamer.rename(&name, &destination).await)
                        .await
                }
                Command::Write {
                    condition,
                    contents,
                    name,
                    reply,
                } => {
                    let condition = condition.as_deref();
                    let written = write(&root, &name, &contents, condition);
                    answer(reply, written.await).await
                }
            },
        };
        if let Err(error) = answered {
            ::wasm_direct_core::tracing::warn!("A store answer ends: {error}");
        }
    }
}

/// Writes `contents` as the file `name` of the root directory `root` once the
/// standing row names the object key `condition`, or once the name holds zero
/// rows for zero condition keys.
async fn write(
    root: &str,
    name: &str,
    contents: &[u8],
    condition: Option<&str>,
) -> Result<Vec<u8>> {
    let standing = match Stat::of(root, name).await {
        Ok(stat) => Some(stat),
        Err(error) if *error.kind() == ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    if standing.as_ref().map(Stat::key) != condition {
        bail!(ResourceBusy, "the standing row names another key");
    }
    Writer::new(root).write(name, contents).await
}

/// Sends `answer` on the reply pipe `reply` and closes the reply pipe.
async fn answer<T>(reply: TypedTx<Result<T>>, answer: Result<T>) -> Result<()>
where
    T: Send + Unpin,
{
    reply.send(answer).await?;
    reply.close().await
}

#[cfg(test)]
mod cases {
    use alloc::format;

    use wasm_direct_core::{
        RuntimeBuilder, builtins::fs, default::TryDefault, error::ErrorKind,
        futures::future::join, path::PathBuf, result::Result,
    };

    use crate::{
        filesystem::Filesystem, name::Name, row::Row, row_path::RowPath,
    };

    use super::Store;

    fn kind<T>(answer: Result<T>) -> Option<ErrorKind> {
        answer.err().map(|error| *error.kind())
    }

    #[test]
    fn owned_commands() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/.stores");
        let busy = Some(ErrorKind::ResourceBusy);
        runtime.block_on(async {
            let (store, owner) = Store::new(root).await.unwrap();
            let commands = async move {
                let bytes = store.write("a", b"abc", None).await.unwrap();
                let row = Row::decode(&bytes).unwrap();
                assert_eq!(kind(store.write("a", b"", None).await), busy);
                assert_eq!(kind(store.write("a", b"", Some("0")).await), busy);
                store.write("a", b"abc", Some(row.key())).await.unwrap();
                let (first, second) = join(
                    store.write("b", b"", None),
                    store.write("b", b"", None),
                )
                .await;
                let answers = [kind(first), kind(second)];
                assert!(answers.contains(&None) && answers.contains(&busy));
                let invalid = Some(ErrorKind::InvalidInput);
                assert_eq!(kind(store.write("/b", b"", None).await), invalid);
                store.rename("a", "c").await.unwrap();
                let contents = Filesystem::new(root).read("c").await.unwrap();
                assert_eq!(contents, b"abc");
                store.delete("b").await.unwrap();
                store.delete("c").await.unwrap();
                let missing = Some(ErrorKind::NotFound);
                assert_eq!(kind(store.delete("c").await), missing);
            };
            let (owned, ()) = join(owner, commands).await;
            owned.unwrap();
            for name in ["a", "b", "c"] {
                let path = RowPath::new(root, &Name::new(name).unwrap());
                let path = path.unwrap().row().unwrap();
                let parent = PathBuf::try_from(path.parent().unwrap());
                fs::rmdir(&parent.unwrap()).await.unwrap();
            }
            for directory in ["/table", ""] {
                let directory = PathBuf::try_from(format!("{root}{directory}"));
                fs::rmdir(&directory.unwrap()).await.unwrap();
            }
        });
    }
}
