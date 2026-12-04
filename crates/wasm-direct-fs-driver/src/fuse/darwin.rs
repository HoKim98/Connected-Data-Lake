//! Receives FSKit requests on macFUSE's virtual channel.

use alloc::{collections::BTreeMap, string::ToString, vec, vec::Vec};

use wasm_direct_core::{
    error::{ErrorKind, bail},
    fd::RawFd,
    pipe::TypedTx,
    primitive::ShortPrimitive,
    result::Result,
};
use wasm_direct_fs_websocket::command::Command;

use crate::{
    link::Link,
    os::macos::{self, Channel},
};

use super::{
    Fuse, Request,
    consts::{
        BATCH_FORGET, BUFFER, FORGET, INIT, INTERRUPT, MAJOR, OUT_HEADER, PART,
        READ, ROOT, WRITE, at,
    },
};

const DARWIN_MINOR: u32 = 19;
const DARWIN_MAX_WRITE: u32 = 128 * 1024;
const DARWIN_MAX_READ: u32 = 1024 * 1024;
const DESTROY: u32 = 38;
const WRITE_OUT: usize = 8;

impl Fuse {
    /// Runs the macFUSE channel on a dedicated worker. FSKit does not expose
    /// an eDMA descriptor for the channel. The link still uses eDMA for
    /// every filesystem command and completion.
    pub async fn serve_macos(
        link: Link,
        root: &str,
        point: &str,
        ready: TypedTx<Result<()>, RawFd>,
    ) -> Result<()> {
        let mut fuse = Self {
            link,
            message: Vec::new(),
            answer: Vec::new(),
            nodes: BTreeMap::from([(ROOT, root.to_string())]),
            ids: BTreeMap::from([(root.to_string(), ROOT)]),
            listings: BTreeMap::new(),
            next: ROOT + 1,
        };
        let mut ready = Some(ready);
        let served = match Channel::open(point) {
            Ok(mut channel) => {
                fuse.serve_channel(&mut channel, &mut ready).await
            }
            Err(error) => Err(error),
        };
        let notified = if let Some(ready) = ready {
            let kind = served
                .as_ref()
                .err()
                .map_or(ErrorKind::ConnectionAborted, |error| *error.kind());
            ready.send(Err(kind.into())).await
        } else {
            Ok(())
        };
        fuse.link.close().await.and(notified).and(served)
    }

    /// Detaches the mount so a blocked channel read ends on its worker.
    pub fn unmount(point: &str) -> Result<()> {
        macos::detach(point)
    }

    async fn serve_channel(
        &mut self,
        channel: &mut Channel,
        ready: &mut Option<TypedTx<Result<()>, RawFd>>,
    ) -> Result<()> {
        let mut request = vec![0; BUFFER.to_usize()];
        let mut reply = Vec::new();
        while let Some(count) = channel.read(&mut request)? {
            let request = &request[..count];
            let head = Self::head(request)?;
            let body = request.get(at::BODY..).ok_or(ErrorKind::InvalidData)?;
            if head.opcode == INIT {
                let major = Self::u32_at(body, 0)?;
                let minor = Self::u32_at(body, 4)?;
                if major != MAJOR || minor < DARWIN_MINOR || body.len() < 16 {
                    bail!(Unsupported, "macFUSE protocol {major}.{minor}");
                }
                channel.process(request);
                if let Some(ready) = ready.take() {
                    ready.send(Ok(())).await?;
                }
                continue;
            }
            if head.opcode == DESTROY {
                channel.process(request);
                break;
            }
            if [FORGET, BATCH_FORGET, INTERRUPT].contains(&head.opcode) {
                self.forget(head, body);
                continue;
            }
            reply.clear();
            reply.resize(OUT_HEADER, 0);
            let result = match head.opcode {
                READ | WRITE => {
                    self.transfer_macos(head, body, &mut reply).await
                }
                _ => self.answer(head, body, &mut reply).await,
            };
            let error =
                result.map_or_else(|error| Self::errno(&error), |errno| -errno);
            if error != 0 {
                reply.truncate(OUT_HEADER);
            }
            Self::seal(&mut reply, error, head.unique);
            let (header, payload) = reply.split_at(OUT_HEADER);
            if head.opcode == READ && body.len() >= 40 {
                channel.process(request);
                channel.write_read(payload, error)?;
            } else {
                channel.write(header, payload)?;
            }
        }
        Ok(())
    }

    async fn transfer_macos(
        &mut self,
        head: Request,
        body: &[u8],
        reply: &mut Vec<u8>,
    ) -> Result<i32> {
        let path = self.path(head.nodeid)?;
        let offset = Self::u64_at(body, at::OFFSET)?;
        let count = Self::u32_at(body, at::SIZE)?;
        let limit = if head.opcode == WRITE {
            DARWIN_MAX_WRITE
        } else {
            DARWIN_MAX_READ
        };
        if count > limit {
            bail!(InvalidData, "macFUSE transfer of {count} bytes");
        }
        if head.opcode == WRITE {
            let data = body
                .get(at::WRITE_DATA..)
                .and_then(|data| data.get(..count.to_usize()))
                .ok_or(ErrorKind::InvalidData)?;
            self.command(Command::WRITE, &path, offset, data).await?;
            Self::put32(reply, &[count]);
            reply.resize(OUT_HEADER + WRITE_OUT, 0);
            return Ok(0);
        }

        let mut received = 0;
        while received < count {
            let length = (count - received).min(PART);
            let data = self
                .ask(
                    Command::READ,
                    &path,
                    offset.saturating_add(received.into()),
                    length,
                    &[],
                )
                .await?;
            let length = length.to_usize();
            if data.len() > length {
                bail!(InvalidData, "oversized FS-over-WebSocket read");
            }
            reply.extend_from_slice(data);
            if data.len() < length {
                break;
            }
            received += Self::length(length);
        }
        Ok(0)
    }
}
