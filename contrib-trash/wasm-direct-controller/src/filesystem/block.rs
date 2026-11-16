//! Native block IO follows core's FileSrc, FileSink and NVM command layout.

use super::consts::BLOCK_BUFFER;
#[cfg(windows)]
use alloc::format;
use alloc::vec::Vec;
use serde_json::Value;
use wasm_direct_console::Resource;
use wasm_direct_core::{
    buf::{BufDyn, PagedBytesMut},
    builtins,
    error::{ErrorKind, bail},
    fd::{AsRawFd, OwnedFd},
    fs::FileOptions,
    path::PathBuf,
    result::Result,
};
use wasm_direct_fs_websocket::{
    Command, Reply,
    nvme::{self, Namespace},
};

// 교시: "블록 디바이스의 경우, NVMe-over-WebSocket 기술을 통해 공급될 수
// 있어야 한다."
pub(super) struct Block {
    pub namespace: Namespace,
    read_only: bool,
    fd: OwnedFd,
    buffer: PagedBytesMut,
}

impl Block {
    pub async fn open(resource: &Resource, read_only: bool) -> Result<Self> {
        let details = &resource.details;
        let path = cfg_select! {
            windows => PathBuf::try_from(format!(
                "\\\\.\\PhysicalDrive{}",
                details["Number"].as_u64().ok_or(ErrorKind::InvalidData)?
            ))?,
            _ => PathBuf::try_from(
                details["path"].as_str().ok_or(ErrorKind::InvalidData)?,
            )?,
        };
        let number = |name: &str| {
            details[name]
                .as_u64()
                .or_else(|| details[name].as_str()?.parse().ok())
        };
        let size = number("size")
            .or_else(|| number("Size"))
            .ok_or(ErrorKind::InvalidData)?;
        let block_size = number("log-sec")
            .or_else(|| number("LogicalSectorSize"))
            .ok_or(ErrorKind::InvalidData)?;
        let namespace = Namespace {
            uuid: resource.uuid.clone(),
            blocks: size / block_size.max(1),
            block_size: u32::try_from(block_size)
                .map_err(|_| ErrorKind::InvalidData)?,
        };
        namespace.validate()?;
        if size != namespace.size() {
            bail!(
                InvalidData,
                "block capacity differs from its logical sectors"
            );
        }
        // 교시: "데몬셋 배포 환경에서는 비어있는 디스크에 대한
        // NVMe-over-WebSocket 검증을 수행해야 한다, Windows 에는 비어있는
        // 로컬 NVMe 장치가 없기 때문." Retain the requested access mode
        // through the source descriptor as well as the native mount.
        let options = if read_only {
            FileOptions::default().read_only()
        } else {
            FileOptions::default().read_write()
        };
        let fd = builtins::fs::open_file(&path, options.direct()).await?;
        Ok(Self {
            namespace,
            read_only,
            fd,
            buffer: PagedBytesMut::new(BLOCK_BUFFER),
        })
    }

    // 교시: "NVMe-over-WebSocket 과 FS-over-WebSocket 은 로컬에서의 벤치마킹 시
    // 각각 H/W 성능과 드라이버 성능을 거의 동일하게 최대한 낼 수 있어야 하며,
    // 여기서 성능이란 대역폭과 지연시간을 의미한다."
    pub async fn execute(&mut self, command: Command) -> Result<Reply> {
        let entry = command.entry;
        let length = self.namespace.transfer(&entry)?;
        let fd = self.fd.as_raw_fd();
        if entry.opcode == nvme::FLUSH {
            if !self.read_only {
                builtins::fs::fsync(fd).await?;
            }
            return Ok(Reply {
                metadata: Value::Null,
                data: Vec::new(),
            });
        }
        let address = u64::from(entry.cdw10) | (u64::from(entry.cdw11) << 32);
        let offset =
            i64::try_from(address * u64::from(self.namespace.block_size))
                .map_err(|_| ErrorKind::InvalidInput)?;
        let buffer = &mut self.buffer;
        buffer.clear();
        let result = async {
            let data = if entry.opcode == nvme::WRITE {
                buffer.extend_from_slice(command.data())?;
                let count = builtins::pipe::pwrite(
                    &buffer[..],
                    fd,
                    offset,
                    length as u64,
                    false,
                )
                .await?;
                if count != length as u64 {
                    bail!(
                        WriteZero,
                        "NVMe write completed only part of its blocks"
                    );
                }
                if entry.cdw12 & (1 << 30) != 0 {
                    builtins::fs::fsync(fd).await?;
                }
                Vec::new()
            } else {
                let count = builtins::pipe::pread(
                    fd,
                    offset,
                    &mut *buffer,
                    length as u64,
                    false,
                )
                .await?;
                if count != length as u64 {
                    bail!(
                        UnexpectedEof,
                        "NVMe read completed only part of its blocks"
                    );
                }
                buffer.to_vec()
            };
            Ok(Reply {
                metadata: Value::Null,
                data,
            })
        }
        .await;
        result
    }

    pub async fn close(self) -> Result<()> {
        let result = if self.read_only {
            Ok(())
        } else {
            builtins::fs::fsync(self.fd.as_raw_fd()).await
        };
        result.and(self.fd.close().await)
    }
}
