//! The block backend behind the guest: a new file image or a read-only NVMe
//! namespace block device, reached through a Unix socket bridge.

use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    os::unix::{
        fs::{FileExt, OpenOptionsExt},
        net::UnixStream,
    },
    path::Path,
};

use wasm_direct_core::primitive::Primitive;
use wasm_direct_example_web_converged_nvme_websocket::protocol::*;

use crate::consts::backend::{FILE_BLOCK_SIZE, FILE_CAPACITY};

/// A namespace the bridge serves.
pub struct Backend {
    /// File image or namespace block device.
    file: File,
    /// Namespace size in bytes.
    pub capacity: u64,
    /// Logical block size in bytes.
    pub block_size: u32,
    /// Namespace identifier.
    pub nsid: u32,
    /// Whether the namespace takes reads alone.
    pub readonly: bool,
}

/// Reads the decimal attribute `attribute` of the block device `name` from
/// sysfs.
fn attribute(name: &str, attribute: &str) -> io::Result<u64> {
    std::fs::read_to_string(format!("/sys/class/block/{name}/{attribute}"))?
        .trim()
        .parse()
        .map_err(io::Error::other)
}

impl Backend {
    /// Creates a new file image at `path` and serves it read-write.
    pub fn file_new(path: &Path) -> io::Result<Self> {
        // `create_new` opens a fresh path alone.
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .mode(0o600)
            .open(path)?;
        file.set_len(FILE_CAPACITY)?;
        Ok(Self {
            file,
            capacity: FILE_CAPACITY,
            block_size: FILE_BLOCK_SIZE,
            nsid: 1,
            readonly: false,
        })
    }

    /// Opens the NVMe namespace block device at `path` read-only and reads
    /// its geometry.
    pub fn nvme_readonly(path: &Path) -> io::Result<Self> {
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|_| path.parent() == Some(Path::new("/dev")))
            .and_then(|name| Some((name, name.strip_prefix("nvme")?)))
            .and_then(|(name, suffix)| Some((name, suffix.split_once('n')?)))
            .filter(|(_, (controller, namespace))| {
                !controller.is_empty()
                    && !namespace.is_empty()
                    && controller
                        .bytes()
                        .chain(namespace.bytes())
                        .all(|b| b.is_ascii_digit())
            })
            .map(|(name, _)| name)
            .ok_or_else(|| {
                io::Error::other(
                    "the namespace path reads /dev/nvme<controller>n<namespace>",
                )
            })?;
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        let capacity = file.seek(SeekFrom::End(0))?;
        let block_size =
            u32::try_from(attribute(name, "queue/logical_block_size")?)
                .map_err(io::Error::other)?;
        let nsid = u32::try_from(attribute(name, "nsid")?)
            .map_err(io::Error::other)?;
        Ok(Self {
            file,
            capacity,
            block_size,
            nsid,
            readonly: true,
        })
    }

    /// Answers the backend kind the listening record names.
    pub fn kind(&self) -> &'static str {
        if self.readonly {
            "block-readonly"
        } else {
            "file"
        }
    }

    /// Executes one admitted request and answers its payload.
    fn execute(
        &self,
        r: Request,
        data: &[u8],
        count: usize,
    ) -> io::Result<Vec<u8>> {
        let offset = r.lba * u64::from(self.block_size);
        match r.op {
            READ => {
                let mut result = vec![0; count];
                self.file.read_exact_at(&mut result, offset)?;
                Ok(result)
            }
            WRITE if !self.readonly => {
                self.file.write_all_at(data, offset)?;
                Ok(Vec::new())
            }
            FLUSH if !self.readonly => {
                self.file.sync_all()?;
                Ok(Vec::new())
            }
            _ => Err(io::Error::other("the backend serves reads alone")),
        }
    }

    /// Admits and executes one bridged request and answers its completion.
    pub fn handle(
        &self,
        data: &[u8],
        conn: u32,
        last_id: &mut u32,
    ) -> io::Result<Vec<u8>> {
        let r = Request::decode(data)
            .map_err(|_| io::Error::other("malformed bridge request"))?;
        let admission = if r.id <= *last_id {
            Err(BAD_ID)
        } else {
            *last_id = r.id;
            r.admit(
                data.len(),
                self.capacity,
                self.block_size,
                self.nsid,
                self.readonly,
            )
        };
        let count = match admission {
            Ok(c) => c,
            Err(s) => return Ok(r.response(s, &[])),
        };
        ::wasm_direct_core::tracing::info!(
            actor = "host",
            backend = self.kind(),
            blocks = r.blocks,
            connection = conn,
            id = r.id,
            lba = r.lba,
            opcode = r.op,
            stage = "backend-submit",
            "CNV1 stage"
        );
        let (status, result) = match self.execute(r, &data[HEADER..], count) {
            Ok(data) => (OK, data),
            Err(error) => {
                ::wasm_direct_core::tracing::warn!(
                    connection = conn,
                    %error,
                    id = r.id,
                    "backend request failed"
                );
                (IO_ERROR, Vec::new())
            }
        };
        ::wasm_direct_core::tracing::info!(
            actor = "host",
            connection = conn,
            id = r.id,
            stage = "backend-complete",
            status,
            "CNV1 stage"
        );
        Ok(r.response(status, &result))
    }

    /// Sends the geometry over `socket`, then answers its requests until it
    /// closes.
    pub fn bridge(&self, mut socket: UnixStream, conn: u32) -> io::Result<()> {
        let mut geometry = [0; 24];
        geometry[0..8].copy_from_slice(&self.capacity.to_le_bytes());
        geometry[8..12].copy_from_slice(&self.block_size.to_le_bytes());
        geometry[12..16].copy_from_slice(&self.nsid.to_le_bytes());
        geometry[16] = u8::from(self.readonly);
        socket.write_all(&geometry)?;
        let mut last_id = 0;
        loop {
            let mut size = [0; 4];
            // EOF between requests is normal shutdown; partial prefixes fail.
            match socket.read(&mut size[..1])? {
                0 => return Ok(()),
                _ => socket.read_exact(&mut size[1..])?,
            }
            let size = u32::from_le_bytes(size).to_usize_or_max();
            if !(HEADER..=MAX_MESSAGE).contains(&size) {
                return Err(io::Error::other("invalid bridge request length"));
            }
            let mut data = vec![0; size];
            socket.read_exact(&mut data)?;
            let response = self.handle(&data, conn, &mut last_id)?;
            let length =
                u32::try_from(response.len()).map_err(io::Error::other)?;
            socket.write_all(&length.to_le_bytes())?;
            socket.write_all(&response)?;
        }
    }
}
