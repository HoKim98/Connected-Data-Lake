//! Block storage owned by the host and accessed by a bridge or guest eDMA.

use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{FileExt, FileTypeExt, MetadataExt, OpenOptionsExt},
            net::UnixStream,
        },
    },
    path::{Path, PathBuf},
};

use wasm_direct_core::primitive::{Primitive, U64Primitive};
use wasm_direct_example_web_converged_nvme_websocket::protocol::*;

use crate::consts::backend::{self, FILE_BLOCK_SIZE};

/// A namespace the bridge serves.
pub struct Backend {
    /// File image or namespace block device.
    file: Option<File>,
    /// Preopened direct devices, retained throughout every guest call.
    devices: Vec<(File, u64)>,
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

/// The settings a connection's guest reads beside its device geometry.
#[derive(Copy, Clone)]
pub struct GuestSettings {
    pub request_depth: u32,
    pub incremental_mask: bool,
    pub ready_replies: bool,
    pub reuse_write_packet: bool,
    pub receive_span_bytes: u32,
    pub read_stream_bytes: u32,
    pub read_stream_ranges: u32,
    pub write_stream_bytes: u32,
    pub write_stream_ranges: u32,
    pub stripe_bytes: u64,
}

impl Backend {
    /// Creates a new file image at `path` and serves it read-write.
    pub fn file_new(path: &Path, capacity: u64) -> io::Result<Self> {
        if capacity < u64::from(FILE_BLOCK_SIZE)
            || !capacity.is_multiple_of(u64::from(FILE_BLOCK_SIZE))
        {
            return Err(io::Error::other(
                "file capacity must contain complete 4096-byte blocks",
            ));
        }
        // `create_new` opens a fresh path alone.
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .custom_flags(backend::O_NOFOLLOW | backend::O_CLOEXEC)
            .mode(0o600)
            .open(path)?;
        file.set_len(capacity)?;
        Ok(Self {
            file: Some(file),
            devices: Vec::new(),
            capacity,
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
            .custom_flags(backend::O_NOFOLLOW | backend::O_CLOEXEC)
            .open(path)?;
        let capacity = file.seek(SeekFrom::End(0))?;
        let block_size =
            u32::try_from(attribute(name, "queue/logical_block_size")?)
                .map_err(io::Error::other)?;
        let nsid = u32::try_from(attribute(name, "nsid")?)
            .map_err(io::Error::other)?;
        Ok(Self {
            file: Some(file),
            devices: Vec::new(),
            capacity,
            block_size,
            nsid,
            readonly: true,
        })
    }

    /// Opens eight complete NVMe namespaces for aligned guest I/O.
    pub fn nvme_devices(paths: &[PathBuf], writable: bool) -> io::Result<Self> {
        if paths.len() != DIRECT_DEVICE_COUNT {
            return Err(io::Error::other("direct mode takes eight NVMe paths"));
        }
        let mut devices = Vec::with_capacity(DIRECT_DEVICE_COUNT);
        let mut identifiers = Vec::with_capacity(DIRECT_DEVICE_COUNT);
        let mut capacity = 0u64;
        for path in paths {
            let name = path
                .file_name()
                .and_then(|s| s.to_str())
                .filter(|_| path.parent() == Some(Path::new("/dev")))
                .and_then(|name| Some((name, name.strip_prefix("nvme")?)))
                .and_then(|(name, suffix)| {
                    Some((name, suffix.split_once('n')?))
                })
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
                    io::Error::other("use a complete NVMe namespace path")
                })?;
            let sysfs = Path::new("/sys/class/block").join(name);
            if std::fs::read_dir(sysfs.join("holders"))?.next().is_some()
                || std::fs::read_dir(&sysfs)?
                    .filter_map(Result::ok)
                    .any(|entry| entry.path().join("partition").exists())
            {
                return Err(io::Error::other(
                    "direct devices require free whole namespaces",
                ));
            }
            let mut file = OpenOptions::new()
                .read(true)
                .write(writable)
                .custom_flags(
                    backend::O_DIRECT
                        | backend::O_EXCL
                        | backend::O_NOFOLLOW
                        | backend::O_CLOEXEC,
                )
                .open(path)?;
            let metadata = file.metadata()?;
            if !metadata.file_type().is_block_device()
                || identifiers.contains(&metadata.rdev())
            {
                return Err(io::Error::other(
                    "direct devices require eight distinct block namespaces",
                ));
            }
            let bytes = file.seek(SeekFrom::End(0))?;
            let logical = attribute(name, "queue/logical_block_size")?;
            if bytes == 0
                || !bytes.is_multiple_of(IO_ALIGNMENT.to_u64())
                || logical == 0
                || !IO_ALIGNMENT.to_u64().is_multiple_of(logical)
            {
                return Err(io::Error::other(
                    "direct geometry requires complete 4096-byte blocks",
                ));
            }
            capacity = capacity.checked_add(bytes).ok_or_else(|| {
                io::Error::other("combined capacity exceeds u64")
            })?;
            identifiers.push(metadata.rdev());
            devices.push((file, bytes));
        }
        Ok(Self {
            file: None,
            devices,
            capacity,
            block_size: u32::from_usize_or_max(IO_ALIGNMENT),
            nsid: 1,
            readonly: !writable,
        })
    }

    /// Selects guest eDMA access to the preopened descriptors.
    pub fn direct(&self) -> bool {
        !self.devices.is_empty()
    }

    /// Reports every device's complete capacity.
    pub fn device_capacities(&self) -> Vec<u64> {
        self.devices.iter().map(|(_, capacity)| *capacity).collect()
    }

    /// Sends the virtual namespace and direct descriptor geometry once.
    pub fn send_geometry(
        &self,
        socket: &mut UnixStream,
        settings: GuestSettings,
    ) -> io::Result<()> {
        let GuestSettings {
            request_depth,
            incremental_mask,
            ready_replies,
            reuse_write_packet,
            receive_span_bytes,
            read_stream_bytes,
            read_stream_ranges,
            write_stream_bytes,
            write_stream_ranges,
            stripe_bytes,
        } = settings;
        let mut geometry = [0; 44];
        geometry[0..8].copy_from_slice(&self.capacity.to_le_bytes());
        geometry[8..12].copy_from_slice(&self.block_size.to_le_bytes());
        geometry[12..16].copy_from_slice(&self.nsid.to_le_bytes());
        geometry[16] = u8::from(self.readonly);
        geometry[17] = u8::from(self.direct());
        geometry[18] = u8::from_usize_or_max(self.devices.len());
        geometry[19] = u8::from(incremental_mask)
            | (u8::from(ready_replies) << 1)
            | (u8::from(reuse_write_packet) << 2);
        geometry[20..24].copy_from_slice(&request_depth.to_le_bytes());
        geometry[24..28].copy_from_slice(&receive_span_bytes.to_le_bytes());
        geometry[28..32].copy_from_slice(&read_stream_bytes.to_le_bytes());
        geometry[32..36].copy_from_slice(&read_stream_ranges.to_le_bytes());
        geometry[36..40].copy_from_slice(&write_stream_bytes.to_le_bytes());
        geometry[40..44].copy_from_slice(&write_stream_ranges.to_le_bytes());
        socket.write_all(&geometry)?;
        if self.direct() {
            let mut direct = [0; DIRECT_GEOMETRY];
            direct[..8].copy_from_slice(&stripe_bytes.to_le_bytes());
            for (index, (file, bytes)) in self.devices.iter().enumerate() {
                let start = 8 + 16 * index;
                direct[start..start + 4]
                    .copy_from_slice(&file.as_raw_fd().to_le_bytes());
                direct[start + 8..start + 16]
                    .copy_from_slice(&bytes.to_le_bytes());
            }
            socket.write_all(&direct)?;
        }
        Ok(())
    }

    /// Answers the backend kind the listening record names.
    pub fn kind(&self) -> &'static str {
        if self.direct() {
            "nvme-striped-guest-edma-direct"
        } else if self.readonly {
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
        let file = self.file.as_ref().ok_or_else(|| {
            io::Error::other("direct namespace runs in the guest")
        })?;
        let offset = r.lba * u64::from(self.block_size);
        match r.op {
            READ => {
                let mut result = vec![0; count];
                file.read_exact_at(&mut result, offset)?;
                Ok(result)
            }
            WRITE if !self.readonly => {
                file.write_all_at(data, offset)?;
                Ok(Vec::new())
            }
            FLUSH if !self.readonly => {
                file.sync_all()?;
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
        self.send_geometry(
            &mut socket,
            GuestSettings {
                request_depth: 1,
                incremental_mask: false,
                ready_replies: false,
                reuse_write_packet: false,
                receive_span_bytes: 1048608,
                read_stream_bytes: 0,
                read_stream_ranges: 2,
                write_stream_bytes: 0,
                write_stream_ranges: 2,
                stripe_bytes: STRIPE_BYTES,
            },
        )?;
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
