//! The block backend behind the guest: a new file image or a read-only NVMe
//! namespace, reached through a Unix socket bridge.

use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{FileExt, FileTypeExt, OpenOptionsExt},
            net::UnixStream,
        },
    },
    path::Path,
};
use wasm_direct_core::{
    primitive::{Primitive, SplitPrimitive, U64Primitive},
    sys::device::nvme::squeue::{Entry, NvmeCommandOpcode},
};
use wasm_direct_example_web_converged_nvme_websocket::protocol::*;

use crate::consts::backend::{
    BLKGETSIZE64, BLKSSZGET, FILE_BLOCK_SIZE, FILE_CAPACITY, NVME_IOCTL_ID,
    NVME_IOCTL_IO_CMD,
};

/// `nvme_passthru_cmd` of Linux UAPI `linux/nvme_ioctl.h` (72 bytes).
#[repr(C)]
#[derive(Default)]
struct NvmePassthru {
    opcode: u8,
    flags: u8,
    reserved: u16,
    nsid: u32,
    cdw2: u32,
    cdw3: u32,
    metadata: u64,
    addr: u64,
    metadata_len: u32,
    data_len: u32,
    cdw10: u32,
    cdw11: u32,
    cdw12: u32,
    cdw13: u32,
    cdw14: u32,
    cdw15: u32,
    timeout_ms: u32,
    result: u32,
}
const _: () = assert!(std::mem::size_of::<NvmePassthru>() == 72);

/// A namespace the bridge serves.
pub struct Backend {
    /// File image or namespace device.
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

impl Backend {
    /// Creates a new file image at `path` and serves it read-write.
    pub fn file_new(path: &Path) -> io::Result<Self> {
        // `create_new` opens a fresh path alone: no existing file, link or
        // device.
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .mode(0o600)
            .open(path)?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::other("the file image must be regular"));
        }
        file.set_len(FILE_CAPACITY)?;
        Ok(Self {
            file,
            capacity: FILE_CAPACITY,
            block_size: FILE_BLOCK_SIZE,
            nsid: 1,
            readonly: false,
        })
    }

    /// Opens the NVMe namespace at `path` read-only and reads its geometry.
    pub fn nvme_readonly(path: &Path) -> io::Result<Self> {
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| io::Error::other("invalid NVMe path"))?;
        let suffix = name
            .strip_prefix("nvme")
            .ok_or_else(|| io::Error::other("expected NVMe namespace"))?;
        let (controller, namespace) =
            suffix.split_once('n').ok_or_else(|| {
                io::Error::other("expected namespace, not controller")
            })?;
        if path.parent() != Some(Path::new("/dev"))
            || controller.is_empty()
            || namespace.is_empty()
            || !controller
                .bytes()
                .chain(namespace.bytes())
                .all(|b| b.is_ascii_digit())
        {
            return Err(io::Error::other(
                "only /dev/nvme<number>n<number> namespaces allowed",
            ));
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        if !file.metadata()?.file_type().is_block_device() {
            return Err(io::Error::other("not a block namespace"));
        }
        let metadata = std::fs::read_to_string(format!(
            "/sys/class/block/{name}/metadata_bytes"
        ))?;
        let csi =
            std::fs::read_to_string(format!("/sys/class/block/{name}/csi"))?;
        if metadata.trim() != "0" || csi.trim() != "0" {
            return Err(io::Error::other(
                "only NVM namespaces without metadata are supported",
            ));
        }
        let mut capacity = 0u64;
        let mut block_size = 0u32;
        // All three ioctls below only query geometry/namespace identity.
        let fd = file.as_raw_fd();
        if unsafe { libc::ioctl(fd, BLKGETSIZE64, &mut capacity) } < 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { libc::ioctl(fd, BLKSSZGET, &mut block_size) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let nsid = unsafe { libc::ioctl(fd, NVME_IOCTL_ID) };
        if nsid <= 0 {
            return Err(io::Error::last_os_error());
        }
        if block_size == 0
            || !block_size.is_power_of_two()
            || capacity == 0
            || !capacity.is_multiple_of(u64::from(block_size))
        {
            return Err(io::Error::other("invalid namespace geometry"));
        }
        Ok(Self {
            file,
            capacity,
            block_size,
            nsid: nsid.cast_unsigned(),
            readonly: true,
        })
    }

    /// Answers the backend kind the listening record names.
    pub fn kind(&self) -> &'static str {
        if self.readonly {
            "nvme-ioctl-readonly"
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
        conn: u32,
    ) -> io::Result<Vec<u8>> {
        let offset = r.lba * u64::from(self.block_size);
        match r.op {
            READ => {
                let mut result = vec![0; count];
                if self.readonly {
                    // Reuse hello-nvme / nvmecmd's core SQE definitions and
                    // nvmesrc's block-count semantics. Kernel owns queue/PRPs.
                    let sqe = Entry {
                        opcode: NvmeCommandOpcode::Read,
                        nsid: self.nsid,
                        cdw10: r.lba.low_half(),
                        cdw11: r.lba.high_half(),
                        cdw12: r.blocks - 1,
                        ..Default::default()
                    };
                    let mut cmd = NvmePassthru {
                        opcode: sqe.opcode.bits(),
                        nsid: sqe.nsid,
                        addr: result.as_mut_ptr().expose_provenance().to_u64(),
                        data_len: u32::try_from(count)
                            .map_err(io::Error::other)?,
                        cdw10: sqe.cdw10,
                        cdw11: sqe.cdw11,
                        cdw12: sqe.cdw12,
                        timeout_ms: 5000,
                        ..Default::default()
                    };
                    // Only opcode Read is constructed. No arbitrary command,
                    // namespace, PRP, pointer or opcode comes from the client.
                    // result owns stable storage throughout the blocking ioctl.
                    let rc = unsafe {
                        libc::ioctl(
                            self.file.as_raw_fd(),
                            NVME_IOCTL_IO_CMD,
                            &mut cmd,
                        )
                    };
                    // errno stands before any later call can overwrite it.
                    let os_error = (rc < 0).then(io::Error::last_os_error);
                    ::wasm_direct_core::tracing::info!(
                        actor = "host",
                        connection = conn,
                        id = r.id,
                        opcode = 2,
                        result = cmd.result,
                        stage = "nvme-ioctl-return",
                        status = rc,
                        "CNV1 stage"
                    );
                    if let Some(error) = os_error {
                        return Err(error);
                    }
                    if rc != 0 {
                        return Err(io::Error::other(format!(
                            "NVMe command status {rc:#x}"
                        )));
                    }
                } else {
                    self.file.read_exact_at(&mut result, offset)?;
                }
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
        let (status, result) =
            match self.execute(r, &data[HEADER..], count, conn) {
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
