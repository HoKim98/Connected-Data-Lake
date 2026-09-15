use crate::protocol::*;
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
use wasm_direct_core::sys::device::nvme::squeue::{Entry, NvmeCommandOpcode};

// Linux UAPI /usr/include/linux/nvme_ioctl.h, nvme_passthru_cmd (72 bytes).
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
const NVME_IOCTL_IO_CMD: libc::c_ulong = 0xc0484e43;
const NVME_IOCTL_ID: libc::c_ulong = 0x4e40;
const BLKGETSIZE64: libc::c_ulong = 0x80081272;
const BLKSSZGET: libc::c_ulong = 0x1268;

fn now_ms() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

pub struct Backend {
    file: File,
    pub capacity: u64,
    pub block_size: u32,
    pub nsid: u32,
    pub readonly: bool,
    verify: bool,
}

impl Backend {
    pub fn fixture_new(path: &Path) -> io::Result<Self> {
        // Never open/truncate an existing path, including symlinks or devices.
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .mode(0o600)
            .open(path)?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::other("fixture must be regular"));
        }
        file.set_len(16 * 1024 * 1024)?;
        Ok(Self {
            file,
            capacity: 16 * 1024 * 1024,
            block_size: 4096,
            nsid: 1,
            readonly: false,
            verify: false,
        })
    }

    pub fn nvme_readonly(path: &Path, verify: bool) -> io::Result<Self> {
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
            || capacity % u64::from(block_size) != 0
        {
            return Err(io::Error::other("invalid namespace geometry"));
        }
        Ok(Self {
            file,
            capacity,
            block_size,
            nsid: nsid as u32,
            readonly: true,
            verify,
        })
    }

    pub fn kind(&self) -> &'static str {
        if self.readonly {
            "nvme-ioctl-readonly"
        } else {
            "file-fixture"
        }
    }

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
                        cdw10: r.lba as u32,
                        cdw11: (r.lba >> 32) as u32,
                        cdw12: r.blocks - 1,
                        ..Default::default()
                    };
                    let mut cmd = NvmePassthru {
                        opcode: sqe.opcode.bits(),
                        nsid: sqe.nsid,
                        addr: result.as_mut_ptr() as u64,
                        data_len: count as u32,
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
                    // Capture errno before clock/logging calls can overwrite
                    // it.
                    let os_error = (rc < 0).then(io::Error::last_os_error);
                    let time = now_ms();
                    eprintln!(
                        "{{\"timeUnixMs\":{time},\"actor\":\"host\",\"connection\":{conn},\"id\":{},\"stage\":\"nvme-ioctl-return\",\"opcode\":2,\"status\":{rc},\"result\":{}}}",
                        r.id, cmd.result
                    );
                    if let Some(error) = os_error {
                        return Err(error);
                    }
                    if rc != 0 {
                        return Err(io::Error::other(format!(
                            "NVMe command status {rc:#x}"
                        )));
                    }
                    if self.verify {
                        let mut reference = vec![0; count];
                        self.file.read_exact_at(&mut reference, offset)?;
                        if reference != result {
                            return Err(io::Error::other(
                                "read-only NVMe/pread comparison differs (device may have changed)",
                            ));
                        }
                        let time = now_ms();
                        eprintln!(
                            "{{\"timeUnixMs\":{time},\"actor\":\"host\",\"connection\":{conn},\"id\":{},\"stage\":\"nvme-pread-equal\",\"bytes\":{count}}}",
                            r.id
                        );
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
            _ => Err(io::Error::other("backend prohibits operation")),
        }
    }

    pub fn handle(
        &self,
        data: &[u8],
        conn: u32,
        last_id: &mut u32,
    ) -> io::Result<Vec<u8>> {
        let r = Request::decode(data)
            .map_err(|_| io::Error::other("malformed bridge request"))?;
        let validation = if r.id <= *last_id {
            Err(BAD_ID)
        } else {
            *last_id = r.id;
            r.validate(
                data.len(),
                self.capacity,
                self.block_size,
                self.nsid,
                self.readonly,
            )
        };
        let count = match validation {
            Ok(c) => c,
            Err(s) => return Ok(r.response(s, &[])),
        };
        let time = now_ms();
        eprintln!(
            "{{\"timeUnixMs\":{time},\"actor\":\"host\",\"connection\":{conn},\"id\":{},\"stage\":\"backend-submit\",\"backend\":\"{}\",\"opcode\":{},\"lba\":{},\"blocks\":{}}}",
            r.id,
            self.kind(),
            r.op,
            r.lba,
            r.blocks
        );
        let (status, result) =
            match self.execute(r, &data[HEADER..], count, conn) {
                Ok(data) => (OK, data),
                Err(e) => {
                    eprintln!(
                        "backend error connection={conn} id={} error={e}",
                        r.id
                    );
                    (IO_ERROR, Vec::new())
                }
            };
        let time = now_ms();
        eprintln!(
            "{{\"timeUnixMs\":{time},\"actor\":\"host\",\"connection\":{conn},\"id\":{},\"stage\":\"backend-complete\",\"status\":{status}}}",
            r.id
        );
        Ok(r.response(status, &result))
    }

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
            let size = u32::from_le_bytes(size) as usize;
            if !(HEADER..=MAX_MESSAGE).contains(&size) {
                return Err(io::Error::other("invalid bridge request length"));
            }
            let mut data = vec![0; size];
            socket.read_exact(&mut data)?;
            let response = self.handle(&data, conn, &mut last_id)?;
            socket.write_all(&(response.len() as u32).to_le_bytes())?;
            socket.write_all(&response)?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn file_short_read_reports_io_error_and_nvme_never_accepts_write() {
        // Anonymous fixture owned solely by this test, no path to a device.
        let fd = unsafe {
            libc::memfd_create(c"converged-test".as_ptr(), libc::MFD_CLOEXEC)
        };
        assert!(fd >= 0);
        use std::os::fd::FromRawFd;
        let file = unsafe { File::from_raw_fd(fd) };
        let mut b = Backend {
            file,
            capacity: 4096,
            block_size: 4096,
            nsid: 1,
            readonly: false,
            verify: false,
        };
        let r = Request {
            op: READ,
            id: 1,
            nsid: 1,
            lba: 0,
            blocks: 1,
            len: 0,
        };
        assert_eq!(
            b.handle(&r.response(0, &[]), 1, &mut 0).unwrap()[5],
            IO_ERROR
        );
        b.readonly = true;
        let r = Request {
            op: WRITE,
            id: 2,
            len: 4096,
            ..r
        };
        assert_eq!(
            b.handle(&r.response(0, &vec![0; 4096]), 1, &mut 0).unwrap()[5],
            READ_ONLY
        );
    }
}
