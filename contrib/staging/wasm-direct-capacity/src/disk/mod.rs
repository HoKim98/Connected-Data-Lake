//! The empty disks of the machine.

mod consts;

use alloc::{collections::BTreeSet, format, string::String, vec::Vec};

use wasm_direct_core::{
    builtins::{self, pipe},
    error::{Error, ErrorKind},
    fd::AsRawFd,
    fs::{File, FileOptions},
    futures::TryStreamExt,
    path::PathBuf,
    primitive::U64Primitive,
    result::Result,
};

use self::consts::{
    CHARACTERS, CODE, CURRENT, DASH, DASHES, DEVICE_NUMBER, EUI, HIDDEN,
    HOLDERS, MOUNTINFO, NAMESPACE, NSID, ON, PAGE, PARENT, PCIE, PRINTABLE,
    RADIX, SECTOR, SERIAL, SIZE, SPACE, TRANSPORT, UUID,
};

// 교시: "데몬셋 배포 환경에서는 비어있는 디스크에 대한 NVMe-over-WebSocket
// 검증을 수행해야 한다" and "인지가능한 모든 리소스를 등록해야 하므로,
// 클러스터 등록이나 파일시스템 등록, 설정 가져오기, 새로고침 따위를 사용자가
// 직접 하는 경우가 없어야 한다." and "모든 리소스는 고유한 UUID 를 가지도록
// 하라. 고유 UUID 를 지원하는 경우 그 값을 그대로 사용하고, 그렇지 않다면
// 식별가능하고 불변하며 고유한 물리적 값들을 활용해 재현가능한 UUID 를
// 사용하라."
/// One empty disk of the machine a program runs on: a whole NVMe namespace
/// of a controller on the PCI Express bus, with zero partitions, zero
/// holders and zero mounts, named by the identity of its namespace, with its
/// bytes. The kernel shows that identity in `/sys/class/block/<name>/uuid`,
/// the UUID of the namespace or, without one, its NGUID, and in `eui`, its
/// IEEE Extended Unique Identifier of 64 bits, which goes in the low bits; a
/// namespace with neither, as one of a controller whose identifiers the
/// kernel sets aside (`bogus_nid`), takes the serial number of its controller
/// and its namespace identifier, the physical values that name it the same
/// at every start; a namespace of NVMe over Fabrics, which names a disk of
/// another machine, and every other block device stay out of the list.
#[derive(Clone, Debug)]
pub struct Disk {
    bytes: u64,
    id: u128,
    name: String,
}

impl Disk {
    /// Reads every empty disk from the sysfs block class visible in the
    /// current mount namespace.
    pub async fn list() -> Result<Vec<Self>> {
        let mounts = Self::mounts().await?;
        let class = Self::block_class(&mounts).ok_or(ErrorKind::NotFound)?;
        let class = PathBuf::try_from(class)?;
        let mounted: BTreeSet<_> = mounts
            .lines()
            .filter_map(|line| line.split_ascii_whitespace().nth(2))
            .collect();
        // A filesystem can report its own device number (for example Btrfs).
        // In that case keep excluding a namespace named as the mount source.
        let sources: BTreeSet<_> = mounts
            .lines()
            .filter_map(|line| {
                let (_, filesystem) = line.split_once(" - ")?;
                let source = filesystem.split_ascii_whitespace().nth(1)?;
                source.strip_prefix('/')?.rsplit('/').next()
            })
            .collect();
        let mut disks = Vec::new();
        for name in Self::names(&class).await? {
            let device = class.join(&name);
            let Some(id) = Self::identity(&device).await? else {
                continue;
            };
            let transport = Self::read(&device.join(TRANSPORT)).await?;
            if transport.as_deref().map(str::trim) != Some(PCIE) {
                continue;
            }
            let hidden = Self::read(&device.join(HIDDEN)).await?;
            if hidden.as_deref().map(str::trim) == Some(ON) {
                continue;
            }
            let parts = Self::names(&device).await?;
            if parts.iter().any(|part| part.starts_with(name.as_str())) {
                continue;
            }
            if !Self::names(&device.join(HOLDERS)).await?.is_empty() {
                continue;
            }
            let Some(number) = Self::read(&device.join(DEVICE_NUMBER)).await?
            else {
                continue;
            };
            if mounted.contains(number.trim())
                || sources.contains(name.as_str())
            {
                continue;
            }
            let size = Self::read(&device.join(SIZE)).await?;
            let size = size.unwrap_or_default();
            let sectors = size.trim().parse::<u64>().map_err(|error| {
                Error::InvalidData(format_args!("{size:?}: {error}"))
            })?;
            let bytes = sectors.saturating_mul(SECTOR);
            disks.push(Self { bytes, id, name });
        }
        Ok(disks)
    }

    /// The bytes of the disk.
    pub const fn bytes(&self) -> u64 {
        self.bytes
    }

    /// The identity of the disk, the 128 bits of the UUID or the NGUID of
    /// its namespace, its EUI64 in the low bits, or its serial number and
    /// namespace identifier.
    pub const fn id(&self) -> u128 {
        self.id
    }

    /// The name of the device of the disk, such as `nvme2n1`, whose node
    /// stands under `/dev`.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The identity of the disk in the UUID form of RFC 9562 clause 4,
    /// 32 lowercase hexadecimal digits in the groups `8-4-4-4-12`, the name
    /// a resource of the disk takes.
    pub fn uuid(&self) -> String {
        let mut uuid = format!("{:032x}", self.id);
        for dash in DASHES.into_iter().rev() {
            uuid.insert(dash, DASH);
        }
        uuid
    }

    /// Answers the 128 bits of the identity of the namespace of `device`,
    /// its `uuid` first, its `eui` second and its physical values third, or
    /// `None` for a device with none of them.
    async fn identity(device: &PathBuf) -> Result<Option<u128>> {
        let (text, separator) = match Self::read(&device.join(UUID)).await? {
            Some(uuid) => (uuid, DASH),
            None => match Self::read(&device.join(EUI)).await? {
                Some(eui) => (eui, SPACE),
                None => return Self::physical(device).await,
            },
        };
        Self::digits(&text, separator).map(Some)
    }

    /// Answers the identity of the namespace of `device` out of its `nsid`
    /// and the `device/serial` of its controller through `packed`, or `None`
    /// for a device without them, as every block device other than an NVMe
    /// namespace.
    async fn physical(device: &PathBuf) -> Result<Option<u128>> {
        let Some(nsid) = Self::read(&device.join(NSID)).await? else {
            return Ok(None);
        };
        let serial = Self::read(&device.join(SERIAL)).await?;
        Ok(serial.and_then(|serial| Self::packed(&serial, &nsid)))
    }

    /// Answers the trimmed serial number `serial` of a controller in the
    /// low `NAMESPACE` bits, each character, ASCII `PRINTABLE` and the 63
    /// after it with a small letter read as its capital, in `CODE` bits of
    /// its own, with the namespace identifier `nsid` in the 8 bits above
    /// them, so one namespace takes one identity at every start and two
    /// namespaces of one controller take two; an empty serial, one of more
    /// than `CHARACTERS` characters or of another character, and an
    /// identifier past the 8 bits answer `None`.
    fn packed(serial: &str, nsid: &str) -> Option<u128> {
        let nsid = nsid.trim().parse::<u8>().ok()?;
        let serial = serial.trim();
        if serial.is_empty() || serial.len() > CHARACTERS {
            return None;
        }
        let packed = serial.bytes().try_fold(0, |packed, byte| {
            let code = byte.to_ascii_uppercase().checked_sub(PRINTABLE);
            let code = code.filter(|&code| code >> CODE == 0)?;
            Some(packed << CODE | u128::from(code))
        })?;
        Some(u128::from(nsid) << NAMESPACE | packed)
    }

    /// Answers the 128 bits of the hexadecimal digits of `text` apart by
    /// `separator`, a value of fewer digits in the low bits; a text without
    /// digits, or with any other character, or with more than 32 digits
    /// answers `InvalidData`.
    fn digits(text: &str, separator: char) -> Result<u128> {
        let digits: String = text.trim().split(separator).collect();
        u128::from_str_radix(&digits, RADIX).map_err(|error| {
            Error::InvalidData(format_args!("{text:?}: {error}"))
        })
    }

    /// Answers the names of the entries of `directory` through one eDMA
    /// listing, the directory itself and its parent, which that listing
    /// answers beside them, left out.
    async fn names(directory: &PathBuf) -> Result<Vec<String>> {
        let listed = builtins::fs_stream::listdir(directory).await?;
        let entries: Vec<_> = listed.try_collect().await?;
        let names = entries.iter().map(|entry| {
            let name = entry.name().unwrap_or_default();
            name.to_string_lossy().into_owned()
        });
        let names = names.filter(|name| name != CURRENT && name != PARENT);
        Ok(names.collect())
    }

    /// Answers the text of the kernel file `path` through one eDMA read of
    /// one page, the most a sysfs file holds, whose statx size of one page
    /// stands above its text, or `None` for a file absent from the device.
    async fn read(path: &PathBuf) -> Result<Option<String>> {
        let options = FileOptions::default().read_only();
        let file = match File::open(path, options).await {
            Ok(file) => file,
            Err(error) if matches!(error.kind(), ErrorKind::NotFound) => {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        let mut text = Vec::new();
        let fd = file.as_raw_fd();
        let read = pipe::pread(fd, 0, &mut text, PAGE, false).await;
        file.close().await?;
        read?;
        Ok(Some(String::from_utf8(text)?))
    }

    /// Resolves the block class through a complete sysfs mount, so the
    /// links to block devices can reach the sibling `devices` tree.
    fn block_class(table: &str) -> Option<String> {
        table.lines().find_map(|line| {
            let (mount, filesystem) = line.split_once(" - ")?;
            if filesystem.split_ascii_whitespace().next()? != "sysfs" {
                return None;
            }
            let mut fields = mount.split_ascii_whitespace().skip(3);
            if fields.next()? != "/" {
                return None;
            }
            let directory = fields
                .next()?
                .replace("\\040", " ")
                .replace("\\011", "\t")
                .replace("\\012", "\n")
                .replace("\\134", "\\");
            Some(format!("{}/class/block", directory.trim_end_matches('/')))
        })
    }

    /// Reads the whole mount table through eDMA reads of one page
    /// each up to the read that answers zero bytes, since its statx size of
    /// zero leaves each read to its count.
    async fn mounts() -> Result<String> {
        let options = FileOptions::default().read_only();
        let path = PathBuf::try_new(MOUNTINFO)?;
        let file = File::open(&path, options).await?;
        let mut text = Vec::new();
        let mut offset = 0;
        let nonblock = false;
        let fd = file.as_raw_fd();
        let read = loop {
            match pipe::pread(fd, offset, &mut text, PAGE, nonblock).await {
                Ok(0) => break Ok(()),
                Ok(read) => offset += read.to_i64(),
                Err(error) => break Err(error),
            }
        };
        file.close().await?;
        read?;
        Ok(String::from_utf8(text)?)
    }
}

#[cfg(test)]
mod cases {
    use alloc::{string::String, vec::Vec};

    use wasm_direct_core::{
        RuntimeBuilder, default::TryDefault, path::PathBuf,
    };

    use super::{
        Disk,
        consts::{CURRENT, DASH, NAMESPACE, PARENT, SPACE},
    };

    /// Each empty disk of the machine stands once under a name of its own
    /// with an identity of its own and whole sectors of bytes, and a second
    /// read answers the same disks; the listing of the block devices answers
    /// their names alone, the directory itself and its parent left out.
    #[test]
    fn disks_of_this_machine() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let disks = Disk::list().await.unwrap();
            for disk in &disks {
                assert!(!disk.name().is_empty());
                assert_ne!(disk.id(), 0);
                assert_ne!(disk.bytes(), 0);
                assert_eq!(disk.bytes() % 512, 0);
                let named = disks.iter().filter(|d| d.name() == disk.name());
                assert_eq!(named.count(), 1);
                let known = disks.iter().filter(|d| d.id() == disk.id());
                assert_eq!(known.count(), 1);
            }
            let names = |disks: &[Disk]| {
                let names = disks.iter().map(|disk| {
                    (String::from(disk.name()), disk.id(), disk.bytes())
                });
                names.collect::<Vec<_>>()
            };
            let again = Disk::list().await.unwrap();
            assert_eq!(names(&again), names(&disks));
            let table = Disk::mounts().await.unwrap();
            let class =
                PathBuf::try_from(Disk::block_class(&table).unwrap()).unwrap();
            let entries = Disk::names(&class).await.unwrap();
            assert!(!entries.is_empty());
            let own = |name: &String| name == CURRENT || name == PARENT;
            assert!(!entries.iter().any(own));
        })
    }

    #[test]
    fn block_class_uses_the_kernel_mount_path() {
        let full = "1 0 0:3 / /kernel\\040files rw - sysfs sysfs rw";
        assert_eq!(
            Disk::block_class(full).as_deref(),
            Some("/kernel files/class/block")
        );
        let bind = "2 0 0:3 /class/block /block-devices rw - sysfs sysfs rw";
        assert_eq!(Disk::block_class(bind), None);
        let other = "3 0 0:4 / /sys rw - tmpfs tmpfs rw";
        assert_eq!(Disk::block_class(other), None);
    }

    /// The `uuid` form and the `eui` form of the kernel answer their 128
    /// bits, the line end trimmed, and a text without digits, with another
    /// character or with 33 digits answers `InvalidData`; the UUID form
    /// writes the leading zeros back.
    #[test]
    fn identity_forms() {
        let uuid = "01000000-0000-0000-5cd2-e49ab5995451\n";
        let id = Disk::digits(uuid, DASH).unwrap();
        assert_eq!(id, 0x0100_0000_0000_0000_5cd2_e49a_b599_5451);
        let eui = "5c d2 e4 9a b5 99 04 00\n";
        let low = Disk::digits(eui, SPACE).unwrap();
        assert_eq!(low, 0x5cd2_e49a_b599_0400);
        for text in
            ["", "\n", "5c:d2", "1-00000000-0000-0000-0000-000000000000"]
        {
            assert!(Disk::digits(text, DASH).is_err());
        }
        let disk = Disk {
            bytes: u64::MIN,
            id,
            name: String::new(),
        };
        assert_eq!(disk.uuid(), uuid.trim());
        let disk = Disk { id: low, ..disk };
        assert_eq!(disk.uuid(), "00000000-0000-0000-5cd2-e49ab5990400");
    }

    /// A namespace without `uuid` and `eui` takes the serial number of its
    /// controller six bits a character in the low bits and its namespace
    /// identifier in the 8 high bits, the line end and the padding trimmed
    /// and a small letter read as its capital, so another namespace of the
    /// same controller takes another identity and a serial of 20 characters
    /// stands whole below the identifier; an empty serial, one of 21
    /// characters or of another character, and an identifier past 255 or
    /// without digits answer `None`.
    #[test]
    fn physical_forms() {
        let id = Disk::packed("cdl-empty           \n", "1\n").unwrap();
        assert_eq!(id, 0x0100_0000_0000_0000_0023_92c3_65b7_0d39);
        assert_eq!(Disk::packed("CDL-EMPTY\n", "1"), Some(id));
        let other = Disk::packed("cdl-empty", "2").unwrap();
        assert_eq!(other ^ id, 0x03 << NAMESPACE);
        let whole = Disk::packed("0123456789abcdefghij", "255").unwrap();
        assert_eq!(whole >> NAMESPACE, 255);
        assert_ne!(whole & !(u128::MAX << NAMESPACE), 0);
        for (serial, nsid) in [
            ("", "1"),
            ("   \n", "1"),
            ("cdl-empty~", "1"),
            ("cdl-\u{e9}mpty", "1"),
            ("0123456789abcdefghijk", "1"),
            ("cdl-empty", "256"),
            ("cdl-empty", ""),
        ] {
            assert_eq!(Disk::packed(serial, nsid), None);
        }
        let disk = Disk {
            bytes: u64::MIN,
            id,
            name: String::new(),
        };
        assert_eq!(disk.uuid(), "01000000-0000-0000-0023-92c365b70d39");
    }
}
