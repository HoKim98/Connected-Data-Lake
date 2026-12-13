//! The package an installer carries behind its own program: the MSIX
//! payload, its release metadata, the length of that metadata in 16
//! hexadecimal digits and the mark `DataPondPackage!`, the layout that
//! `hack/controller/package-winget.sh` appends.

mod consts;

use alloc::{string::String, vec::Vec};
use core::str;

use serde::Deserialize;
use wasm_direct_core::{
    builtins,
    error::bail,
    fd::{AsRawFd, IntoRawFd},
    fs::{File, FileOptions},
    path::Path,
    primitive::{Primitive, UnsignedPrimitive},
    result::Result,
    serde::BytesDeserialize,
};

use self::consts::{DIGITS, MARK, RADIX, TRAILER};

/// The release metadata of the payload in its camel case JSON form.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Metadata {
    bytes: u64,
    full_name: String,
}

// 교시: "Windows 에서 무서명 MSIX 을 Winget 으로 설치하는 것이 원천
// 불가능하면, msix 대신 exe 설치 파일로 구성한다. 이 경우에도 관리 체계는
// MSIX 와 동일하게 따르는 것을 원칙으로 한다, 즉 MSIX 가 아닐 뿐이다. GUI 도
// 없다."
/// The MSIX payload of an installer program, located through the trailer at
/// the end of the program file and written out through one eDMA splice.
pub struct Package {
    bytes: u64,
    file: File,
    full_name: String,
    offset: u64,
}

impl Package {
    /// Opens the program file `path` and locates its payload: the trailer,
    /// then the metadata it measures, then the payload the metadata
    /// measures, each read through one eDMA work.
    pub async fn open(path: &Path) -> Result<Self> {
        let file = File::open(path, FileOptions::default()).await?;
        let size = file.metadata.size;
        let Some(end) = size.checked_sub(TRAILER) else {
            bail!(InvalidData, "a program of {size} bytes without a package");
        };
        let mut trailer = Vec::with_capacity(TRAILER.to_usize_or_max());
        file.read_buf(&mut trailer, end.to_signed(), TRAILER)
            .await?;
        let (digits, mark) = trailer.split_at(DIGITS);
        let length = str::from_utf8(digits)
            .ok()
            .and_then(|digits| u64::from_str_radix(digits, RADIX).ok());
        let start = length.and_then(|length| end.checked_sub(length));
        let Some(start) = start.filter(|_| mark == MARK) else {
            bail!(InvalidData, "a program without the trailer of a package");
        };
        let length = end - start;
        let mut metadata = Vec::with_capacity(length.to_usize_or_max());
        file.read_buf(&mut metadata, start.to_signed(), length)
            .await?;
        let Metadata { bytes, full_name } = metadata.parse_json_bytes().await?;
        let Some(offset) = start.checked_sub(bytes) else {
            bail!(InvalidData, "a payload of {bytes} bytes past the program");
        };
        Ok(Self {
            bytes,
            file,
            full_name,
            offset,
        })
    }

    /// The full name of the package, such as
    /// `HoKim.DataPond_0.1.0.0_x64__8wekyb3d8bbwe`.
    pub fn full_name(&self) -> &str {
        &self.full_name
    }

    /// Takes the release architecture from the Windows package identity.
    #[cfg(windows)]
    pub(crate) fn release_architecture(&self) -> Result<&'static str> {
        // Windows package full names are
        // Name_Version_Architecture_ResourceId_PublisherId.
        match self.full_name.split('_').nth(2) {
            Some("x64") => Ok("x86_64"),
            Some("arm64") => Ok("aarch64"),
            _ => bail!(Unsupported, "unsupported Windows package architecture"),
        }
    }

    /// Writes the payload to a new file `path` through one eDMA splice.
    pub async fn write(&self, path: &Path) -> Result<u64> {
        // Open
        let options = FileOptions::default().create().truncate().write_only();
        let fd = builtins::fs::open_file(path, options).await?;

        // Splice
        let src = self.file.fd.as_raw_fd();
        let src_offset = self.offset.to_signed();
        let dst_offset = 0;
        let result = builtins::pipe::copy_piped(
            src,
            src_offset,
            fd.as_raw_fd(),
            dst_offset,
            self.bytes,
        )
        .await;

        // Close
        let fd = fd.into_raw_fd();
        let closed = builtins::pipe::close(fd).await;

        // Return
        let count = result?;
        closed?;
        Ok(count)
    }
}

#[cfg(test)]
mod cases {
    use alloc::{format, vec::Vec};

    use wasm_direct_core::{
        RuntimeBuilder, builtins,
        default::TryDefault,
        error::ErrorKind,
        fs::{self, File},
        path::PathBuf,
        primitive::U64Primitive,
    };

    use super::{MARK, Package};

    /// The full name of the package of the case.
    const FULL_NAME: &str = "HoKim.DataPond_0.1.0.0_x64__8wekyb3d8bbwe";

    /// The bytes of the payload of the case: above one splice of 64 KiB.
    const PAYLOAD: usize = 70_001;

    /// The period of the payload bytes, a prime, so a chunk written at
    /// another offset differs from the payload.
    const PERIOD: u8 = 251;

    /// The program bytes ahead of the payload.
    const PROGRAM: &[u8] = b"MZ program";

    /// The program of the case: the program bytes, a payload of `bytes`
    /// counted as `counted` in its metadata, the metadata measured as
    /// `digits`, and the mark `mark`.
    fn program(counted: usize, digits: Option<&str>, mark: &[u8]) -> Vec<u8> {
        let payload = (0..PERIOD).cycle().take(PAYLOAD);
        let metadata = format!(
            "{{\"bytes\":{counted},\"fullName\":\"{FULL_NAME}\",\"source\":\"https://get.mobilex.kr/downloads/blobs/0.blob\"}}"
        );
        let length = format!("{:016x}", metadata.len());
        let digits = digits.unwrap_or(&length);
        PROGRAM
            .iter()
            .copied()
            .chain(payload)
            .chain(metadata.bytes())
            .chain(digits.bytes())
            .chain(mark.iter().copied())
            .collect()
    }

    #[test]
    fn payload_of_a_program() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let root = PathBuf::try_new(".").unwrap();
            let path = root.join(".case-program.exe");
            let written = root.join(".case-package.msix");
            let cases = [
                (program(PAYLOAD, None, MARK), None),
                (PROGRAM.to_vec(), Some(ErrorKind::InvalidData)),
                (
                    program(PAYLOAD, None, b"DataPondPackage?"),
                    Some(ErrorKind::InvalidData),
                ),
                (
                    program(PAYLOAD, Some("00000000000000zz"), MARK),
                    Some(ErrorKind::InvalidData),
                ),
                (
                    program(PAYLOAD, Some("ffffffffffffffff"), MARK),
                    Some(ErrorKind::InvalidData),
                ),
                (
                    program(PAYLOAD + PROGRAM.len() + 1, None, MARK),
                    Some(ErrorKind::InvalidData),
                ),
            ];
            for (bytes, fault) in cases {
                let file = File::create(&path, false).await.unwrap();
                file.write_all(bytes).await.unwrap();
                file.close().await.unwrap();
                let package = Package::open(&path).await;
                match fault {
                    Some(kind) => {
                        assert_eq!(*package.err().unwrap().kind(), kind);
                    }
                    None => {
                        let package = package.unwrap();
                        assert_eq!(package.full_name(), FULL_NAME);
                        let count = package.write(&written).await.unwrap();
                        assert_eq!(count, PAYLOAD.to_u64());
                        let payload = fs::read(&written).await.unwrap();
                        let expected = program(PAYLOAD, None, MARK);
                        let start = PROGRAM.len();
                        assert_eq!(payload, expected[start..start + PAYLOAD]);
                    }
                }
                builtins::fs::unlink(&path).await.unwrap();
            }
            builtins::fs::unlink(&written).await.unwrap();
        });
    }
}
