use ::alloc::{ffi::CString, format, vec};
use ::core::ffi::CStr;

use ::wasm_direct_core::error::{Error, ErrorKind};

use crate::{Architecture, Command, Limits, Result};

/// Execution engine selected explicitly, without silent hardware fallback.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum Acceleration {
    #[default]
    Tcg,
    Kvm,
}

/// How the board receives the program to boot.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Boot<'a> {
    /// Linux Image, a multiboot image, or a board-supported bare-metal ELF.
    Kernel {
        image: &'a CStr,
        initrd: Option<&'a CStr>,
        append: Option<&'a CStr>,
    },
    /// A complete raw boot disk. Writes are kept in a temporary snapshot.
    Disk { image: &'a CStr },
    /// Firmware supplied directly to the board.
    Firmware { image: &'a CStr },
}

/// A complete emulated board, including bare-metal and Linux kernel boot.
///
/// Device models and passthrough are explicitly supplied as QEMU `-device`
/// arguments. A device target still needs its own driver, firmware and runtime
/// inside the guest; a CPU emulator does not supply CUDA, DPA, P4 or FPGA
/// hardware merely because it can boot their host operating system.
#[derive(Clone, Debug)]
pub struct System<'a> {
    pub architecture: Architecture,
    pub executable: Option<&'a CStr>,
    pub board: Option<&'a CStr>,
    pub cpu: Option<&'a CStr>,
    pub acceleration: Acceleration,
    pub memory_mib: u32,
    pub processors: u16,
    pub boot: Boot<'a>,
    /// Additional firmware selection, including `none` for bare-metal virt.
    pub bios: Option<&'a CStr>,
    /// Enables QEMU's native semihosting transport for bare-metal guests.
    pub semihosting: bool,
    pub devices: &'a [&'a CStr],
    /// Additional QEMU arguments, already split into individual arguments.
    /// This admits board-specific networking, VFIO, shared memory and tracing.
    pub arguments: &'a [&'a CStr],
    pub environment: &'a [&'a CStr],
    pub input: &'a [u8],
    pub limits: Limits,
}

impl System<'_> {
    /// Constructs a headless board command. Device selection stays explicit.
    #[inline]
    pub fn command(&self) -> Result<Command> {
        if self.memory_mib == 0 || self.processors == 0 {
            return Err(Error::from_kind(ErrorKind::InvalidInput));
        }
        let mut arguments = vec![
            CString::from(c"-machine"),
            self.board.unwrap_or(self.architecture.board()).into(),
            CString::from(c"-accel"),
            CString::from(match self.acceleration {
                Acceleration::Tcg => c"tcg",
                Acceleration::Kvm => c"kvm",
            }),
            CString::from(c"-display"),
            CString::from(c"none"),
            CString::from(c"-monitor"),
            CString::from(c"none"),
            CString::from(c"-serial"),
            CString::from(c"stdio"),
            CString::from(c"-no-reboot"),
            CString::from(c"-nic"),
            CString::from(c"none"),
            CString::from(c"-m"),
            CString::new(format!("{}", self.memory_mib))
                .map_err(|_| Error::from_kind(ErrorKind::InvalidInput))?,
            CString::from(c"-smp"),
            CString::new(format!("{}", self.processors))
                .map_err(|_| Error::from_kind(ErrorKind::InvalidInput))?,
        ];
        arguments.extend([
            CString::from(c"-cpu"),
            self.cpu.unwrap_or(self.architecture.system_cpu()).into(),
        ]);
        if let Some(bios) = self.bios {
            arguments.extend([CString::from(c"-bios"), bios.into()]);
        }
        match self.boot {
            Boot::Kernel {
                image,
                initrd,
                append,
            } => {
                arguments.extend([CString::from(c"-kernel"), image.into()]);
                if let Some(initrd) = initrd {
                    arguments
                        .extend([CString::from(c"-initrd"), initrd.into()]);
                }
                if let Some(append) = append {
                    arguments
                        .extend([CString::from(c"-append"), append.into()]);
                }
            }
            Boot::Disk { image } => {
                let mut drive = b"format=raw,file=".to_vec();
                for byte in image.to_bytes() {
                    drive.push(*byte);
                    if *byte == b',' {
                        drive.push(*byte);
                    }
                }
                arguments.extend([
                    CString::from(c"-snapshot"),
                    CString::from(c"-drive"),
                    CString::new(drive).map_err(|_| {
                        Error::from_kind(ErrorKind::InvalidInput)
                    })?,
                ]);
            }
            Boot::Firmware { image } => {
                if self.bios.is_some() {
                    return Err(Error::from_kind(ErrorKind::InvalidInput));
                }
                arguments.extend([CString::from(c"-bios"), image.into()]);
            }
        }
        if self.semihosting {
            arguments.extend([
                CString::from(c"-semihosting-config"),
                CString::from(c"enable=on,target=native"),
            ]);
        }
        for device in self.devices {
            arguments
                .extend([CString::from(c"-device"), CString::from(*device)]);
        }
        arguments.extend(
            self.arguments
                .iter()
                .map(|argument| CString::from(*argument)),
        );
        Ok(Command {
            executable: self
                .executable
                .unwrap_or(self.architecture.system_executable())
                .into(),
            arguments,
            environment: self
                .environment
                .iter()
                .map(|entry| CString::from(*entry))
                .collect(),
            input: self.input.into(),
            limits: self.limits,
        })
    }
}
