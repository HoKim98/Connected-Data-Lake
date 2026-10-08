//! Read-only driver discovery, including PCI passthrough inside Linux guests.

use super::{Architecture, PCI_VENDOR_ID};
use crate::{
    Error, Result,
    pci::{Address, Identity},
};
use std::{
    fs,
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    pub architecture: Architecture,
    pub index: u8,
    pub address: Address,
    pub identity: Identity,
    /// A virtual function's parent, when the guest exposes that relationship.
    pub physical_function: Option<Address>,
}

fn read(path: &Path) -> Result<String> {
    fs::read_to_string(path).map_err(|source| Error::Io {
        path: path.into(),
        source,
    })
}

impl Device {
    /// Probe a specific driver instance. `sysfs` is `/sys` on a host and the
    /// mounted sysfs inside a guest.
    pub fn probe(
        sysfs: &Path,
        architecture: Architecture,
        index: u8,
    ) -> Result<Self> {
        let mgmt = sysfs
            .join("class")
            .join(architecture.management_class())
            .join(architecture.management_name(index));
        if read(&mgmt.join("platform_type"))?.trim() != "FuriosaAI" {
            return Err(Error::Invalid(
                "management device names a platform other than FuriosaAI",
            ));
        }
        // RNGD reports an error flag (0 = OK); Warboy reports alive (1).
        let ready = match architecture {
            Architecture::Warboy => "1",
            Architecture::Rngd => "0",
        };
        if read(&mgmt.join(architecture.health_attribute()))?.trim() != ready {
            return Err(Error::Unavailable(
                "Furiosa device reports an unhealthy state",
            ));
        }
        let address = read(&mgmt.join("busname"))?
            .trim()
            .parse::<Address>()
            .map_err(|_| Error::Invalid("invalid Furiosa PCI bus address"))?;
        let pci = sysfs.join("bus/pci/devices").join(address.to_string());
        let config_path = pci.join("config");
        // Linux gives a user other than root the 64-byte header of the
        // config space.
        let mut config = [0; 64];
        use std::io::Read;
        fs::File::open(&config_path)
            .and_then(|mut file| file.read_exact(&mut config))
            .map_err(|source| Error::Io {
                path: config_path,
                source,
            })?;
        let identity = Identity::from_config(&config)
            .ok_or(Error::Invalid("invalid PCI endpoint header"))?;
        if identity.vendor != PCI_VENDOR_ID {
            return Err(Error::Invalid(
                "PCI endpoint carries a vendor other than FuriosaAI",
            ));
        }
        // A physfn link names the physical function of a VF; a VF passed
        // through to a guest may lack the link, so `None` covers both kinds.
        let physfn = pci.join("physfn");
        let physical_function = match fs::read_link(&physfn) {
            Ok(path) => Some(
                path.file_name()
                    .and_then(|name| name.to_str())
                    .and_then(|name| name.parse().ok())
                    .ok_or(Error::Invalid(
                        "invalid PCI physical-function link",
                    ))?,
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(source) => {
                return Err(Error::Io {
                    path: physfn,
                    source,
                });
            }
        };
        ::wasm_direct_core::tracing::debug!(architecture = architecture.name(), index, %address,
            "discovered Furiosa NPU");
        Ok(Self {
            architecture,
            index,
            address,
            identity,
            physical_function,
        })
    }
}

/// Lists driver instances in deterministic architecture/index order.
/// Missing driver classes mean no devices, while broken instances are errors.
pub fn discover(sysfs: &Path) -> Result<Vec<Device>> {
    let mut devices = Vec::new();
    for architecture in [Architecture::Warboy, Architecture::Rngd] {
        let class = sysfs.join("class").join(architecture.management_class());
        let entries = match fs::read_dir(&class) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                continue;
            }
            Err(source) => {
                return Err(Error::Io {
                    path: class,
                    source,
                });
            }
        };
        let mut indices = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|source| Error::Io {
                path: class.clone(),
                source,
            })?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            let index = match architecture {
                Architecture::Warboy => name
                    .strip_prefix("npu")
                    .and_then(|s| s.strip_suffix("_mgmt")),
                Architecture::Rngd => name
                    .strip_prefix("rngd!npu")
                    .and_then(|s| s.strip_suffix("mgmt")),
            };
            if let Some(index) = index {
                let index = index.parse::<u8>().map_err(|_| {
                    Error::Invalid("invalid NPU management index")
                })?;
                if name != architecture.management_name(index) {
                    return Err(Error::Invalid(
                        "non-canonical NPU management name",
                    ));
                }
                indices.push(index);
            }
        }
        indices.sort_unstable();
        for index in indices {
            devices.push(Device::probe(sysfs, architecture, index)?);
        }
    }
    Ok(devices)
}

/// The device node directory of the driver, read only: VFIO binding and PCI
/// state stay with their owners.
pub(crate) fn device_directory(
    devfs: &Path,
    architecture: Architecture,
) -> PathBuf {
    match architecture {
        Architecture::Warboy => devfs.into(),
        Architecture::Rngd => devfs.join("rngd"),
    }
}
