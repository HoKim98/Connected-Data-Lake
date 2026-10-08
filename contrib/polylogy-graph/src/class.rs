//! Accelerator classes: the vendor facts polylogy schedules by, as data;
//! the DeviceClass of polylogy's claims.
//!
//! polylogy code names no vendor, device id, module or path of its own; a
//! class object carries them (`<state>/classes/*.json`, written by the
//! vendor's own tool such as `polytime-npu-claim --class`).

use alloc::{string::String, vec::Vec};

use serde::{Deserialize, Serialize};

use crate::{
    lease::Form,
    vertex::{KubeDevice, LinkState, PciInfo},
};

/// One kind of accelerator card.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct AcceleratorClass {
    /// The resource name a Kubernetes node advertises (`<vendor>/<model>`).
    pub name: String,
    /// PCI vendor id the class matches.
    pub vendor: u16,
    /// PCI device ids the class matches; empty matches every device of the
    /// vendor.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<u16>,
    /// PCI class code the class matches under `class_mask`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class_code: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class_mask: Option<u32>,
    /// Device memory per card.
    #[serde(default)]
    pub device_bytes: u64,
    /// Processing elements per hardware cluster (the architecture constant).
    #[serde(default)]
    pub cluster_width: u32,
    /// The attribute under the function's sysfs directory (or under its
    /// management class device) listing one line per processing element.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub occupancy: Option<String>,
    /// The class directory under `/sys/class` holding one management device
    /// per bound function.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub management_class: Option<String>,
    /// The attribute of a management device that names its PCI function;
    /// absent reads the management device's `device` link.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub management_function: Option<String>,
    /// The attribute of a management device that reports its health.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_attribute: Option<String>,
    /// The reading of `health_attribute` a healthy card shows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub healthy: Option<String>,
    /// The kernel module serving the class in host mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<ModuleSpec>,
    /// The PCIe link a healthy card trains to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_link: Option<LinkState>,
    /// Whether cards move data card to card over PCIe.
    #[serde(default)]
    pub peer_dma: bool,
    /// Locks other tools take on these cards; a lease takes them too.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_locks: Vec<ExternalLock>,
    /// Milliseconds a bound function takes to show its management device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready_wait_ms: Option<u64>,
    /// Further extended-resource names Kubernetes nodes advertise the class
    /// under, besides `name`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kube_resources: Vec<String>,
    /// DRA drivers whose ResourceSlice devices belong to the class.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dra_drivers: Vec<String>,
    /// DRA DeviceClass names that select the class.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub device_classes: Vec<String>,
    /// The runtime backend that drives the class (`rngd`, `ptx`, `host`);
    /// the planner places work on the classes that name one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// The forms a group of the class runs in; empty takes every form.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forms: Vec<Form>,
    /// The most devices one peer group holds; a larger group splits into
    /// peer groups that exchange through the host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_group_limit: Option<u32>,
    /// The management-device attributes the driver publishes as the device
    /// record a lease snapshots.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub record_attributes: Vec<String>,
}

impl AcceleratorClass {
    /// Whether one PCI function belongs to this class.
    pub fn matches(&self, pci: &PciInfo) -> bool {
        let class = match (self.class_code, self.class_mask) {
            (Some(code), Some(mask)) => pci.class & mask == code & mask,
            (Some(code), None) => pci.class == code,
            (None, _) => true,
        };
        pci.vendor == self.vendor
            && (self.devices.is_empty() || self.devices.contains(&pci.device))
            && class
    }

    /// Whether one Kubernetes device belongs to this class: a unit of the
    /// extended resource the class names, or a device a DRA driver of the
    /// class publishes.
    pub fn matches_kube(&self, device: &KubeDevice) -> bool {
        let resource = device.resource.as_deref().is_some_and(|resource| {
            resource == self.name
                || self.kube_resources.iter().any(|name| name == resource)
        });
        let driver = device.driver.as_deref().is_some_and(|driver| {
            self.dra_drivers.iter().any(|name| name == driver)
        });
        resource || driver
    }

    /// Whether a group of the class runs in one form.
    pub fn runs_in(&self, form: Form) -> bool {
        self.forms.is_empty() || self.forms.contains(&form)
    }

    /// The cards a footprint needs at least.
    pub fn cards_for(&self, footprint_bytes: u64) -> u32 {
        if self.device_bytes == 0 || footprint_bytes == 0 {
            return 1;
        }
        let cards = footprint_bytes.div_ceil(self.device_bytes);
        u32::try_from(cards).unwrap_or(u32::MAX).max(1)
    }
}

/// The kernel module a class binds in host mode.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ModuleSpec {
    pub name: String,
    /// The module object to load (`finit_module` through `insmod`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// A parameter only the own build of the module carries; a loaded module
    /// that lacks it is a foreign one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub own_parameter: Option<String>,
    /// `name=value` parameters given at load.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parameters: Vec<String>,
    /// The kernel release the module file builds for (the release word of
    /// its `vermagic`); a machine running another release takes the class
    /// in a VM alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vermagic: Option<String>,
}

/// A lock another tool takes on the class's cards.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ExternalLock {
    pub path: String,
    #[serde(flatten)]
    pub protocol: LockProtocol,
}

/// How a lock is taken.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "protocol", rename_all = "snake_case")]
pub enum LockProtocol {
    /// `mkdir` takes it, `rm -rf` gives it back; the owner name sits in a
    /// file inside the directory.
    Mkdir {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        owner_file: Option<String>,
    },
    /// An exclusive `flock` on the file.
    Flock,
}
