//! Vertex ids built from discovered identity.
//!
//! Every producer of a graph fragment (the sysfs walk, the SNMP crawl, a
//! probe inside a VM) names a vertex through these constructors, so two
//! fragments that observe the same object carry the same id and
//! [`crate::Graph::merge`] joins them. The machine key is the content of
//! `/etc/machine-id`.

use alloc::{format, string::String};

/// The machine itself.
#[inline]
pub fn machine(machine: &str) -> String {
    format!("machine:{machine}")
}

/// One NUMA node of a machine.
#[inline]
pub fn numa(machine: &str, node: u32) -> String {
    format!("numa:{machine}/{node}")
}

/// One memory tier attached to a NUMA node.
#[inline]
pub fn memory(machine: &str, node: u32, tier: &str) -> String {
    format!("memory:{machine}/{node}/{tier}")
}

/// One PCI host bridge, named by its `pci<domain>:<bus>` directory.
#[inline]
pub fn root_complex(machine: &str, domain: &str) -> String {
    format!("rc:{machine}/{domain}")
}

/// One PCI function (a port or an endpoint) by its BDF.
#[inline]
pub fn pci(machine: &str, bdf: &str) -> String {
    format!("pci:{machine}/{bdf}")
}

/// One IOMMU group.
#[inline]
pub fn iommu_group(machine: &str, group: u32) -> String {
    format!("iommu:{machine}/{group}")
}

/// One loaded kernel module.
#[inline]
pub fn module(machine: &str, name: &str) -> String {
    format!("module:{machine}/{name}")
}

/// One class device under `/sys/class/<class>/<name>`.
#[inline]
pub fn class_device(machine: &str, class: &str, name: &str) -> String {
    format!("class:{machine}/{class}/{name}")
}

/// One network interface by its kernel name.
#[inline]
pub fn net_interface(machine: &str, name: &str) -> String {
    format!("if:{machine}/{name}")
}

/// One InfiniBand port.
#[inline]
pub fn ib_port(machine: &str, device: &str, port: u32) -> String {
    format!("ib:{machine}/{device}/{port}")
}

/// One network switch by its LLDP chassis id.
#[inline]
pub fn switch(chassis: &str) -> String {
    format!("switch:{chassis}")
}

/// One switch port by its LLDP chassis id and port id.
#[inline]
pub fn switch_port(chassis: &str, port: &str) -> String {
    format!("switch:{chassis}/{port}")
}

/// One virtual machine by its SMBIOS uuid, which equals its lease id.
#[inline]
pub fn vm(uuid: &str) -> String {
    format!("vm:{uuid}")
}

/// The alias a MAC address joins fragments by.
#[inline]
pub fn mac_alias(mac: &str) -> String {
    format!("mac:{}", normalize_mac(mac))
}

/// The alias an LLDP chassis id joins fragments by.
#[inline]
pub fn chassis_alias(chassis: &str) -> String {
    format!("chassis:{chassis}")
}

/// The alias an address on an interface joins fragments by.
#[inline]
pub fn address_alias(address: &str) -> String {
    format!("addr:{address}")
}

/// A MAC address in lowercase colon form, whatever separator it came with.
pub fn normalize_mac(mac: &str) -> String {
    let digits: String = mac
        .chars()
        .filter(char::is_ascii_hexdigit)
        .map(|digit| digit.to_ascii_lowercase())
        .collect();
    let mut out = String::with_capacity(digits.len() + digits.len() / 2);
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && index % 2 == 0 {
            out.push(':');
        }
        out.push(digit);
    }
    out
}
