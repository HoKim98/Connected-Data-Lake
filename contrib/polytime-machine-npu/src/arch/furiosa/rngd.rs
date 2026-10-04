//! RNGD device identity used by architecture discovery.

pub const MANAGEMENT_CLASS: &str = "rngd_mgmt";
pub const HEALTH_ATTRIBUTE: &str = "device_state";
/// The reading of [`HEALTH_ATTRIBUTE`] on a healthy card.
pub const HEALTHY: &str = "0";
/// PCI device id of an RNGD physical function.
pub const PCI_DEVICE_ID: u16 = 0x0001;
/// The kernel module and driver name that serves RNGD functions.
pub const MODULE: &str = "furiosa_rngd";
/// The parameter only the own build of [`MODULE`] carries.
pub const OWN_PARAMETER: &str = "io_metrics";
/// The management-device attribute listing one line per processing element,
/// `0` for an idle one.
pub const OCCUPANCY: &str = "pe_occupancy";
/// The management-device attribute naming the PCI function behind it.
pub const BUSNAME: &str = "busname";
/// Processing elements of one hardware cluster; PE groups follow it.
pub const CLUSTER_PES: u32 = 4;
