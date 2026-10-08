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
/// Tensor slices of one processing element, each with its matrix (DPE)
/// and vector unit.
pub const SLICES: u32 = 64;
/// PE-local scratch memory (SCM) bytes of one processing element.
pub const SCM_BYTES: u64 = 0x10_0000;
/// Ticks per second of the PE's CNTVCT counter; CNTFRQ reads 0 on the PE.
pub const COUNTER_HZ: u64 = 25_000_000;
/// Page of the PE task ABI cells: the firmware, or the own PE runtime,
/// keeps one service pointer or value in each cell (PE_CALLBACK_ABI.md).
pub const TASK_CELL_PAGE: u64 = 0xf_b000;
/// Name and page offset of each task ABI cell.
pub const TASK_CELLS: [(&str, u64); 10] = [
    ("peers", 0x4f80),
    ("clock_ready", 0x4f88),
    ("peer_dma", 0x4f90),
    ("profile_event", 0x4f98),
    ("profile_level", 0x4fa0),
    ("task_error", 0x4fb8),
    ("yield", 0x4fc0),
    ("profile_begin", 0x4fc8),
    ("profile_mark", 0x4fd0),
    ("tuc_hook", 0x4ff8),
];
/// The task ABI the cells belong to; a firmware release that moves a cell
/// publishes its own table in the device record.
pub const TASK_ABI: &str = "pe-task";

/// The `boot_layout` descriptors of the management firmware releases whose
/// PE control tables the architecture knows: where each release keeps the
/// silicon word, the NEC, PE state, reserved-slice, PEC, core and SRAM
/// resource tables, and the PEC enable word. A card of another release takes
/// its descriptor from the store ([`BOOT_LAYOUT_OBJECT`]).
pub const BOOT_LAYOUTS: [&str; 2] = [
    "release=2026.2.2 silicon=0x834250 nec=0x834268 state=0x838178 reserved=0x836f80 pec=0x836d70 core=0x836db8 \
     sram_resource=0x836e00 pec_enable=0xc0000f",
    "release=2026.3.0 silicon=0x833250 nec=0x833268 state=0x8370d0 reserved=0x835ed8 pec=0x835cb8 core=0x835d00 \
     sram_resource=0x835d58 pec_enable=0xc00007",
];

/// The store file a release's `boot_layout` descriptor lives in, with
/// `{release}` standing for the firmware release.
pub const BOOT_LAYOUT_OBJECT: &str = "firmware/rngd/{release}/boot_layout";

/// The `boot_layout` descriptor of `release` the architecture carries.
pub fn boot_layout(release: &str) -> Option<&'static str> {
    BOOT_LAYOUTS.iter().copied().find(|layout| {
        layout.split_whitespace().next().and_then(|word| word.strip_prefix("release="))
            .is_some_and(|known| release.starts_with(known))
    })
}

/// The task ABI cells as a firmware table.
#[cfg(feature = "std")]
pub fn firmware_table() -> crate::target::FirmwareTable {
    crate::target::FirmwareTable {
        release: String::from(TASK_ABI),
        page: TASK_CELL_PAGE,
        slots: TASK_CELLS.iter().map(|(name, offset)| ((*name).to_owned(), *offset)).collect(),
    }
}

/// The attributes the RNGD architecture contributes to a target; the
/// device record adds memory sizes, PE counts and its firmware release.
#[cfg(feature = "std")]
pub fn attributes() -> crate::target::Attributes {
    let mut out = crate::target::Attributes::new();
    out.insert(String::from("kind"), String::from("npu"));
    out.insert(String::from("cluster_width"), CLUSTER_PES.to_string());
    out.insert(String::from("firmware_slots"), firmware_table().text());
    out.insert(String::from("memory.scm"), format!("bytes={SCM_BYTES:#x} level=0 alignment=32"));
    out.insert(String::from("counter_hz"), COUNTER_HZ.to_string());
    out.insert(String::from("unit.dpe"), format!("kind=matrix count={SLICES}"));
    out.insert(String::from("unit.vector"), format!("kind=vector count={SLICES}"));
    out.insert(String::from("unit.dma"), String::from("kind=transfer count=1"));
    out.insert(String::from("unit.core"), String::from("kind=scalar count=1"));
    out
}

/// The RNGD target from the architecture alone.
#[cfg(feature = "std")]
pub fn target() -> crate::target::Target {
    crate::target::Target::from_attributes(&attributes()).unwrap_or_default()
}
