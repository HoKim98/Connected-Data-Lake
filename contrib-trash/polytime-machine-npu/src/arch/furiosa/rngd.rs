//! RNGD device identity used by architecture discovery.

#[cfg(all(feature = "linux", target_os = "linux"))]
pub(crate) use crate::consts::arch::furiosa::rngd::{
    BOOT_LAYOUT_OBJECT, BOOT_LAYOUTS, BUSNAME, HEALTH_ATTRIBUTE, HEALTHY,
    MANAGEMENT_CLASS, MODULE, OCCUPANCY, OWN_PARAMETER, PCI_DEVICE_ID,
};
pub(crate) use crate::consts::arch::furiosa::rngd::{
    CLUSTER_PES, COUNTER_HZ, SCM_BYTES, SLICES, TASK_ABI, TASK_CELL_PAGE,
    TASK_CELLS,
};
/// The `boot_layout` descriptor of `release` the architecture carries.
#[cfg(all(feature = "linux", target_os = "linux"))]
pub(crate) fn boot_layout(release: &str) -> Option<&'static str> {
    BOOT_LAYOUTS.iter().copied().find(|layout| {
        layout
            .split_whitespace()
            .next()
            .and_then(|word| word.strip_prefix("release="))
            .is_some_and(|known| release.starts_with(known))
    })
}

/// The task ABI cells as a firmware table.
#[cfg(feature = "std")]
pub(crate) fn firmware_table() -> crate::target::FirmwareTable {
    crate::target::FirmwareTable {
        release: String::from(TASK_ABI),
        page: TASK_CELL_PAGE,
        slots: TASK_CELLS
            .iter()
            .map(|(name, offset)| ((*name).to_owned(), *offset))
            .collect(),
    }
}

/// The attributes the RNGD architecture contributes to a target; the
/// device record adds memory sizes, PE counts and its firmware release.
#[cfg(feature = "std")]
pub(crate) fn attributes() -> crate::target::Attributes {
    let mut out = crate::target::Attributes::new();
    out.insert(String::from("kind"), String::from("npu"));
    out.insert(String::from("cluster_width"), CLUSTER_PES.to_string());
    out.insert(String::from("firmware_slots"), firmware_table().text());
    out.insert(
        String::from("memory.scm"),
        format!("bytes={SCM_BYTES:#x} level=0 alignment=32"),
    );
    out.insert(String::from("counter_hz"), COUNTER_HZ.to_string());
    out.insert(
        String::from("unit.dpe"),
        format!("kind=matrix count={SLICES}"),
    );
    out.insert(
        String::from("unit.vector"),
        format!("kind=vector count={SLICES}"),
    );
    out.insert(
        String::from("unit.dma"),
        String::from("kind=transfer count=1"),
    );
    out.insert(
        String::from("unit.core"),
        String::from("kind=scalar count=1"),
    );
    out
}

/// The RNGD target from the architecture alone.
#[cfg(feature = "std")]
pub(crate) fn target() -> crate::target::Target {
    crate::target::Target::from_attributes(&attributes()).unwrap_or_default()
}
