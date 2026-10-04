//! The action table: every hardware change polylogy makes.
//!
//! Each action reads the state it changes, writes only when the state
//! differs from the target, and reads the state again afterwards. The
//! [`Outcome`] carries both readings, so a repeated action answers
//! `changed: false` with equal readings.

use alloc::{format, string::String, vec::Vec};

use serde::{Deserialize, Serialize};
use wasm_direct_core::error::ErrorKind;

use crate::fault::{Result, bail};
use crate::{
    attr,
    config::Config,
    kmod,
    pci::{self, Binding},
};

/// DPC Status: trigger status and interrupt status, both write-one-to-clear.
const DPC_STATUS_W1C: u16 = 0x0009;
/// ACS Control bits that an ACS Capability register may grant.
const ACS_BITS: u16 = 0x007f;

/// One hardware change.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case", rename_all_fields = "camelCase")]
pub enum Action {
    /// Binds a function to a driver.
    Bind { function: String, driver: String },
    /// Unbinds a function from its driver.
    Unbind { function: String },
    /// Sets or clears `driver_override`.
    Override {
        function: String,
        driver: Option<String>,
    },
    /// Asks the PCI core to probe a function against every driver.
    Probe { function: String },
    /// Sets PCI automatic probing.
    Autoprobe { enabled: bool },
    /// Resets an unbound function through its reset method.
    Reset { function: String },
    /// Removes a function from the PCI core.
    Remove { function: String },
    /// Rescans every PCI bus.
    Rescan,
    /// Sets the memory and I/O decode enable of a function.
    Enable { function: String, enabled: bool },
    /// Clears latched Downstream Port Containment status of a port.
    DpcClear { function: String },
    /// Sets and clears ACS Control bits of a port.
    Acs {
        function: String,
        set: u16,
        clear: u16,
    },
    /// Loads a module file with automatic probing paused.
    Insmod { path: String, params: Vec<String> },
    /// Loads a module by name with automatic probing paused.
    Modprobe { module: String, params: Vec<String> },
    /// Unloads a module.
    Rmmod { module: String },
}

/// The readings around one action.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Outcome {
    /// The action.
    pub action: Action,
    /// The state before.
    pub before: String,
    /// The state after.
    pub after: String,
    /// The action wrote to the hardware.
    pub changed: bool,
}

fn show_binding(binding: &Binding) -> String {
    format!(
        "driver={} override={}",
        binding.driver.as_deref().unwrap_or("-"),
        binding.driver_override.as_deref().unwrap_or("-"),
    )
}

impl Action {
    /// Applies the action and reads the state back.
    pub async fn apply(&self, config: &Config) -> Result<Outcome> {
        let (before, after, changed) = match self {
            Self::Bind { function, driver } => {
                bind(config, function, driver).await?
            }
            Self::Unbind { function } => unbind(config, function).await?,
            Self::Override { function, driver } => {
                set_override(config, function, driver.as_deref()).await?
            }
            Self::Probe { function } => probe(config, function).await?,
            Self::Autoprobe { enabled } => {
                let before = kmod::autoprobe(config).await?;
                if before != *enabled {
                    kmod::set_autoprobe(config, *enabled).await?;
                }
                let after = kmod::autoprobe(config).await?;
                (format!("{before}"), format!("{after}"), before != after)
            }
            Self::Reset { function } => reset(config, function).await?,
            Self::Remove { function } => {
                let device = config.device(function);
                if !attr::exists(&device).await {
                    (String::from("absent"), String::from("absent"), false)
                } else {
                    attr::write(&format!("{device}/remove"), b"1").await?;
                    let after = if attr::exists(&device).await {
                        "present"
                    } else {
                        "absent"
                    };
                    (String::from("present"), String::from(after), true)
                }
            }
            Self::Rescan => {
                let before = pci::addresses(config).await?.len();
                attr::write(&format!("{}/bus/pci/rescan", config.sysfs), b"1")
                    .await?;
                let after = pci::addresses(config).await?.len();
                (
                    format!("{before} functions"),
                    format!("{after} functions"),
                    true,
                )
            }
            Self::Enable { function, enabled } => {
                enable(config, function, *enabled).await?
            }
            Self::DpcClear { function } => dpc_clear(config, function).await?,
            Self::Acs {
                function,
                set,
                clear,
            } => acs(config, function, *set, *clear).await?,
            Self::Insmod { path, params } => {
                let module = kmod::module_name(path);
                let changed = kmod::insmod(config, path, params).await?;
                module_readings(config, &module, changed).await
            }
            Self::Modprobe { module, params } => {
                let changed = kmod::modprobe(config, module, params).await?;
                module_readings(config, &kmod::module_name(module), changed)
                    .await
            }
            Self::Rmmod { module } => {
                let changed = kmod::rmmod(config, module).await?;
                let after = if kmod::loaded(config, module).await {
                    "resident"
                } else {
                    "absent"
                };
                let before = if changed { "resident" } else { after };
                (String::from(before), String::from(after), changed)
            }
        };
        Ok(Outcome {
            action: self.clone(),
            before,
            after,
            changed,
        })
    }
}

async fn module_readings(
    config: &Config,
    module: &str,
    changed: bool,
) -> (String, String, bool) {
    let after = if kmod::loaded(config, module).await {
        "resident"
    } else {
        "absent"
    };
    let before = if changed { "absent" } else { after };
    (String::from(before), String::from(after), changed)
}

async fn bind(
    config: &Config,
    function: &str,
    driver: &str,
) -> Result<(String, String, bool)> {
    let before = pci::binding(config, function).await?;
    if before.driver.as_deref() == Some(driver) {
        let text = show_binding(&before);
        return Ok((text.clone(), text, false));
    }
    if let Some(current) = &before.driver {
        bail!(ResourceBusy, "{function} is bound to {current}");
    }
    attr::write(
        &format!("{}/bind", config.driver(driver)),
        function.as_bytes(),
    )
    .await?;
    let after = pci::binding(config, function).await?;
    if after.driver.as_deref() != Some(driver) {
        bail!(
            Other,
            "{function} reads {} after binding {driver}",
            show_binding(&after)
        );
    }
    Ok((show_binding(&before), show_binding(&after), true))
}

async fn unbind(
    config: &Config,
    function: &str,
) -> Result<(String, String, bool)> {
    let before = pci::binding(config, function).await?;
    if before.driver.is_none() {
        let text = show_binding(&before);
        return Ok((text.clone(), text, false));
    }
    let device = config.device(function);
    attr::write(&format!("{device}/driver/unbind"), function.as_bytes())
        .await?;
    let after = pci::binding(config, function).await?;
    if after.driver.is_some() {
        bail!(
            Other,
            "{function} reads {} after unbind",
            show_binding(&after)
        );
    }
    Ok((show_binding(&before), show_binding(&after), true))
}

async fn set_override(
    config: &Config,
    function: &str,
    driver: Option<&str>,
) -> Result<(String, String, bool)> {
    let before = pci::binding(config, function).await?;
    if before.driver_override.as_deref() == driver {
        let text = show_binding(&before);
        return Ok((text.clone(), text, false));
    }
    let value = driver.map_or_else(|| String::from("\n"), String::from);
    let device = config.device(function);
    attr::write(&format!("{device}/driver_override"), value.as_bytes()).await?;
    let after = pci::binding(config, function).await?;
    if after.driver_override.as_deref() != driver {
        bail!(
            Other,
            "{function} reads {} after override",
            show_binding(&after)
        );
    }
    Ok((show_binding(&before), show_binding(&after), true))
}

async fn probe(
    config: &Config,
    function: &str,
) -> Result<(String, String, bool)> {
    let before = pci::binding(config, function).await?;
    if before.driver.is_some() {
        let text = show_binding(&before);
        return Ok((text.clone(), text, false));
    }
    let path = format!("{}/bus/pci/drivers_probe", config.sysfs);
    match attr::write(&path, function.as_bytes()).await {
        Ok(()) => {}
        // The PCI core answers ENODEV/EINVAL when every driver declines the
        // function; the reading below reports the unbound state.
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::InvalidInput | ErrorKind::NotFound
            ) => {}
        Err(error) => return Err(error),
    }
    let after = pci::binding(config, function).await?;
    let changed = after != before;
    Ok((show_binding(&before), show_binding(&after), changed))
}

async fn reset(
    config: &Config,
    function: &str,
) -> Result<(String, String, bool)> {
    let binding = pci::binding(config, function).await?;
    if let Some(driver) = &binding.driver {
        bail!(
            ResourceBusy,
            "{function} is bound to {driver}; reset takes an unbound function"
        );
    }
    let device = config.device(function);
    let method = attr::text_opt(&format!("{device}/reset_method"))
        .await?
        .unwrap_or_default();
    let before = link_text(config, function).await;
    attr::write(&format!("{device}/reset"), b"1").await?;
    let after = link_text(config, function).await;
    Ok((
        format!("method={method} {before}"),
        format!("method={method} {after}"),
        true,
    ))
}

async fn link_text(config: &Config, function: &str) -> String {
    match pci::config_space(config, function).await {
        Ok(space) => {
            let command = pci::word(&space, 0x04).unwrap_or(0);
            match pci::link(&space) {
                Some((speed, width)) => {
                    format!("command={command:#06x} gen{speed} x{width}")
                }
                None => format!("command={command:#06x}"),
            }
        }
        Err(error) => format!("config {error}"),
    }
}

async fn enable(
    config: &Config,
    function: &str,
    enabled: bool,
) -> Result<(String, String, bool)> {
    let path = format!("{}/enable", config.device(function));
    let before = attr::text(&path).await? != "0";
    if before != enabled {
        attr::write(&path, if enabled { b"1" } else { b"0" }).await?;
    }
    let after = attr::text(&path).await? != "0";
    Ok((format!("{before}"), format!("{after}"), before != after))
}

async fn dpc_clear(
    config: &Config,
    function: &str,
) -> Result<(String, String, bool)> {
    let space = pci::config_space(config, function).await?;
    let Some(dpc) = pci::find(&space, pci::EXT_DPC, true) else {
        bail!(Unsupported, "{function} lacks a DPC capability");
    };
    let status_at = dpc + 8;
    let Some(before) = pci::word(&space, status_at) else {
        bail!(
            InvalidData,
            "{function} DPC status at {status_at:#x} lies past config"
        );
    };
    let latched = before & DPC_STATUS_W1C;
    if latched != 0 {
        pci::write_word(config, function, status_at, latched).await?;
    }
    let space = pci::config_space(config, function).await?;
    let after = pci::word(&space, status_at).unwrap_or(u16::MAX);
    if after & DPC_STATUS_W1C != 0 {
        bail!(
            Other,
            "{function} DPC status reads {after:#06x} after clearing"
        );
    }
    Ok((
        format!("dpc@{dpc:#x} status={before:#06x}"),
        format!("dpc@{dpc:#x} status={after:#06x}"),
        latched != 0,
    ))
}

async fn acs(
    config: &Config,
    function: &str,
    set: u16,
    clear: u16,
) -> Result<(String, String, bool)> {
    let space = pci::config_space(config, function).await?;
    let Some(at) = pci::find(&space, pci::EXT_ACS, true) else {
        bail!(Unsupported, "{function} lacks an ACS capability");
    };
    let (Some(capability), Some(before)) =
        (pci::word(&space, at + 4), pci::word(&space, at + 6))
    else {
        bail!(InvalidData, "{function} ACS registers lie past config");
    };
    let granted = capability & ACS_BITS;
    if set & !granted != 0 {
        bail!(
            Unsupported,
            "{function} ACS capability {capability:#06x} lacks {set:#06x}"
        );
    }
    let target = (before | set) & !clear;
    if target != before {
        pci::write_word(config, function, at + 6, target).await?;
    }
    let space = pci::config_space(config, function).await?;
    let after = pci::word(&space, at + 6).unwrap_or(u16::MAX);
    if after != target {
        bail!(
            Other,
            "{function} ACS control reads {after:#06x}, target {target:#06x}"
        );
    }
    Ok((
        format!("acs@{at:#x} cap={capability:#06x} ctl={before:#06x}"),
        format!("acs@{at:#x} cap={capability:#06x} ctl={after:#06x}"),
        target != before,
    ))
}
