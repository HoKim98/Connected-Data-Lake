//! VFIO handover of single-member IOMMU groups and the return to the
//! previous binding.

use alloc::{format, string::String, vec::Vec};

use wasm_direct_core::{
    builtins, error::ErrorKind, fd::IntoRawFd, fs::FileOptions, path::PathBuf,
};

use crate::fault::{Result, bail};
use crate::{
    action::{Action, Outcome},
    attr,
    config::Config,
    pci::{self, Binding},
};

/// The PCI driver of VFIO.
pub const DRIVER: &str = "vfio-pci";

/// The IOMMU group of a function.
pub async fn group(config: &Config, function: &str) -> Result<Option<String>> {
    attr::link_name(&format!("{}/iommu_group", config.device(function))).await
}

/// The functions of one IOMMU group.
pub async fn members(config: &Config, group: &str) -> Result<Vec<String>> {
    attr::names(&format!(
        "{}/kernel/iommu_groups/{group}/devices",
        config.sysfs
    ))
    .await
}

/// Answers whether a process holds the group open: VFIO admits one open of
/// a group, so a successful open shows a closed group.
pub async fn group_open(config: &Config, group: &str) -> Result<bool> {
    let path = PathBuf::try_new(format!("{}/vfio/{group}", config.devfs))?;
    let options = FileOptions::default().read_write();
    match builtins::fs::open_file(&path, options).await {
        Ok(fd) => {
            builtins::pipe::close(fd.into_raw_fd()).await?;
            Ok(false)
        }
        Err(error) if *error.kind() == ErrorKind::ResourceBusy => Ok(true),
        Err(error) => Err(error.into()),
    }
}

/// The group of a function when the function is its only member.
pub async fn single_group(config: &Config, function: &str) -> Result<String> {
    let Some(group) = group(config, function).await? else {
        bail!(Unsupported, "{function} sits outside every IOMMU group");
    };
    let members = members(config, &group).await?;
    if members.iter().any(|member| member != function) {
        bail!(
            ResourceBusy,
            "IOMMU group {group} of {function} holds {members:?}"
        );
    }
    Ok(group)
}

/// Hands a function to vfio-pci: single-member group, vfio-pci resident,
/// unbind, `driver_override`, probe, and the read-back of the binding and
/// the group node.
pub async fn handover(config: &Config, function: &str) -> Result<Vec<Outcome>> {
    let group = single_group(config, function).await?;
    let mut outcomes = Vec::new();
    if !attr::exists(&config.driver(DRIVER)).await {
        let modprobe = Action::Modprobe {
            module: String::from(DRIVER),
            params: Vec::new(),
        };
        outcomes.push(modprobe.apply(config).await?);
    }
    let binding = pci::binding(config, function).await?;
    if binding.driver.as_deref() != Some(DRIVER) {
        outcomes.push(
            Action::Unbind {
                function: String::from(function),
            }
            .apply(config)
            .await?,
        );
        let set = Action::Override {
            function: String::from(function),
            driver: Some(String::from(DRIVER)),
        };
        outcomes.push(set.apply(config).await?);
        outcomes.push(
            Action::Probe {
                function: String::from(function),
            }
            .apply(config)
            .await?,
        );
    }
    let after = pci::binding(config, function).await?;
    if after.driver.as_deref() != Some(DRIVER) {
        bail!(
            Other,
            "{function} binds {:?} after the VFIO handover",
            after.driver
        );
    }
    if !attr::exists(&format!("{}/vfio/{group}", config.devfs)).await {
        bail!(
            NotFound,
            "{}/vfio/{group} is absent after the VFIO handover",
            config.devfs
        );
    }
    Ok(outcomes)
}

/// Returns a function to a previous binding: unbind, the previous
/// `driver_override`, then a bind to the previous driver or a probe.
pub async fn restore(
    config: &Config,
    function: &str,
    previous: &Binding,
) -> Result<Vec<Outcome>> {
    let mut outcomes = Vec::new();
    let current = pci::binding(config, function).await?;
    if current.driver != previous.driver {
        outcomes.push(
            Action::Unbind {
                function: String::from(function),
            }
            .apply(config)
            .await?,
        );
    }
    let set = Action::Override {
        function: String::from(function),
        driver: previous.driver_override.clone(),
    };
    outcomes.push(set.apply(config).await?);
    match &previous.driver {
        Some(driver) if attr::exists(&config.driver(driver)).await => {
            let bind = Action::Bind {
                function: String::from(function),
                driver: driver.clone(),
            };
            outcomes.push(bind.apply(config).await?);
        }
        Some(_) => {
            outcomes.push(
                Action::Probe {
                    function: String::from(function),
                }
                .apply(config)
                .await?,
            );
        }
        None => {}
    }
    Ok(outcomes)
}
