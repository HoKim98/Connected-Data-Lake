//! Kernel modules through `insmod`, `rmmod` and `modprobe`, with PCI
//! automatic probing paused around every load so a fresh driver binds only
//! the functions a lease names.

use alloc::{format, string::String, vec::Vec};

use crate::fault::{Result, bail};
use crate::{
    attr,
    config::Config,
    process::{self, Exit},
};

/// The module name the kernel registers for a module file.
pub fn module_name(path: &str) -> String {
    let file = path.rsplit('/').next().unwrap_or(path);
    let stem = file.split(".ko").next().unwrap_or(file);
    stem.replace('-', "_")
}

/// Answers whether a loadable module is resident.
pub async fn loaded(config: &Config, module: &str) -> bool {
    attr::exists(&format!("{}/initstate", config.module(module))).await
}

/// The reference count of a resident module.
pub async fn refcnt(config: &Config, module: &str) -> Result<u32> {
    let text = attr::text(&format!("{}/refcnt", config.module(module))).await?;
    match text.parse() {
        Ok(count) => Ok(count),
        Err(_) => bail!(InvalidData, "{module} refcnt reads {text}"),
    }
}

/// The `drivers_autoprobe` attribute.
fn autoprobe_path(config: &Config) -> String {
    format!("{}/bus/pci/drivers_autoprobe", config.sysfs)
}

/// Reads PCI automatic probing.
pub async fn autoprobe(config: &Config) -> Result<bool> {
    Ok(attr::text(&autoprobe_path(config)).await? != "0")
}

/// Sets PCI automatic probing and reads it back.
pub async fn set_autoprobe(config: &Config, enabled: bool) -> Result<bool> {
    let path = autoprobe_path(config);
    attr::write(&path, if enabled { b"1" } else { b"0" }).await?;
    let now = autoprobe(config).await?;
    if now != enabled {
        bail!(Other, "{path} reads {now} after writing {enabled}");
    }
    Ok(now)
}

/// Runs one tool with PCI automatic probing paused and restores the previous
/// setting whatever the tool answers.
async fn paused(config: &Config, tool: &str, args: &[&str]) -> Result<Exit> {
    let previous = autoprobe(config).await?;
    if previous {
        set_autoprobe(config, false).await?;
    }
    let exit = process::run(config, tool, args).await;
    let restored = if previous {
        set_autoprobe(config, true).await.map(drop)
    } else {
        Ok(())
    };
    let exit = exit?;
    restored?;
    Ok(exit)
}

/// Loads a module file with its parameters; a resident module stays as is.
/// Answers whether this call loaded it.
pub async fn insmod(
    config: &Config,
    path: &str,
    params: &[String],
) -> Result<bool> {
    let module = module_name(path);
    if loaded(config, &module).await {
        return Ok(false);
    }
    let mut args: Vec<&str> = Vec::with_capacity(params.len() + 1);
    args.push(path);
    args.extend(params.iter().map(String::as_str));
    paused(config, "insmod", &args).await?.success()?;
    if !loaded(config, &module).await {
        bail!(Other, "{module} is absent after insmod {path}");
    }
    Ok(true)
}

/// Loads a module by name through `modprobe`; a resident module stays as is.
/// Answers whether this call loaded it.
pub async fn modprobe(
    config: &Config,
    module: &str,
    params: &[String],
) -> Result<bool> {
    let name = module_name(module);
    if loaded(config, &name).await {
        return Ok(false);
    }
    let mut args: Vec<&str> = Vec::with_capacity(params.len() + 1);
    args.push(module);
    args.extend(params.iter().map(String::as_str));
    paused(config, "modprobe", &args).await?.success()?;
    if !loaded(config, &name).await {
        bail!(Other, "{name} is absent after modprobe");
    }
    Ok(true)
}

/// Unloads a module; an absent module stays absent. Answers whether this
/// call unloaded it.
pub async fn rmmod(config: &Config, module: &str) -> Result<bool> {
    let name = module_name(module);
    if !loaded(config, &name).await {
        return Ok(false);
    }
    process::run(config, "rmmod", &[name.as_str()])
        .await?
        .success()?;
    if loaded(config, &name).await {
        bail!(Other, "{name} stays resident after rmmod");
    }
    Ok(true)
}
