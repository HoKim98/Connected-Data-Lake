//! The caller's device pool reaches the graph before Polylogy claims it.

use std::{io, path::Path};

use crate::Arguments;
use polylogy::Namespace;
use polylogy_graph::vertex::Body;
use polytime_machine_npu::{
    arch::furiosa::rngd,
    pci::Address,
    runtime::{claim, target},
};

/// Answers the namespace, the chosen devices and the devices left out.
pub async fn select(
    args: &Arguments,
) -> io::Result<(Namespace, Vec<String>, Vec<String>)> {
    let class = claim::rngd_class(None);
    let namespace = Namespace::local(core::slice::from_ref(&class))
        .await
        .map_err(|error| io::Error::other(error.to_string()))?;
    let config = polylogy_control::Config::load()
        .await
        .map_err(|error| io::Error::other(error.to_string()))?;
    let mut named = args
        .devices
        .iter()
        .map(|value| {
            value
                .parse::<Address>()
                .map(|value| value.to_string())
                .map_err(|error| io::Error::other(format!("{error:?}")))
        })
        .collect::<io::Result<Vec<_>>>()?;
    let mut indexed = Vec::new();
    for &index in &args.npu_indices {
        let path = target::chip_dir(Path::new(&config.sysfs), index)
            .join(rngd::BUSNAME);
        let bdf = polylogy_control::attr::text(&path.display().to_string())
            .await
            .map_err(|error| io::Error::other(error.to_string()))?;
        indexed.push(bdf.trim().to_owned());
    }
    if named.is_empty() {
        named = indexed.clone();
    } else if !indexed.is_empty() {
        named.retain(|bdf| indexed.contains(bdf));
        if named.is_empty() {
            return Err(io::Error::other(
                "the explicit device selectors have an empty intersection",
            ));
        }
    }
    let view = namespace.view();
    let all = view.accelerators(&class);
    let mut chosen = all
        .iter()
        .filter(|(vertex, free)| {
            *free
                && match &vertex.body {
                    Body::PciFunction(function) => {
                        named.is_empty() || named.contains(&function.pci.bdf)
                    }
                    _ => false,
                }
        })
        .map(|(vertex, _)| vertex.id.clone())
        .collect::<Vec<_>>();
    chosen.sort();
    if let Some(count) = args.npu_count {
        if chosen.len() < count as usize {
            return Err(io::Error::other(
                "eligible device pool is smaller than the requested quantity",
            ));
        }
        chosen.truncate(count as usize);
    }
    if chosen.is_empty() {
        return Err(io::Error::other(
            "eligible device pool holds zero available devices",
        ));
    }
    let devices = all
        .iter()
        .filter(|(vertex, _)| chosen.contains(&vertex.id))
        .filter_map(|(vertex, _)| match &vertex.body {
            Body::PciFunction(function) => Some(function.pci.bdf.clone()),
            _ => None,
        })
        .collect::<Vec<_>>();
    let excluded = all
        .iter()
        .filter(|(vertex, _)| !chosen.contains(&vertex.id))
        .map(|(vertex, _)| vertex.id.clone())
        .collect();
    drop(view);
    Ok((namespace, devices, excluded))
}
