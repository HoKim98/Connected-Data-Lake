use std::{
    io::{self, BufRead, Write},
    path::Path,
};

use wasm_direct_service_db_sql::transport::{Client, serve};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    #[cfg(feature = "subring-rdma")]
    if args.first().is_some_and(|command| command == "topology") {
        let graph = wasm_direct_service_db_sql::subring_topology::observe()?;
        serde_json::to_writer(io::stdout().lock(), &graph)?;
        println!();
        return Ok(());
    }
    if args.len() < 3 {
        return Err("Usage: db-subring topology | host|host-rdma|serve|serve-poly PATH BYTES [MODULE or DEVICE PORT GID] [--uring] [--sigbpf] [SLOTS] [--numa=NODE,NODE] [--rdma=DEVICE:PORT:GID] [--polylogy=PATH] [--file=NAME:PATH]".into());
    }
    let path = Path::new(&args[1]);
    let length: usize = args[2].parse()?;
    match args[0].as_str() {
        "host" | "host-rdma" => {
            let capacity_index = if args[0] == "host-rdma" { 6 } else { 3 };
            let capacity = args
                .iter()
                .skip(capacity_index)
                .find(|value| !value.starts_with("--"))
                .map(|value| value.parse())
                .transpose()?
                .unwrap_or(256);
            let mut client = if args[0] == "host-rdma" {
                cfg_select! {
                    feature = "subring-rdma" => {
                        let config = wasm_direct_service_db_sql::transport::RdmaConfiguration {
                            device: args.get(3).ok_or("RDMA requires a device name")?,
                            port: args.get(4).ok_or("RDMA requires a port")?.parse()?,
                            gid: args.get(5).ok_or("RDMA requires a GID index")?.parse()?,
                        };
                        let nodes = args
                            .iter()
                            .find_map(|value| value.strip_prefix("--numa="))
                            .map(|value| {
                                value
                                    .split(',')
                                    .map(str::parse::<u16>)
                                    .collect::<Result<Vec<_>, _>>()
                            })
                            .transpose()?
                            .unwrap_or_default();
                        let mut configurations = vec![config];
                        for value in args
                            .iter()
                            .filter_map(|value| value.strip_prefix("--rdma="))
                        {
                            let fields = value.split(':').collect::<Vec<_>>();
                            if fields.len() != 3 {
                                return Err(
                                    "RDMA endpoint requires DEVICE:PORT:GID"
                                        .into(),
                                );
                            }
                            configurations.push(wasm_direct_service_db_sql::transport::RdmaConfiguration {
                                device: fields[0], port: fields[1].parse()?, gid: fields[2].parse()?,
                            });
                        }
                        let mut files = Vec::new();
                        for value in args
                            .iter()
                            .filter_map(|value| value.strip_prefix("--file="))
                        {
                            let (name, pathname) = value
                                .split_once(':')
                                .ok_or("File endpoint requires NAME:PATH")?;
                            files.push(wasm_direct_service_db_sql::transport::FileConfiguration { name, path: Path::new(pathname) });
                        }
                        let graph = if let Some(pathname) = args
                            .iter()
                            .find_map(|value| value.strip_prefix("--polylogy="))
                        {
                            let value = serde_json::from_slice(
                                &std::fs::read(pathname)?,
                            )?;
                            Some(serde_json::from_value(value)?)
                        } else {
                            None
                        };
                        unsafe {
                            Client::create_rdma_devices(
                                path,
                                length,
                                capacity,
                                &configurations,
                                &nodes,
                                &files,
                                graph.as_ref(),
                            )
                        }?
                    }
                    _ => {
                        return Err(
                            "RDMA serving requires the subring-rdma feature"
                                .into(),
                        );
                    }
                }
            } else {
                unsafe { Client::create(path, length, capacity) }?
            };
            if args.iter().any(|argument| argument == "--sigbpf") {
                client.enable_sigbpf()?;
            }
            println!(
                "{{\"state\":\"ready\",\"bytes\":{length},\"slots\":{capacity}}}"
            );
            io::stdout().flush()?;
            for line in io::stdin().lock().lines() {
                let line = line?;
                if line.trim().is_empty() {
                    continue;
                }
                let controls =
                    serde_json::from_str::<serde_json::Value>(&line).ok();
                if let Some(engine) = controls
                    .as_ref()
                    .and_then(|value| value.get("signal_engine"))
                    .and_then(serde_json::Value::as_str)
                {
                    client.signal_engine(engine)?;
                }
                let timings = controls
                    .as_ref()
                    .and_then(|value| value.get("transport_timings"))
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                #[cfg(feature = "subring-rdma")]
                let profile = {
                    let controls =
                        serde_json::from_str::<serde_json::Value>(&line).ok();
                    if let Some(enabled) = controls
                        .as_ref()
                        .and_then(|value| value.get("native_specialization"))
                        .and_then(serde_json::Value::as_bool)
                    {
                        client.specialization(enabled);
                    }
                    if let Some(limit) = controls
                        .as_ref()
                        .and_then(|value| value.get("native_cohort"))
                        .and_then(serde_json::Value::as_u64)
                    {
                        client.cohort(usize::try_from(limit)?)?;
                    }
                    if let Some(enabled) = controls
                        .as_ref()
                        .and_then(|value| {
                            value.get("native_graph_specialization")
                        })
                        .and_then(serde_json::Value::as_bool)
                    {
                        client.graph_specialization(enabled);
                    }
                    controls
                        .as_ref()
                        .and_then(|value| value.get("profile"))
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false)
                };
                let started = timings.then(std::time::Instant::now);
                let response = client.call(line.as_bytes())?;
                let elapsed =
                    started.map(|started| started.elapsed().as_nanos());
                let mut output = io::stdout().lock();
                if timings {
                    let mut value = serde_json::from_slice::<serde_json::Value>(
                        response.bytes(),
                    )?;
                    value["transport_ns"] =
                        serde_json::Value::from(u64::try_from(
                            elapsed.expect("enabled transport timing"),
                        )?);
                    serde_json::to_writer(&mut output, &value)?;
                    output.write_all(b"\n")?;
                    output.flush()?;
                    continue;
                }
                cfg_select! {
                    feature = "subring-rdma" => {
                        if profile {
                            let mut value =
                                serde_json::from_slice::<serde_json::Value>(
                                    response.bytes(),
                                )?;
                            value["native_execution"] =
                                client.native_execution();
                            serde_json::to_writer(&mut output, &value)?;
                        } else {
                            output.write_all(response.bytes())?;
                        }
                    }
                    _ => {
                        output.write_all(response.bytes())?;
                    }
                }
                output.write_all(b"\n")?;
                output.flush()?;
            }
            client.close()?;
        }
        "serve" => unsafe {
            serve(
                path,
                length,
                args.iter().any(|argument| argument == "--uring"),
            )?;
        },
        #[cfg(feature = "subring-polytime")]
        "serve-poly" => {
            let poly = args
                .get(3)
                .ok_or("Polytime serving requires its guest module")?;
            let model = args
                .iter()
                .find_map(|value| value.strip_prefix("--signal-model="))
                .map(Path::new);
            unsafe {
                wasm_direct_service_db_sql::transport::serve_poly_signal(
                    path,
                    length,
                    args.iter().any(|argument| argument == "--uring"),
                    Path::new(poly),
                    model,
                )
            }?;
        }
        _ => return Err("Command requires host or serve".into()),
    }
    Ok(())
}
