//! Read-only topology, local node and namespaced Kubernetes storage discovery.
#[cfg(target_os = "linux")]
mod identity;
mod kubernetes;
mod scanner;
pub(crate) use scanner::Scanner;
#[cfg(feature = "inventory-trace")]
mod trace;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::snapshot;

#[cfg(not(any(windows, target_os = "linux")))]
use crate::tool::Job;
use crate::{Settings, platform};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
#[cfg(not(any(windows, target_os = "linux")))]
use core::time::Duration;
use polylogy_graph::{
    Body, Edge, EdgeBody, Graph, Vertex, id,
    vertex::{Machine, NetInterface, NodeAddress, Origin, Router},
};
use serde_json::{Value, json};
use wasm_direct_console::{
    Document, Resource, ResourceKind, identity as uuid,
    model::{Cluster, valid_namespace},
};
use wasm_direct_core::{error::ErrorKind, result::Result};

pub use crate::platform::machine_id;

// 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고"
// The native owner keeps the sysfs device walk with its graph, the route
// table, the block inventory with its block identities and the interface
// reading, each until a kernel event names it, and the machine identity
// while its listeners run.
pub(crate) type Kept = cfg_select! {
    target_os = "linux" => {
        (
            Option<(Graph, polylogy_probe::Observation)>,
            Option<Value>,
            Option<(Value, BTreeMap<String, String>)>,
            Option<(
                Vec<crate::telemetry::linux::Interface>,
                BTreeMap<String, String>,
            )>,
            Option<(String, Option<String>)>,
        )
    }
    _ => {
        (Option<Graph>, Option<Value>, Option<Value>)
    }
};

pub(crate) async fn local(
    settings: &Settings,
    kept: &mut Kept,
) -> Result<(Graph, Vec<Resource>, String)> {
    #[cfg(feature = "inventory-trace")]
    let mut trace = trace::Trace::new()?;
    cfg_select! {
        windows => {
            let machine = machine_id().await;
            let snapshot = windows::read(settings).await?;
            let machine_uuid = snapshot.machine_uuid.clone();
        }
        target_os = "linux" => {
            // 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고"
            // The native owner reads the machine identity once while its
            // kernel event listeners run.
            let (machine, machine_uuid) = match kept.4.clone() {
                Some(identity) => identity,
                None => {
                    let machine = machine_id().await;
                    let machine_uuid = polylogy_probe::sysfs::text(
                        "/sys/class/dmi/id/product_uuid",
                    )
                    .await
                    .and_then(|value| uuid::native(&value));
                    kept.4.insert((machine, machine_uuid)).clone()
                }
            };
        }
        target_os = "macos" => {
            let machine = machine_id().await;
            // 교시: "고유 UUID 를 지원하는 경우 그 값을 그대로 사용하고"
            // The kernel answers the IOPlatformUUID of the host.
            let mut id = [0u8; 16];
            let wait = libc::timespec { tv_sec: 0, tv_nsec: 0 };
            // SAFETY: gethostuuid writes the complete 16-byte uuid_t on success.
            let machine_uuid = (unsafe { libc::gethostuuid(id.as_mut_ptr(), &wait) }
                == 0)
                .then(|| wasm_direct_fs::hex(&id))
                .and_then(|value| uuid::native(&value));
        }
        _ => {
            let machine = machine_id().await;
            let machine_uuid =
                polylogy_probe::sysfs::text("/sys/class/dmi/id/product_uuid")
                    .await
                    .and_then(|value| uuid::native(&value));
        }
    }
    let machine_uuid = machine_uuid
        .or_else(|| uuid::native(&machine))
        .unwrap_or_else(|| uuid::hardware("machine", &[&machine]));
    let hostname = platform::hostname()
        .await
        .unwrap_or_else(|| machine.clone());
    #[cfg(feature = "inventory-trace")]
    trace.mark("identity");
    let mut graph = Graph::default();
    cfg_select! {
        target_os = "linux" => {
            // 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고"
            // The native owner keeps this sysfs walk until a kernel event
            // names it. One network reading per event serves the walk, the
            // interface reading and the route table; a network event renews
            // the network part of the kept walk alone.
            let (devices, kept_topology, kept_blocks, kept_interfaces, _) =
                kept;
            let mut network = None;
            if devices.is_none()
                && let Ok(observation) = polylogy_probe::observe().await
            {
                network = Some(observation.network.clone());
                *devices = Some((
                    polylogy_probe::fragment::build(&observation),
                    observation,
                ));
            }
            if network.is_none()
                && (kept_topology.is_none() || kept_interfaces.is_none())
            {
                let observed = polylogy_probe::net::discover().await;
                if let Some((built, observation)) = devices {
                    observation.network = observed.clone();
                    *built = polylogy_probe::fragment::build(observation);
                }
                network = Some(observed);
            }
            if let Some((built, _)) = devices {
                graph = built.clone();
            }
        }
        _ => {
            let _ = kept;
        }
    }
    // 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능하고"
    cfg_select! {
        target_os = "linux" => {
            let system = crate::telemetry::linux::System::read().await?;
            let (cpu_count, total_memory, available_memory) = (
                system.cpu_count,
                system.total_memory,
                system.available_memory,
            );
        }
        _ => {
            let system = sysinfo::System::new_with_specifics(
                sysinfo::RefreshKind::nothing()
                    .with_cpu(sysinfo::CpuRefreshKind::nothing())
                    .with_memory(sysinfo::MemoryRefreshKind::nothing().with_ram()),
            );
            let (cpu_count, total_memory, available_memory) = (
                u32::try_from(system.cpus().len()).unwrap_or(u32::MAX),
                system.total_memory(),
                system.available_memory(),
            );
        }
    }
    #[cfg(feature = "inventory-trace")]
    trace.mark("system");
    let id = id::machine(&machine);
    let identity = graph
        .vertices
        .iter()
        .find(|v| matches!(v.body, Body::Machine(_)))
        .map_or(id.clone(), |v| v.id.clone());
    if graph.vertices.is_empty() {
        let kernel = cfg_select! {
            target_os = "linux" => crate::telemetry::linux::kernel().await?,
            _ => sysinfo::System::kernel_version().unwrap_or_default(),
        };
        graph.upsert(Vertex::new(
            identity.clone(),
            Body::Machine(Machine {
                machine_id: machine.clone(),
                hostname: hostname.clone(),
                arch: platform::ARCH.to_string(),
                kernel,
                cpus: cpu_count,
                // 교시: "고유 UUID 를 지원하는 경우 그 값을 그대로 사용하고"
                product_uuid: Some(machine_uuid.clone()),
                ..Machine::default()
            }),
        ));
    }
    let mut resources = vec![Resource {
        id: identity.clone(),
        uuid: machine_uuid.clone(),
        kind: ResourceKind::Node,
        name: hostname,
        group: String::from("Local"),
        namespace: String::from("default"),
        machine: machine.clone(),
        labels: BTreeMap::new(),
        details: json!({"platform":platform::OS,"arch":platform::ARCH,
            "cpuCount":cpu_count,"memoryBytes":total_memory,
            "availableMemoryBytes":available_memory}),
    }];
    #[cfg(feature = "inventory-trace")]
    trace.mark("node");
    cfg_select! {
        target_os = "linux" => {
            // 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고"
            // The native owner keeps the interface reading until a link or
            // address event names it; each rescan reads the counters alone.
            if kept_interfaces.is_none() {
                let networks = crate::telemetry::linux::interfaces(
                    network.as_ref().ok_or(ErrorKind::InvalidData)?,
                )
                .await?;
                let identities =
                    identity::networks(&machine_uuid, &networks).await?;
                *kept_interfaces = Some((networks, identities));
            }
            let (networks, network_identities) =
                kept_interfaces.as_ref().ok_or(ErrorKind::InvalidData)?;
            let networks = crate::telemetry::linux::counted(networks).await?;
            let networks = networks
                .into_iter()
                .map(|network| {
                    (
                        network.name,
                        network.mac,
                        network.addresses,
                        network.received,
                        network.transmitted,
                    )
                })
                .collect::<Vec<_>>();
        }
        _ => {
            let networks = sysinfo::Networks::new_with_refreshed_list()
                .iter()
                .map(|(name, network)| {
                    (
                        name.clone(),
                        network.mac_address().to_string(),
                        network
                            .ip_networks()
                            .iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>(),
                        network.total_received(),
                        network.total_transmitted(),
                    )
                })
                .collect::<Vec<_>>();
        }
    }
    for (name, mac, addresses, received, transmitted) in &networks {
        let id = id::net_interface(&machine, name);
        let interface_uuid = cfg_select! {
            windows => snapshot.topology["interfaces"][name]
                .as_str()
                .and_then(uuid::native),
            target_os = "linux" => network_identities.get(name).cloned(),
            _ => None,
        };
        let interface_uuid = interface_uuid.unwrap_or_else(|| {
            // 교시: "모든 리소스는 고유한 UUID 를 가지도록 하라."
            // Loopback and native tunnels have no hardware MAC. Their
            // controller-owned interface identity distinguishes those links.
            if mac == "00:00:00:00:00:00" {
                uuid::hardware("network-interface", &[&machine_uuid, name])
            } else {
                uuid::hardware("network", &[&machine_uuid, &mac])
            }
        });
        if !graph.vertices.iter().any(|v| v.id == id) {
            graph.upsert(Vertex::new(
                id.clone(),
                Body::NetInterface(NetInterface {
                    name: name.clone(),
                    mac: Some(mac.clone()),
                    addresses: addresses.clone(),
                    ..NetInterface::default()
                }),
            ));
            graph.connect(Edge::new(
                identity.clone(),
                id.clone(),
                EdgeBody::Contains,
            ));
        }
        resources.push(Resource {
            id,
            uuid: interface_uuid,
            kind: ResourceKind::Network,
            name: name.clone(),
            group: String::from("Local network"),
            namespace: String::from("default"),
            machine: machine.clone(),
            labels: BTreeMap::new(),
            details: json!({"mac":mac,"addresses":addresses,
                "receivedBytes":received,"transmittedBytes":transmitted}),
        });
    }
    // 교시: "인지가능한 모든 리소스를 등록해야 하므로"
    // IP Helper also reports native interfaces without a traffic sample.
    // Their OS UUID remains the identity when names or link state change.
    #[cfg(windows)]
    if let Some(interfaces) = snapshot.topology["interfaces"].as_object() {
        for (name, native) in interfaces {
            let Some(uuid) = native.as_str().and_then(uuid::native) else {
                continue;
            };
            let id = id::net_interface(&machine, name);
            // 교시: "모든 리소스 상태는 신호등 트리아지로 표현한다."
            let link = snapshot.topology["links"][&uuid].clone();
            if let Some(resource) =
                resources.iter_mut().find(|resource| resource.id == id)
            {
                resource.details["linkUp"] = link;
                continue;
            }
            graph.upsert(Vertex::new(
                id.clone(),
                Body::NetInterface(NetInterface {
                    name: name.clone(),
                    ..NetInterface::default()
                }),
            ));
            graph.connect(Edge::new(
                identity.clone(),
                id.clone(),
                EdgeBody::Contains,
            ));
            resources.push(Resource {
                id,
                uuid: uuid.clone(),
                kind: ResourceKind::Network,
                name: name.clone(),
                group: String::from("Local network"),
                namespace: String::from("default"),
                machine: machine.clone(),
                labels: BTreeMap::new(),
                details: json!({"nativeId":uuid,"linkUp":link}),
            });
        }
    }
    #[cfg(feature = "inventory-trace")]
    trace.mark("interfaces");
    cfg_select! {
        windows => {
            let disks = snapshot.volumes;
        }
        target_os = "linux" => {
            // 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고"
            // One mount table reading serves the volumes and the block
            // mount points of this rescan.
            let mounts = crate::telemetry::volumes(settings).await?;
            let disks = mounts.volumes;
        }
        _ => {
            let disks = crate::telemetry::disks(settings).await?;
        }
    }
    #[cfg(feature = "inventory-trace")]
    trace.mark("storage");
    let mut volumes = BTreeMap::new();
    for disk in disks {
        #[cfg(target_os = "linux")]
        let (directory, disk) = (disk.directory, disk.disk);
        let identity = format!("block:{machine}/{}", disk.name);
        let identity = if volumes.contains_key(&identity) {
            format!("{identity}/{}", disk.mount_point)
        } else {
            identity
        };
        volumes.insert(identity.clone(), ());
        let name = volume_name(&disk.name, &disk.mount_point);
        // 교시: "파일시스템 탭의 루트 디렉토리 화면도 일반 디렉토리처럼
        // 구성해야 한다." Nested runtime overlays and file bind mounts
        // remain inventory entries; their contents belong to the parent tree.
        let filesystem_root = cfg_select! {
            windows => true,
            target_os = "linux" => directory
                && (disk.filesystem != "overlay"
                    || matches!(disk.mount_point.as_str(), "/" | "/host")),
            _ => {{
                let path = wasm_direct_core::path::PathBuf::try_from(
                    disk.mount_point.as_str(),
                )?;
                wasm_direct_core::builtins::fs::statx(&path).await?.is_dir()
                    && (disk.filesystem != "overlay"
                        || matches!(disk.mount_point.as_str(), "/" | "/host"))
            }}
        };
        resources.push(Resource {
            id: identity, kind: ResourceKind::BlockDevice,
            uuid: uuid::native(&disk.native_id).unwrap_or_else(||
                uuid::hardware("volume", &[&machine_uuid, &disk.native_id])),
            name, group: String::from("Local storage"), namespace: String::from("default"),
            machine: machine.clone(), labels: BTreeMap::new(),
            details: json!({"mountPoint":disk.mount_point,"nativeId":disk.native_id,
                "filesystem":disk.filesystem,"filesystemRoot":filesystem_root,
                "totalBytes":disk.total_bytes,"availableBytes":disk.available_bytes}),
        });
    }
    // Route and neighbour tables carry observed local network topology on each
    // OS.
    let topology = cfg_select! {
        windows => snapshot.topology,
        target_os = "linux" => {{
            // 교시: "컨트롤러가 ip 등 외부 프로그램 실행을 실행하는 역겨운 행위는
            // gst-launch-1.0 등 내가 친히 명시적 허가한 것들 외에 절대 허가하지
            // 않는다."
            if kept_topology.is_none() {
                let network = network.take().ok_or(ErrorKind::InvalidData)?;
                *kept_topology = Some(Value::Array(
                    network
                        .routes
                        .into_iter()
                        .map(|route| {
                            json!({"dev": route.interface,
                    "dst": format!("{}/{}", route.destination, route.prefix),
                    "gateway": route.gateway.map(|address| address.to_string())})
                        })
                        .collect(),
                ));
            }
            kept_topology.clone().unwrap_or_default()
        }}
        _ => {{
            let reading = settings
                .tools()
                .run(
                    Job::new("ip", &["-j", "route", "show"]),
                    Duration::from_secs(10),
                )
                .await;
            if reading.ok() {
                serde_json::from_str(&reading.stdout).unwrap_or(Value::Null)
            } else {
                Value::Null
            }
        }}
    };
    if !topology.is_null() {
        routes(&mut graph, &machine, &topology);
        resources[0].details["topology"] = topology;
    }
    let blocks = cfg_select! {
        windows => Value::Array(snapshot.blocks),
        target_os = "linux" => {{
            if kept_blocks.is_none() {
                *kept_blocks = Some((
                    crate::telemetry::linux::blocks::read().await?,
                    BTreeMap::new(),
                ));
            }
            crate::telemetry::linux::blocks::mounted(
                kept_blocks
                    .as_ref()
                    .map_or(&Value::Null, |(reading, _)| reading),
                &mounts.devices,
            )
        }}
        _ => {{
            let reading = settings.tools().run(Job::new(
                "lsblk",
                &[
                    "-J",
                    "-b",
                    "-o",
                    concat!(
                        "NAME,PATH,SIZE,TYPE,FSTYPE,MOUNTPOINTS,RO,MODEL,",
                        "SERIAL,UUID,PARTUUID,PTUUID,WWN,LOG-SEC,PHY-SEC",
                    ),
                ],
            ), Duration::from_secs(10)).await;
            if reading.ok() {
                serde_json::from_str(&reading.stdout).unwrap_or(Value::Null)
            } else {
                Value::Null
            }
        }}
    };
    if !blocks.is_null() {
        let items = cfg_select! {
            windows => &blocks,
            _ => &blocks["blockdevices"],
        };
        let mut entries = items.as_array().cloned().unwrap_or_else(|| {
            if items.is_object() {
                vec![items.clone()]
            } else {
                Vec::new()
            }
        });
        while let Some(block) = entries.pop() {
            entries.extend(
                block["children"].as_array().into_iter().flatten().cloned(),
            );
            let name = block["path"]
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| format!("PhysicalDrive{}", block["Number"]));
            let identity = format!("block:{machine}/{name}");
            // 교시: "고유 UUID 를 지원하는 경우 그 값을 그대로 사용하고"
            // 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고"
            // The kept block inventory holds each block identity until a
            // block event renews the inventory.
            let block_uuid = cfg_select! {
                target_os = "linux" => {{
                    let (_, identities) =
                        kept_blocks.as_mut().ok_or(ErrorKind::InvalidData)?;
                    match identities.get(&name) {
                        Some(known) => known.clone(),
                        None => {
                            let known =
                                identity::block(&machine_uuid, &block).await?;
                            identities.insert(name.clone(), known.clone());
                            known
                        }
                    }
                }}
                _ => block["uuid"]
                    .as_str()
                    .and_then(uuid::native)
                    .or_else(|| block["partuuid"].as_str().and_then(uuid::native))
                    .or_else(|| block["ptuuid"].as_str().and_then(uuid::native))
                    .unwrap_or_else(|| {
                        uuid::hardware(
                            "block",
                            &[
                                &machine_uuid,
                                block["wwn"].as_str().unwrap_or_default(),
                                block["SerialNumber"]
                                    .as_str()
                                    .or_else(|| block["serial"].as_str())
                                    .unwrap_or_default(),
                            ],
                        )
                    }),
            };
            for volume in &mut resources {
                if block["mountpoints"].as_array().is_some_and(|mounts| {
                    mounts.iter().any(|mount| {
                        mount.as_str().is_some()
                            && mount.as_str()
                                == volume.details["mountPoint"].as_str()
                    })
                }) {
                    volume.uuid = block_uuid.clone();
                }
            }
            // 교시: "디스크 0 같은 소리하네?"
            let name = cfg_select! {
                windows => String::from("저장장치"),
                _ => name,
            };
            append_block(
                &mut resources,
                Resource {
                    id: identity,
                    uuid: block_uuid,
                    kind: ResourceKind::BlockDevice,
                    name,
                    group: String::from("Local storage"),
                    namespace: String::from("default"),
                    machine: machine.clone(),
                    labels: BTreeMap::new(),
                    details: block,
                },
            );
        }
    }
    // 교시: "이 UUID 는 마운트 시의 디렉토리명 등 충돌이 발생하지 않아야 하는
    // 모든 곳에 사용하되, 별칭이나 human-readable UI/UX 등 표현법과는
    // 구분하라."
    let mut aliases: BTreeMap<_, _> = resources
        .iter()
        .map(|resource| (resource.id.clone(), resource.uuid.clone()))
        .collect();
    // 교시: "인지가능한 모든 리소스를 등록해야 하므로"
    // 교시: "식별가능하고 불변하며 고유한 물리적 값들을 활용해 재현가능한
    // UUID 를 사용하라."
    // A neighbour's hardware address identifies the resource; its changing
    // network addresses remain observations of that same resource.
    let mut peers: BTreeMap<String, Resource> = BTreeMap::new();
    for vertex in &graph.vertices {
        let Body::Router(router) = &vertex.body else {
            continue;
        };
        let Some(mac) = &router.mac else {
            continue;
        };
        let hardware: String = mac
            .chars()
            .filter(char::is_ascii_hexdigit)
            .map(|character| character.to_ascii_lowercase())
            .collect();
        let uuid = uuid::hardware("network-peer", &[&hardware]);
        aliases.insert(vertex.id.clone(), uuid.clone());
        let peer = peers.entry(uuid.clone()).or_insert_with(|| Resource {
            id: uuid.clone(),
            uuid,
            kind: ResourceKind::Network,
            name: router
                .name
                .clone()
                .unwrap_or_else(|| router.address.clone()),
            group: String::from("Local network"),
            namespace: String::from("default"),
            machine: machine.clone(),
            labels: BTreeMap::new(),
            details: json!({"mac":mac,"addresses":[]}),
        });
        if let Some(addresses) = peer.details["addresses"].as_array_mut() {
            let address = Value::String(router.address.clone());
            if !addresses.contains(&address) {
                addresses.push(address);
            }
        }
    }
    resources.extend(peers.into_values());
    // 교시: "모든 리소스는 고유한 UUID 를 가지도록 하라."
    // Multiple addresses of one peer retain their aliases and connections
    // under a single graph vertex, just like the resource catalog.
    for mut vertex in core::mem::take(&mut graph.vertices) {
        if let Some(uuid) = aliases.get(&vertex.id) {
            vertex.aliases.push(vertex.id.clone());
            vertex.id = uuid.clone();
        }
        graph.upsert(vertex);
    }
    for mut edge in core::mem::take(&mut graph.edges) {
        if let Some(uuid) = aliases.get(&edge.from) {
            edge.from = uuid.clone();
        }
        if let Some(uuid) = aliases.get(&edge.to) {
            edge.to = uuid.clone();
        }
        graph.connect(edge);
    }
    for resource in &mut resources {
        resource.id = resource.uuid.clone();
    }
    graph.normalize();
    resources.sort_by_key(|resource| {
        resource.details["mountPoint"]
            .as_str()
            .map_or(usize::MAX, str::len)
    });
    let mut observed = BTreeMap::new();
    resources.retain(|resource| {
        observed
            .insert((resource.uuid.clone(), resource.kind.clone()), ())
            .is_none()
    });
    #[cfg(feature = "inventory-trace")]
    {
        trace.mark("graph");
        trace.save(settings).await?;
    }
    Ok((graph, resources, machine))
}

/// A physical device may also own the mounted system volume. Preserve its
/// mount and capacity when the later block probe supplies hardware details.
fn append_block(resources: &mut Vec<Resource>, block: Resource) {
    if let Some(volume) = resources.iter_mut().find(|row| row.id == block.id) {
        if let (Some(mounted), Some(device)) =
            (volume.details.as_object_mut(), block.details.as_object())
        {
            for (key, value) in device {
                mounted.entry(key.clone()).or_insert_with(|| value.clone());
            }
        }
        return;
    }
    resources.push(block);
}

/// Gives unnamed volumes a visible name without changing their catalog
/// key.
pub(crate) use crate::platform::volume_name;

pub fn routes(graph: &mut Graph, machine: &str, topology: &Value) {
    let values = topology
        .as_array()
        .or_else(|| topology["routes"].as_array());
    for route in values.into_iter().flatten() {
        let gateway = route["gateway"]
            .as_str()
            .or_else(|| route["NextHop"].as_str());
        let interface = route["dev"]
            .as_str()
            .or_else(|| route["InterfaceAlias"].as_str());
        if let (Some(address), Some(interface)) = (gateway, interface)
            && !["0.0.0.0", "::", ""].contains(&address)
        {
            let target = id::router(address);
            graph.upsert(Vertex::new(
                target.clone(),
                Body::Router(Router {
                    address: address.to_string(),
                    ..Router::default()
                }),
            ));
            let source = id::net_interface(machine, interface);
            if graph.vertices.iter().any(|vertex| vertex.id == source) {
                graph.connect(Edge::new(
                    source,
                    target,
                    EdgeBody::Route {
                        hop: 1,
                        rtt_us: None,
                    },
                ));
            }
        }
    }
    for neighbor in topology["neighbors"].as_array().into_iter().flatten() {
        // 교시: "모든 노드와 리소스는 어떤 경로로든 연결되어야만 한다."
        let (Some(address), Some(interface)) = (
            neighbor["IPAddress"].as_str(),
            neighbor["InterfaceAlias"].as_str(),
        ) else {
            continue;
        };
        let source = id::net_interface(machine, interface);
        if !graph.vertices.iter().any(|vertex| vertex.id == source) {
            continue;
        }
        let target = id::router(address);
        graph.upsert(Vertex::new(
            target.clone(),
            Body::Router(Router {
                address: address.to_string(),
                name: None,
                mac: neighbor["LinkLayerAddress"].as_str().map(str::to_string),
            }),
        ));
        graph.connect(Edge::new(
            source,
            target,
            EdgeBody::Route {
                hop: 1,
                rtt_us: None,
            },
        ));
    }
}

/// Kubernetes machine ids join API reports with directly observed machines.
pub fn cluster_graph(document: &mut Document) {
    for registered in &document.clusters {
        let cluster = id::cluster(&registered.context);
        document.graph.upsert(Vertex::new(
            cluster.clone(),
            Body::Cluster(polylogy_graph::vertex::Cluster {
                name: registered.context.clone(),
                ..polylogy_graph::vertex::Cluster::default()
            }),
        ));
        for resource in document.resources.values().filter(|resource| {
            resource.group == registered.context
                && resource.kind == ResourceKind::Node
        }) {
            let info = &resource.details["status"]["nodeInfo"];
            let machine =
                info["machineID"].as_str().filter(|id| !id.is_empty());
            let identity = machine.map_or_else(
                || id::kube_node(&registered.context, &resource.name),
                id::machine,
            );
            let addresses = resource.details["status"]["addresses"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|address| {
                    Some(NodeAddress {
                        kind: address["type"].as_str()?.to_string(),
                        address: address["address"].as_str()?.to_string(),
                    })
                })
                .collect();
            let quantities = |value: &Value| {
                value
                    .as_object()
                    .map(|value| {
                        value
                            .iter()
                            .filter_map(|(key, value)| {
                                value
                                    .as_str()
                                    .map(|v| (key.clone(), v.to_string()))
                            })
                            .collect()
                    })
                    .unwrap_or_default()
            };
            document.graph.upsert(
                Vertex::new(
                    identity.clone(),
                    Body::Machine(Machine {
                        machine_id: machine
                            .unwrap_or(&resource.name)
                            .to_string(),
                        hostname: resource.name.clone(),
                        arch: info["architecture"]
                            .as_str()
                            .unwrap_or_default()
                            .to_string(),
                        kernel: info["kernelVersion"]
                            .as_str()
                            .unwrap_or_default()
                            .to_string(),
                        origin: Origin::Kubernetes,
                        cluster: Some(cluster.clone()),
                        node: Some(resource.name.clone()),
                        addresses,
                        labels: resource.labels.clone(),
                        capacity: quantities(
                            &resource.details["status"]["capacity"],
                        ),
                        allocatable: quantities(
                            &resource.details["status"]["allocatable"],
                        ),
                        ready: resource.details["status"]["conditions"]
                            .as_array()
                            .and_then(|conditions| {
                                conditions.iter().find(|c| c["type"] == "Ready")
                            })
                            .map(|c| c["status"] == "True"),
                        ..Machine::default()
                    }),
                )
                .alias(id::kube_node(&registered.context, &resource.name)),
            );
            document.graph.connect(Edge::new(
                cluster.clone(),
                identity,
                EdgeBody::Member { roles: Vec::new() },
            ));
        }
    }
    document.graph.normalize();
}

/// Keep the inventory record useful without resending image inventories or
/// kubectl's duplicate last-applied document on every controller heartbeat.
fn inventory_details(item: &Value) -> Value {
    let mut details = item.clone();
    if let Some(metadata) =
        details.get_mut("metadata").and_then(Value::as_object_mut)
    {
        metadata.remove("managedFields");
        if let Some(annotations) = metadata
            .get_mut("annotations")
            .and_then(Value::as_object_mut)
        {
            annotations.retain(|key, value| {
                key != "kubectl.kubernetes.io/last-applied-configuration"
                    && value.as_str().is_none_or(|value| value.len() <= 2048)
            });
        }
    }
    if item["kind"] == "Node" {
        if let Some(status) =
            details.get_mut("status").and_then(Value::as_object_mut)
        {
            status.retain(|key, _| {
                matches!(
                    key.as_str(),
                    "nodeInfo"
                        | "capacity"
                        | "allocatable"
                        | "addresses"
                        | "conditions"
                        | "volumesAttached"
                        | "volumesInUse"
                )
            });
            if let Some(conditions) =
                status.get_mut("conditions").and_then(Value::as_array_mut)
            {
                for condition in conditions {
                    if let Some(condition) = condition.as_object_mut() {
                        condition.remove("lastHeartbeatTime");
                        condition.remove("lastTransitionTime");
                    }
                }
            }
        }
    }
    details
}

fn resource(
    kind: ResourceKind,
    item: &Value,
    context: &str,
    namespace: &str,
) -> Resource {
    let meta = &item["metadata"];
    let name = meta["name"].as_str().unwrap_or_default().to_string();
    let ns = meta["namespace"].as_str().unwrap_or(namespace).to_string();
    let labels = meta["labels"]
        .as_object()
        .map(|labels| {
            labels
                .iter()
                .filter_map(|(k, v)| {
                    v.as_str().map(|v| (k.clone(), v.to_string()))
                })
                .collect()
        })
        .unwrap_or_default();
    let identity = meta["uid"]
        .as_str()
        .and_then(uuid::native)
        .unwrap_or_default();
    Resource {
        id: identity.clone(),
        uuid: identity,
        kind,
        name,
        group: context.to_string(),
        namespace: ns,
        machine: item["spec"]["nodeName"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
        labels,
        details: inventory_details(item),
    }
}

/// 교시: "인지가능한 모든 리소스를 등록해야 하므로, 클러스터 등록이나
/// 파일시스템 등록, 설정 가져오기, 새로고침 따위를 사용자가 직접 하는
/// 경우가 없어야 한다니까?"
/// Discover the configured namespace of each cluster identity.
/// Credential material stays inside the scanner owner.
fn configured_clusters(config: &kubernetes::Configuration) -> Vec<Cluster> {
    let mut contexts: Vec<_> = config.contexts.iter().collect();
    contexts.sort_by_key(|entry| {
        let (name, _) = *entry;
        (name != &config.current, name)
    });
    let mut identities = BTreeMap::new();
    let mut clusters = Vec::new();
    for (context, entry) in contexts {
        if context.is_empty() {
            continue;
        }
        let namespace = entry["namespace"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or("default");
        if !valid_namespace(namespace) {
            continue;
        }
        let name = entry["cluster"].as_str().unwrap_or(context);
        let server = config
            .clusters
            .get(name)
            .and_then(|cluster| cluster["server"].as_str())
            .unwrap_or(name);
        if identities.insert((server, namespace), ()).is_none() {
            clusters.push(Cluster {
                context: context.into(),
                namespace: namespace.into(),
            });
        }
    }
    clusters
}

async fn cluster(
    config: &kubernetes::Configuration,
    cluster: &Cluster,
) -> Result<Vec<Resource>> {
    // 교시: "kubectl 사용을 금한다. wasm-direct-tls 가 있는데 감히?"
    let access = config.access(&cluster.context)?;
    let mut resources = Vec::new();
    let namespace =
        kubernetes::get(&access, &kubernetes::namespace(&cluster.namespace))
            .await?;
    for (path, kind) in kubernetes::resources(&cluster.namespace) {
        let list = kubernetes::get(&access, &path).await?;
        for item in list["items"].as_array().ok_or(ErrorKind::InvalidData)? {
            if kind == ResourceKind::PersistentVolume
                && item["spec"]["claimRef"]["namespace"]
                    .as_str()
                    .is_some_and(|namespace| namespace != cluster.namespace)
            {
                continue;
            }
            resources.push(resource(
                kind.clone(),
                item,
                &cluster.context,
                &cluster.namespace,
            ));
            let driver =
                item["spec"]["csi"]["driver"].as_str().unwrap_or_default();
            if driver.contains("cephfs") || item["spec"].get("cephfs").is_some()
            {
                let mut fs = resource(
                    ResourceKind::Cephfs,
                    item,
                    &cluster.context,
                    &cluster.namespace,
                );
                fs.uuid = item["spec"]["csi"]["volumeHandle"]
                    .as_str()
                    .and_then(uuid::native)
                    .unwrap_or_else(|| uuid::hardware("cephfs", &[&fs.uuid]));
                fs.id = fs.uuid.clone();
                // CSI metadata stays visible; CephX credentials are supplied
                // locally.
                fs.details = json!({"csi":item["spec"]["csi"],"cephfs":item["spec"]["cephfs"],"configured":false});
                resources.push(fs);
            }
        }
    }
    let identity = namespace["metadata"]["uid"]
        .as_str()
        .and_then(uuid::native)
        .unwrap_or_default();
    resources.push(Resource {
        id: identity.clone(),
        uuid: identity,
        kind: ResourceKind::Kubernetes, name: cluster.context.clone(),
        group: cluster.context.clone(), namespace: cluster.namespace.clone(),
        machine: String::new(), labels: BTreeMap::new(),
        details: json!({"context":cluster.context,"namespace":cluster.namespace}),
    });
    Ok(resources)
}

// 교시: "토폴로지에 PC 와 DESKTOP-G1FCDN8 가 따로 있는게 정상으로 보이냐?"
// 교시: "추가 교시하기 전까지 WSL 는 컨트롤러 관여 금지다."
// Stored observations establish host membership without contacting a guest.
// Keep that membership under the physical UUID after its IP address changes.
pub fn associate(document: &mut Document, catalog: &Value) -> bool {
    let Some(node) = document.resources.values().find(|resource| {
        resource.kind == ResourceKind::Node
            && resource.details["platform"] == "windows"
    }) else {
        return false;
    };
    let identity = node.id.clone();
    let uuid = node.uuid.clone();
    let mut guests: BTreeSet<String> = node.details["guestMachines"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect();
    let mut hosts: BTreeMap<String, (String, BTreeSet<String>)> =
        BTreeMap::new();
    let controllers = catalog["controllers"].as_object();
    for controller in controllers.into_iter().flat_map(|items| items.values()) {
        if controller["info"]["platform"] != "windows" {
            continue;
        }
        let machine = &controller["info"]["machine"];
        let resources = controller["snapshot"]["resources"].as_object();
        let Some(node) = resources
            .into_iter()
            .flat_map(|items| items.values())
            .find(|resource| {
                resource["kind"] == "node"
                    && &resource["machine"] == machine
                    && resource["details"]["platform"] == "windows"
            })
        else {
            continue;
        };
        let (Some(uuid), Some(name)) =
            (node["uuid"].as_str(), node["name"].as_str())
        else {
            continue;
        };
        let addresses = resources
            .into_iter()
            .flat_map(|items| items.values())
            .filter(|resource| {
                resource["kind"] == "network"
                    && &resource["machine"] == machine
                    && node["details"]["topology"]["interfaces"]
                        .as_object()
                        .into_iter()
                        .flat_map(|interfaces| interfaces.values())
                        .any(|uuid| uuid == &resource["uuid"])
            })
            .flat_map(|resource| {
                resource["details"]["addresses"]
                    .as_array()
                    .into_iter()
                    .flatten()
            })
            .filter_map(Value::as_str)
            .filter_map(|address| address.split('/').next())
            .map(str::to_string)
            .collect();
        hosts.insert(uuid.into(), (name.into(), addresses));
    }
    hosts.insert(
        uuid.clone(),
        (
            node.name.clone(),
            document
                .resources
                .values()
                .filter(|resource| {
                    resource.kind == ResourceKind::Network
                        && resource.machine == node.machine
                        && node.details["topology"]["interfaces"]
                            .as_object()
                            .into_iter()
                            .flat_map(|interfaces| interfaces.values())
                            .any(|uuid| {
                                uuid.as_str() == Some(resource.uuid.as_str())
                            })
                })
                .flat_map(|resource| {
                    resource.details["addresses"]
                        .as_array()
                        .into_iter()
                        .flatten()
                })
                .filter_map(Value::as_str)
                .filter_map(|address| address.split('/').next())
                .map(str::to_string)
                .collect(),
        ),
    );
    let mut changed = false;
    for controller in controllers.into_iter().flat_map(|items| items.values()) {
        let Some(machine) = controller["info"]["machine"].as_str() else {
            continue;
        };
        if controller["info"]["platform"] != "linux"
            || !controller["snapshot"]["graph"]["vertices"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|vertex| {
                    vertex["kind"] == "machine"
                        && vertex["machine_id"] == machine
                        && vertex["kernel"].as_str().is_some_and(|kernel| {
                            let kernel = kernel.to_ascii_lowercase();
                            kernel.contains("microsoft")
                                && kernel.contains("wsl")
                        })
                })
        {
            continue;
        }
        let Some(node) = controller["snapshot"]["resources"]
            .as_object()
            .into_iter()
            .flat_map(|items| items.values())
            .find(|resource| {
                resource["kind"] == "node" && resource["machine"] == machine
            })
        else {
            continue;
        };
        let Some(name) = node["name"].as_str() else {
            continue;
        };
        let topology = &node["details"]["topology"];
        let gateways: BTreeSet<&str> = topology
            .as_array()
            .or_else(|| topology["routes"].as_array())
            .into_iter()
            .flatten()
            .filter_map(|route| {
                route["gateway"]
                    .as_str()
                    .or_else(|| route["NextHop"].as_str())
            })
            .collect();
        let mut parents = hosts.iter().filter(|(_, (host, addresses))| {
            host.eq_ignore_ascii_case(name)
                && addresses
                    .iter()
                    .any(|address| gateways.contains(address.as_str()))
        });
        if parents.next().is_some_and(|(host, _)| host == &uuid)
            && parents.next().is_none()
        {
            changed |= guests.insert(machine.into());
        }
    }
    if changed {
        if let Some(node) = document.resources.get_mut(&identity) {
            node.details["guestMachines"] = json!(guests);
        }
        document.revision = document.revision.saturating_add(1);
    }
    changed
}

// 교시: "작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기"
pub(crate) enum Observation {
    Native(NativeObservation),
    Clusters(Vec<(Cluster, Result<Vec<Resource>>)>),
}

pub(crate) struct NativeObservation {
    graph: Graph,
    resources: Vec<Resource>,
    machine: String,
}

// 교시: "모두 즉각 반응하고" "작업담당자 task 를 전용으로 만들어"
// Local resources are published before external cluster requests complete.
pub(crate) async fn native(
    settings: &Settings,
    kept: &mut Kept,
) -> Result<Observation> {
    let (graph, resources, machine) = local(settings, kept).await?;
    Ok(Observation::Native(NativeObservation {
        graph,
        resources,
        machine,
    }))
}

async fn observe(
    settings: &Settings,
    _known: Vec<Cluster>,
) -> Result<Observation> {
    // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
    let config = kubernetes::Configuration::read(settings).await?;
    let mut clusters = Vec::new();
    for registered in configured_clusters(&config) {
        let resources = cluster(&config, &registered).await;
        clusters.push((registered, resources));
    }
    Ok(Observation::Clusters(clusters))
}

impl Observation {
    pub(crate) fn apply(self, document: &mut Document) {
        match self {
            Self::Native(observation) => observation.apply(document),
            Self::Clusters(clusters) => apply_clusters(document, clusters),
        }
        cluster_graph(document);
        document.graph.normalize();
        document.revision = document.revision.saturating_add(1);
    }
}

impl NativeObservation {
    // 교시: "애초에 모든 코드에 lock, mutex, rwlock, semaphore, 공유자원이나
    // 이와 비슷한 것을 구현할 수 없다."
    // Apply native observations to the current ledger-owned document. Mounts,
    // memberships and unrelated mutations retain their current owners.
    pub(crate) fn apply(self, document: &mut Document) {
        let Self {
            mut graph,
            mut resources,
            machine,
        } = self;
        // 교시: "모든 데이터는 wasm-direct-fs 체계로 관리되어야 한다."
        // A new observation keeps the memberships already established for this
        // physical node; the persisted ledger owns their lifetime.
        for resource in &mut resources {
            if resource.kind == ResourceKind::Node
                && let Some(previous) = document.resources.get(&resource.id)
                && previous.uuid == resource.uuid
                && previous.details["guestMachines"].is_array()
            {
                resource.details["guestMachines"] =
                    previous.details["guestMachines"].clone();
            }
        }
        // 교시: "모든 리소스는 고유한 UUID 를 가지도록 하라."
        // A mounted namespace is a projection of its source resource. Its
        // native frontend must not become another independent physical
        // resource.
        let same_path = |path: &str, target: &str| {
            cfg_select! {
                windows => path
                    .trim_end_matches(['\\', '/'])
                    .eq_ignore_ascii_case(target.trim_end_matches(['\\', '/'])),
                _ => path == target,
            }
        };
        let mut projections = Vec::new();
        resources.retain(|resource| {
            let projected = document.mounts.values().any(|mount| {
                mount.state == "mounted"
                    && mount.resource != resource.id
                    && (resource.details["mountPoint"]
                        .as_str()
                        .is_some_and(|path| same_path(path, &mount.target))
                        || resource.details["mountpoints"]
                            .as_array()
                            .is_some_and(|paths| {
                                paths.iter().any(|path| {
                                    path.as_str().is_some_and(|path| {
                                        same_path(path, &mount.target)
                                    })
                                })
                            }))
            });
            if projected {
                projections.push(resource.id.clone());
            }
            !projected
        });
        graph
            .vertices
            .retain(|vertex| !projections.contains(&vertex.id));
        graph.edges.retain(|edge| {
            !projections.contains(&edge.from) && !projections.contains(&edge.to)
        });
        // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
        // The native scan replaces the local topology and resources.
        document.graph = graph;
        document.resources.retain(|_, resource| {
            // 교시: "모든 마운트 버튼은 현재 로컬 컨트롤러에 대한
            // 마운트여야 한다." A mounted source can share this physical host
            // with its Windows or Linux guest; its owning controller retains
            // it.
            resource.details["sourceController"].is_string()
                || resource.machine != machine
                || !matches!(
                    resource.group.as_str(),
                    "Local" | "Local network" | "Local storage"
                )
        });
        for resource in resources {
            document.resources.insert(resource.id.clone(), resource);
        }
    }
}

fn apply_clusters(
    document: &mut Document,
    clusters: Vec<(Cluster, Result<Vec<Resource>>)>,
) {
    // 교시: "클러스터 등록이나 파일시스템 등록, 설정 가져오기,
    // 새로고침 따위를 사용자가 직접 하는 경우가 없어야 한다."
    for previous in &document.clusters {
        if !clusters.iter().any(|(current, _)| {
            current.context == previous.context
                && current.namespace == previous.namespace
        }) {
            document.resources.retain(|_, resource| {
                resource.group != previous.context
                    || resource.namespace != previous.namespace
                    || resource.details["sourceController"].is_string()
            });
        }
    }
    document.clusters = clusters
        .iter()
        .map(|(current, _)| current.clone())
        .collect();
    document.graph.vertices.retain(|vertex| match &vertex.body {
        Body::Cluster(_) => false,
        Body::Machine(machine) if machine.origin == Origin::Kubernetes => {
            document.resources.values().any(|resource| {
                resource.kind == ResourceKind::Node
                    && resource.details["platform"].as_str()
                        == Some(platform::OS)
                    && resource.machine == machine.machine_id
            })
        }
        _ => true,
    });
    let vertices: BTreeSet<_> = document
        .graph
        .vertices
        .iter()
        .map(|vertex| vertex.id.as_str())
        .collect();
    document.graph.edges.retain(|edge| {
        vertices.contains(edge.from.as_str())
            && vertices.contains(edge.to.as_str())
    });
    for (registered, observation) in clusters {
        match observation {
            Ok(resources) => {
                document.resources.retain(|_, resource| {
                    resource.group != registered.context
                        || resource.namespace != registered.namespace
                });
                for resource in resources {
                    document.resources.insert(resource.id.clone(), resource);
                }
            }
            Err(error) => {
                if let Some(resource) =
                    document.resources.values_mut().find(|resource| {
                        resource.kind == ResourceKind::Kubernetes
                            && resource.group == registered.context
                            && resource.namespace == registered.namespace
                    })
                {
                    resource.details["discoveryError"] =
                        Value::String(error.to_string());
                }
            }
        }
    }
}
