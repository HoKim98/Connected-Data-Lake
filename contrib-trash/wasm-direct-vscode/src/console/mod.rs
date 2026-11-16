//! The VS Code console reads the controller workspace into native views.

mod consts;

use self::consts::*;
use alloc::{
    collections::BTreeSet,
    format,
    string::{String, ToString},
    vec::Vec,
};
use napi_derive::napi;
use serde_json::{Map, Value, json};

// 교시: "하단 바 (VPN 연결 수, 원격 데스크톱 세션 숫자, 파일시스템 마운트 수
// 등 수량을 아주 간단히 보여주고, 클릭한 경우 vscode extension 전용
// 대시보드로 안내, 여기서 대시보드는 콘솔의 것과 그대로 연동)"
// One snapshot feeds the status bar, the side panel and the dashboard.
#[napi]
pub fn console_snapshot(
    workspace: String,
    dashboards: String,
    telemetry: String,
    accounts: String,
    controller: String,
    now: f64,
) -> napi::Result<String> {
    let mut workspace = parse(&workspace)?;
    let dashboards = parse(&dashboards)?;
    let telemetry = parse(&telemetry)?;
    let accounts = parse(&accounts)?;
    let records = workspace["document"]["controllers"]
        .as_object_mut()
        .map(core::mem::take)
        .unwrap_or_default();
    let mut controllers = Vec::new();
    let mut resources = Vec::new();
    let mut mounts = Vec::new();
    let mut peers = BTreeSet::new();
    let mut catalog = BTreeSet::new();
    for (_, mut record) in records {
        let id = text(&record["info"]["id"]).to_string();
        let local = id == controller;
        // 교시: "인지가능한 모든 리소스를 등록해야 하므로"
        if !local && !online(&record, now) {
            continue;
        }
        if local {
            record["telemetry"] = telemetry.clone();
        }
        let mut hidden = BTreeSet::new();
        for resource in record["snapshot"]["resources"]
            .as_object()
            .into_iter()
            .flat_map(Map::values)
        {
            if absent(resource) {
                hidden.insert(text(&resource["id"]).to_string());
                hidden.insert(text(&resource["uuid"]).to_string());
                continue;
            }
            if !catalog.insert(format!("{id}/{}", text(&resource["id"]))) {
                continue;
            }
            for peer in resource["details"]["vpn"]["peers"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|peer| peer["connected"] == true)
            {
                let remote =
                    [&peer["controller"], &peer["id"], &peer["publicKey"]]
                        .into_iter()
                        .map(text)
                        .find(|value| !value.is_empty())
                        .unwrap_or_default();
                let mut pair = [id.as_str(), remote];
                pair.sort();
                peers.insert(pair.join("/"));
            }
            let mut resource = resource.clone();
            resource["controller"] = id.as_str().into();
            resources.push(resource);
        }
        visible(&mut record["snapshot"]["graph"], &hidden);
        // 교시: "모든 마운트 버튼은 현재 로컬 컨트롤러에 대한 마운트여야 한다."
        if local {
            for mount in record["snapshot"]["mounts"]
                .as_object()
                .into_iter()
                .flat_map(Map::values)
                .filter(|mount| mount["state"] == MOUNTED)
            {
                let mut mount = mount.clone();
                mount["controller"] = id.as_str().into();
                mounts.push(mount);
            }
        }
        controllers.push(record);
    }
    let desktops: u64 = controllers
        .iter()
        .filter_map(|record| record["telemetry"]["desktopSessions"].as_u64())
        .sum();
    let (vpn, mounted) = (peers.len(), mounts.len());
    Ok(json!({
        "controller":controller,
        "user":workspace["user"],
        "profile":workspace["profile"],
        "accounts":accounts,
        "controllers":controllers,
        "resources":resources,
        "mounts":mounts,
        "dashboards":dashboards["state"],
        "counts":{"vpn":vpn,"desktops":desktops,"mounts":mounted},
        "status":{
            "text":format!("$(globe) {vpn}  $(remote) {desktops}  $(database) {mounted}"),
            "tooltip":format!("Data Pond\nVPN connections: {vpn}\nRemote desktop sessions: {desktops}\nFilesystem mounts: {mounted}"),
        },
    })
    .to_string())
}

// 교시: "좌측 패널 (콘솔의 메뉴/탭 기능을 대체, 즉 vscode 에 맞춘 콘솔
// 재구현)"
// Each console menu entry expands into its own native rows.
#[napi]
pub fn console_children(
    snapshot: String,
    node: String,
) -> napi::Result<String> {
    let snapshot = parse(&snapshot)?;
    let node = parse(&node)?;
    let items = match node["view"].as_str() {
        None => sections(),
        Some("section") => section(&snapshot, text(&node["section"])),
        Some("kind") => kind(&snapshot, text(&node["kind"])),
        Some("vertex") => vertex(
            &snapshot,
            text(&node["controller"]),
            node["vertex"].as_str(),
        ),
        Some("device") => device(&snapshot, text(&node["controller"])),
        Some(_) => Vec::new(),
    };
    Ok(Value::Array(items).to_string())
}

fn sections() -> Vec<Value> {
    SECTIONS
        .iter()
        .map(|(id, label, icon)| match *id {
            // 교시: "클릭한 경우 vscode extension 전용 대시보드로 안내"
            "overview" => {
                item(*label, icon, json!({"view":"dashboard"}), false)
            }
            _ => {
                item(*label, icon, json!({"view":"section","section":id}), true)
            }
        })
        .collect()
}

fn section(snapshot: &Value, id: &str) -> Vec<Value> {
    let controllers = list(&snapshot["controllers"]);
    match id {
        // 교시: "여기서 대시보드는 콘솔의 것과 그대로 연동"
        "dashboards" => list(&snapshot["dashboards"]["pages"])
            .iter()
            .map(|page| {
                let mut row = item(
                    page["name"].clone(),
                    "dashboard",
                    json!({"view":"dashboard","id":page["id"]}),
                    false,
                );
                if page["id"] == snapshot["dashboards"]["default"] {
                    row["description"] = "Default".into();
                }
                row
            })
            .collect(),
        "resources" => {
            let resources = list(&snapshot["resources"]);
            let mut kinds: Vec<(String, String, String)> = KINDS
                .iter()
                .map(|(kind, label, icon)| {
                    (kind.to_string(), label.to_string(), icon.to_string())
                })
                .collect();
            for resource in resources {
                let kind = text(&resource["kind"]);
                if !kinds.iter().any(|(known, ..)| known == kind) {
                    kinds.push((kind.into(), kind.into(), VERTEX.into()));
                }
            }
            kinds
                .into_iter()
                .filter_map(|(kind, label, icon)| {
                    let count = resources
                        .iter()
                        .filter(|resource| resource["kind"] == kind.as_str())
                        .count();
                    (count > 0).then(|| {
                        let mut row = item(
                            label,
                            &icon,
                            json!({"view":"kind","kind":kind}),
                            true,
                        );
                        row["description"] = count.to_string().into();
                        row
                    })
                })
                .collect()
        }
        "topology" => controllers
            .iter()
            .map(|record| {
                let mut row = item(
                    name(record),
                    "device-desktop",
                    json!({"view":"vertex","controller":record["info"]["id"],"vertex":null}),
                    true,
                );
                row["description"] = platform(record).into();
                row
            })
            .collect(),
        "devices" => controllers
            .iter()
            .map(|record| {
                let mut row = item(
                    name(record),
                    "device-desktop",
                    json!({"view":"device","controller":record["info"]["id"]}),
                    true,
                );
                row["description"] = platform(record).into();
                row
            })
            .collect(),
        // 교시: "파일시스템에서 마운트가능한 디렉토리 및 장치는 우측 탭에
        // '열기' 뿐만 아니라 '마운트' 버튼도 추가한다."
        "files" => {
            let mut rows: Vec<Value> = list(&snapshot["mounts"])
                .iter()
                .map(|mount| {
                    let source = list(&snapshot["resources"])
                        .iter()
                        .find(|resource| resource["id"] == mount["resource"])
                        .map_or_else(
                            || text(&mount["resource"]).to_string(),
                            |resource| text(&resource["name"]).to_string(),
                        );
                    let mut row = item(
                        mount["target"].clone(),
                        "database",
                        json!({"view":"mount","controller":mount["controller"],"id":mount["id"],
                            "resource":mount["resource"],"target":mount["target"]}),
                        false,
                    );
                    row["description"] = format!("{source}, Mounted").into();
                    row["context"] = MOUNT.into();
                    row
                })
                .collect();
            rows.extend(controllers.iter().map(|record| {
                let mut row = item(
                    name(record),
                    "device-desktop",
                    json!({"view":"volumes","controller":record["info"]["id"]}),
                    true,
                );
                row["description"] = platform(record).into();
                row
            }));
            rows
        }
        // 교시: "원격 데스크톱도 마찬가지다, 로컬 컨트롤러가 없다면 원격
        // 데스크톱도 없다."
        "desktops" => controllers
            .iter()
            .map(|record| {
                let mut row = item(
                    name(record),
                    "remote",
                    json!({"view":"desktop","controller":record["info"]["id"]}),
                    false,
                );
                row["description"] = format!(
                    "{} sessions",
                    record["telemetry"]["desktopSessions"].as_u64().unwrap_or(0)
                )
                .into();
                row
            })
            .collect(),
        // 교시: "써드파티 계정 관리 시스템을 도입하고 기본으로 한다."
        "account" => {
            let user = &snapshot["user"];
            let mut rows = alloc::vec![
                row("account", text(&user["name"]), text(&user["email"])),
                row("person", "Username", text(&user["username"])),
            ];
            for link in list(&snapshot["accounts"]["links"]) {
                rows.push(row(
                    "key",
                    "Identity source",
                    text(&link["provider"]["issuer"]),
                ));
            }
            rows.push(row(
                "device-desktop",
                "Devices",
                &controllers.len().to_string(),
            ));
            rows
        }
        _ => Vec::new(),
    }
}

fn kind(snapshot: &Value, kind: &str) -> Vec<Value> {
    let mut resources: Vec<&Value> = list(&snapshot["resources"])
        .iter()
        .filter(|resource| resource["kind"] == kind)
        .collect();
    resources.sort_by_key(|resource| text(&resource["name"]).to_lowercase());
    let icon = KINDS
        .iter()
        .find(|(known, ..)| *known == kind)
        .map_or(VERTEX, |(.., icon)| icon);
    resources
        .into_iter()
        .map(|resource| {
            let owner = controller(snapshot, text(&resource["controller"]));
            let mut row = item(
                resource["name"].clone(),
                icon,
                json!({"view":"resource","controller":resource["controller"],"id":resource["id"]}),
                false,
            );
            row["description"] = owner.map(name).unwrap_or_default().into();
            row["tooltip"] = details(resource).into();
            row
        })
        .collect()
}

// 교시: "VPN 활성화 시 네트워크 토폴로지에도 점선으로 표기해야 한다."
fn vertex(snapshot: &Value, id: &str, vertex: Option<&str>) -> Vec<Value> {
    let Some(record) = controller(snapshot, id) else {
        return Vec::new();
    };
    let graph = &record["snapshot"]["graph"];
    let edges = list(&graph["edges"]);
    let vertices = list(&graph["vertices"]);
    let targets: Vec<(&Value, Option<&Value>)> = match vertex {
        None => vertices
            .iter()
            .filter(|vertex| {
                !edges.iter().any(|edge| edge["to"] == vertex["id"])
            })
            .map(|vertex| (vertex, None))
            .collect(),
        Some(parent) => edges
            .iter()
            .filter(|edge| edge["from"] == parent)
            .filter_map(|edge| {
                vertices
                    .iter()
                    .find(|vertex| vertex["id"] == edge["to"])
                    .map(|vertex| (vertex, Some(edge)))
            })
            .collect(),
    };
    let mut rows: Vec<Value> = targets
        .into_iter()
        .map(|(vertex, edge)| {
            let kind = text(&vertex["kind"]);
            let icon = VERTICES
                .iter()
                .find(|(known, _)| *known == kind)
                .map_or(VERTEX, |(_, icon)| icon);
            // 교시: "별칭이나 human-readable UI/UX 등 표현법과는 구분하라."
            let resource =
                &record["snapshot"]["resources"][text(&vertex["id"])];
            let label = [
                &resource["name"],
                &vertex["name"],
                &vertex["address"],
                &vertex["id"],
            ]
            .into_iter()
            .map(text)
            .find(|value| !value.is_empty())
            .unwrap_or_default();
            let children =
                edges.iter().any(|edge| edge["from"] == vertex["id"]);
            let mut row = item(
                label,
                icon,
                json!({"view":"vertex","controller":id,"vertex":vertex["id"]}),
                children,
            );
            row["description"] = if vertex["link_kind"] == "wireguard" {
                "VPN".into()
            } else {
                edge.map_or("", |edge| match text(&edge["kind"]) {
                    "contains" => "",
                    other => other,
                })
                .into()
            };
            row
        })
        .collect();
    rows.sort_by_key(|row| text(&row["label"]).to_lowercase());
    rows
}

fn device(snapshot: &Value, id: &str) -> Vec<Value> {
    let Some(record) = controller(snapshot, id) else {
        return Vec::new();
    };
    let telemetry = &record["telemetry"];
    let cores = telemetry["cpuCount"].as_f64().unwrap_or(0.0);
    let percent = telemetry["cpuPercent"].as_f64().unwrap_or(0.0);
    let memory = telemetry["totalMemoryBytes"].as_f64().unwrap_or(0.0);
    let free = telemetry["availableMemoryBytes"].as_f64().unwrap_or(0.0);
    let mut rows = alloc::vec![
        row(
            "device-desktop",
            "Platform",
            &format!("{}, {}", platform(record), text(&record["info"]["arch"])),
        ),
        row(
            "pulse",
            "Compute",
            &format!("{:.1} / {cores} cores", cores * percent / 100.0),
        ),
        row(
            "server",
            "Memory",
            &format!("{} of {}", bytes(memory - free), bytes(memory)),
        ),
    ];
    for disk in list(&telemetry["disks"]) {
        let total = disk["totalBytes"].as_f64().unwrap_or(0.0);
        let available = disk["availableBytes"].as_f64().unwrap_or(0.0);
        rows.push(row(
            "database",
            &format!("{} ({})", text(&disk["name"]), text(&disk["mountPoint"])),
            &format!("{} available of {}", bytes(available), bytes(total)),
        ));
    }
    rows.push(row(
        "remote",
        "Remote desktop sessions",
        &telemetry["desktopSessions"]
            .as_u64()
            .unwrap_or(0)
            .to_string(),
    ));
    rows
}

fn details(resource: &Value) -> String {
    let data = &resource["details"];
    let mut lines = alloc::vec![text(&resource["name"]).to_string()];
    let kind = text(&resource["kind"]);
    lines.push(
        KINDS
            .iter()
            .find(|(known, ..)| *known == kind)
            .map_or(kind, |(_, label, _)| label)
            .to_string(),
    );
    for (key, label) in
        [("mountPoint", "Location"), ("filesystem", "Filesystem")]
    {
        if let Some(value) = data[key].as_str() {
            lines.push(format!("{label}: {value}"));
        }
    }
    if let (Some(total), Some(available)) =
        (data["totalBytes"].as_f64(), data["availableBytes"].as_f64())
    {
        lines.push(format!(
            "{} available of {}",
            bytes(available),
            bytes(total)
        ));
    }
    let addresses: Vec<&str> =
        list(&data["addresses"]).iter().map(text).collect();
    if !addresses.is_empty() {
        lines.push(addresses.join(", "));
    }
    lines.join("\n")
}

fn item(
    label: impl Into<Value>,
    icon: &str,
    data: Value,
    children: bool,
) -> Value {
    json!({"label":label.into(),"icon":icon,"data":data,"children":children})
}

fn row(icon: &str, label: &str, description: &str) -> Value {
    let mut row =
        item(label, icon, json!({"view":"info","label":label}), false);
    row["description"] = description.into();
    row
}

fn controller<'a>(snapshot: &'a Value, id: &str) -> Option<&'a Value> {
    list(&snapshot["controllers"])
        .iter()
        .find(|record| record["info"]["id"] == id)
}

fn name(record: &Value) -> String {
    [&record["label"], &record["info"]["name"]]
        .into_iter()
        .map(text)
        .find(|value| !value.is_empty())
        .unwrap_or_default()
        .to_string()
}

fn platform(record: &Value) -> &'static str {
    let platform = text(&record["info"]["platform"]);
    PLATFORMS
        .iter()
        .find(|(known, _)| *known == platform)
        .map_or("", |(_, label)| label)
}

fn online(record: &Value, now: f64) -> bool {
    record["stopped"] != true
        && record["revoked"] != true
        && now - record["lastSeen"].as_f64().unwrap_or(0.0) <= ONLINE_SECONDS
}

// 교시: "여기서 대시보드는 콘솔의 것과 그대로 연동"
// The console hides failed surveys and links that are down.
fn absent(resource: &Value) -> bool {
    let details = &resource["details"];
    !details["discoveryError"].is_null()
        || details["linkUp"] == false
        || list(&details["status"]["conditions"])
            .iter()
            .any(|condition| {
                condition["type"] == READY
                    && NOT_READY
                        .iter()
                        .any(|status| condition["status"] == *status)
            })
}

fn visible(graph: &mut Value, hidden: &BTreeSet<String>) {
    let Some(vertices) = graph["vertices"].as_array_mut() else {
        return;
    };
    vertices.retain(|vertex| {
        !hidden.contains(text(&vertex["id"]))
            && vertex["present"] != false
            && vertex["linkUp"] != false
            && !DOWN
                .contains(&text(&vertex["oper_state"]).to_lowercase().as_str())
    });
    let shown: BTreeSet<String> = vertices
        .iter()
        .map(|vertex| text(&vertex["id"]).to_string())
        .collect();
    if let Some(edges) = graph["edges"].as_array_mut() {
        edges.retain(|edge| {
            shown.contains(text(&edge["from"]))
                && shown.contains(text(&edge["to"]))
        });
    }
}

fn bytes(value: f64) -> String {
    let value = value.max(0.0);
    let mut exponent = 0;
    let mut scaled = value;
    while scaled >= UNIT && exponent + 1 < UNITS.len() {
        scaled /= UNIT;
        exponent += 1;
    }
    if exponent > 1 {
        format!("{scaled:.1} {}", UNITS[exponent])
    } else {
        format!("{scaled:.0} {}", UNITS[exponent])
    }
}

fn list(value: &Value) -> &[Value] {
    value.as_array().map_or(&[], Vec::as_slice)
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or_default()
}

fn parse(value: &str) -> napi::Result<Value> {
    serde_json::from_str(value)
        .map_err(|error| napi::Error::from_reason(error.to_string()))
}
