//! Controller-owned tunnel keys and endpoint negotiation.

mod consts;
mod key;
// 교시: "VPN 장치 아이콘에도 드라이브와 같은 조치를 한다."
#[cfg(windows)]
mod icon;

use self::consts::*;
use crate::{Settings, peer::Endpoint};
use alloc::{
    boxed::Box,
    collections::{BTreeMap, VecDeque},
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::net::{Ipv4Addr, SocketAddrV4};
use polylogy_graph::{Body, Edge, EdgeBody, Vertex, vertex::NetInterface};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use wasm_direct_console::{
    Document, Resource, ResourceKind, config::Vpn, identity,
};
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    fd::RawFd,
    pipe::{TypedPipe2, TypedTx},
    result::Result,
    runtime,
};
use wasm_direct_vpn::{Options, Peer, Tunnel};

// 교시: "VPN 홀펀칭 외 목적의 중계란 없다."
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Descriptor {
    id: String,
    public_key: String,
    address: String,
    endpoints: Vec<String>,
    peer: Endpoint,
}

struct Active {
    tunnel: Tunnel,
    // 교시: "VPN 설정은 컨트롤러 종료나 재부팅 혹은 컨테이너 재시작 시
    // 휘발되도록 보장되어야 한다."
    #[cfg(target_os = "linux")]
    stored: Stored,
    #[cfg(windows)]
    icon: icon::Registration,
    descriptor: Descriptor,
    observed_endpoint: Option<String>,
    options: Options,
    connections: BTreeMap<String, Connection>,
    proposals: BTreeMap<String, Pair>,
    #[cfg(windows)]
    learned: BTreeMap<String, LearnedEndpoint>,
}

impl Active {
    // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수
    // 없다." Keep the owned tunnel while publishing current native addresses.
    fn endpoint(&mut self, endpoint: Endpoint) {
        self.descriptor.endpoints =
            self.observed_endpoint.iter().cloned().collect();
        for address in &endpoint.addresses {
            if let Some(address) = address
                .strip_prefix("http://")
                .and_then(|value| value.parse::<SocketAddrV4>().ok())
                && !address.ip().is_loopback()
                && *address.ip() != self.tunnel.address
            {
                let value = SocketAddrV4::new(*address.ip(), self.tunnel.port)
                    .to_string();
                if !self.descriptor.endpoints.contains(&value) {
                    self.descriptor.endpoints.push(value);
                }
            }
        }
        self.descriptor.peer = endpoint;
    }

    // 교시: "파일 마운트, VPN 등 일체는 컨트롤러 종료 시 자동으로
    // 제거되도록 하라."
    async fn close(self) -> Result<()> {
        let closed = self.tunnel.close().await;
        let removed = cfg_select! {
            windows => self.icon.close().await,
            _ => Ok(()),
        };
        closed.and(removed)
    }

    // 교시: "암호화 등 각종 옵션은 모두 사용자가 선택할 수 있어야 하고"
    async fn configure(&self, preferences: Preferences) -> Result<()> {
        self.tunnel.configure(preferences.mtu).await?;
        for peer in self.connections.values() {
            self.tunnel
                .configure_peer(
                    &peer.public_key,
                    Options {
                        mtu: preferences.mtu,
                        keepalive: preferences.keepalive,
                        preshared_key: peer.key,
                    },
                )
                .await?;
        }
        Ok(())
    }
}

// 교시: "암호화 등 각종 옵션은 모두 사용자가 선택할 수 있어야 하고"
#[derive(Copy, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Preferences {
    mtu: u32,
    keepalive: u16,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Stored {
    #[serde(skip_serializing_if = "String::is_empty")]
    key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    preferences: Option<Preferences>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pairs: BTreeMap<String, Pair>,
    #[cfg(windows)]
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    networks: BTreeMap<String, Networks>,
}

fn preferences(settings: &Settings) -> Result<&crate::configuration::Owner> {
    settings
        .preferences
        .as_ref()
        .ok_or_else(|| ErrorKind::NotConnected.into())
}

async fn read_pair(
    active: &Active,
    settings: &Settings,
    id: &str,
) -> Result<Option<Pair>> {
    cfg_select! {
        target_os = "linux" => {
            let _ = settings;
            Ok(active.stored.pairs.get(id).cloned())
        }
        _ => {
            let _ = active;
            let id = id.to_string();
            preferences(settings)?
                .read(move |state| {
                    Ok(state
                        .vpn
                        .as_ref()
                        .and_then(|vpn| vpn.pairs.get(&id))
                        .cloned())
                })
                .await
        }
    }
}

async fn write_pair(
    active: &mut Active,
    settings: &Settings,
    id: &str,
    pair: Pair,
) -> Result<()> {
    cfg_select! {
        target_os = "linux" => {
            let _ = settings;
            active.stored.pairs.insert(id.to_string(), pair);
            Ok(())
        }
        _ => {
            let _ = active;
            let id = id.to_string();
            preferences(settings)?
                .change(move |state| {
                    state
                        .vpn
                        .get_or_insert_with(Stored::default)
                        .pairs
                        .insert(id, pair);
                    Ok(())
                })
                .await
        }
    }
}

#[cfg(windows)]
async fn read_networks(
    settings: &Settings,
    id: &str,
) -> Result<Option<Networks>> {
    let id = id.to_string();
    preferences(settings)?
        .read(move |state| {
            Ok(state
                .vpn
                .as_ref()
                .and_then(|vpn| vpn.networks.get(&id))
                .cloned())
        })
        .await
}

#[cfg(windows)]
async fn write_networks(
    settings: &Settings,
    id: &str,
    networks: Networks,
) -> Result<()> {
    let id = id.to_string();
    preferences(settings)?
        .change(move |state| {
            state
                .vpn
                .get_or_insert_with(Stored::default)
                .networks
                .insert(id, networks);
            Ok(())
        })
        .await
}

async fn write_preferences(
    active: &mut Active,
    settings: &Settings,
    value: Preferences,
) -> Result<()> {
    cfg_select! {
        target_os = "linux" => {
            let _ = settings;
            active.stored.preferences = Some(value);
            Ok(())
        }
        _ => {
            let _ = active;
            preferences(settings)?
                .change(move |state| {
                    state.vpn.get_or_insert_with(Stored::default).preferences =
                        Some(value);
                    Ok(())
                })
                .await
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Configuration {
    mtu: u32,
    keepalive: u16,
    peers: Vec<PeerPreference>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PeerPreference {
    controller: String,
    preshared_key: bool,
    #[cfg(windows)]
    #[serde(default)]
    networks: Option<Vec<String>>,
}

// 교시: "모든 데이터는 wasm-direct-fs 체계로 관리되어야 한다."
#[cfg(windows)]
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Networks {
    #[serde(with = "key")]
    local_key: [u8; KEY_BYTES],
    #[serde(with = "key")]
    remote_key: [u8; KEY_BYTES],
    prefixes: Vec<String>,
}

// 교시: "모든 데이터는 wasm-direct-fs 체계로 관리되어야 한다."
#[cfg(windows)]
#[derive(Clone)]
struct LearnedEndpoint {
    local_key: [u8; KEY_BYTES],
    remote_key: [u8; KEY_BYTES],
    instance: String,
    address: String,
}

// 교시: "모든 데이터는 wasm-direct-fs 체계로 관리되어야 한다."
// A pair owns its additional key. Public descriptors and resource rows
// contain only the enabled choice, never the stored secret.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Pair {
    #[serde(with = "key")]
    local_key: [u8; KEY_BYTES],
    #[serde(with = "key")]
    remote_key: [u8; KEY_BYTES],
    #[serde(
        default,
        with = "key::optional",
        skip_serializing_if = "Option::is_none"
    )]
    preshared_key: Option<[u8; KEY_BYTES]>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Agreement {
    controller: String,
    public_key: [u8; KEY_BYTES],
    recipient: String,
    preshared_key: Option<[u8; KEY_BYTES]>,
}

// 교시: "VPN 활성화 시 네트워크 토폴로지에도 점선으로 표기해야 한다."
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct Connection {
    id: String,
    controller: String,
    address: String,
    endpoint: String,
    connected: bool,
    preshared_key: bool,
    #[cfg(windows)]
    networks: Vec<String>,
    #[serde(skip)]
    peer: Endpoint,
    #[serde(skip)]
    public_key: [u8; KEY_BYTES],
    #[serde(skip)]
    key: Option<[u8; KEY_BYTES]>,
}

// 교시: "wasm-direct-core task spawn + pipe2 로 io_uring 이나 NVMe 와
// 같이 해당 작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기"
// Only the owner task holds the native interface, peer keys and preferences.
// A submitted message transfers its request and its one-use reply pipe.
enum Command {
    Call(Box<Request>, TypedTx<Result<Value>>),
    Received(Result<Value>),
}

enum Request {
    Prepare(Settings, Endpoint, Vpn),
    Connect(Settings, Descriptor, Option<SocketAddrV4>),
    Configure(Settings, String, Configuration),
    Agree(Settings, Agreement),
    Recover(Settings, String, String, bool),
    Endpoint(String),
    #[cfg(windows)]
    Network(Endpoint),
    #[cfg(windows)]
    Lan(String),
    Connected(Settings, String, Option<String>),
    Observe,
    Idle,
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    Handoff,
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    Adopt(Settings, Handoff),
    #[cfg(target_os = "linux")]
    Leave,
    Close,
}

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
// 하는 것을 포함한다."
// A Linux resident hands its tunnel to its successor: the procfs path of the
// namespace descriptor and the published tunnel values. The kernel keeps the
// device, its key, port and every peer session across the handover.
// A Windows or macOS resident hands the published tunnel values, its port
// and every peer: the stored key stays in the settings file, and the
// successor opens the adapter or utun on the same port with every handed peer
// configured at once, so each peer session returns with its next handshake.
cfg_select! {
    target_os = "linux" => {
        #[derive(Serialize, Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        pub struct Handoff {
            pub(crate) namespace: String,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            held: Option<i32>,
            descriptor: Descriptor,
            observed_endpoint: Option<String>,
            mtu: u32,
            keepalive: u16,
        }
    }
    any(target_os = "macos", windows) => {
        #[derive(Serialize, Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        pub struct Handoff {
            descriptor: Descriptor,
            observed_endpoint: Option<String>,
            port: u16,
            mtu: u32,
            keepalive: u16,
            peers: Vec<Handed>,
        }

        #[derive(Serialize, Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Handed {
            id: String,
            controller: String,
            address: String,
            endpoint: String,
            #[cfg(windows)]
            networks: Vec<String>,
            peer: Endpoint,
            #[serde(with = "key")]
            public_key: [u8; KEY_BYTES],
            #[serde(
                default,
                with = "key::optional",
                skip_serializing_if = "Option::is_none"
            )]
            key: Option<[u8; KEY_BYTES]>,
        }
    }
    _ => {}
}

#[cfg(target_os = "linux")]
impl Handoff {
    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
    // 않게 하는 것을 포함한다."
    // The successor holds the namespace from its first moment, before it
    // waits for the listener its predecessor releases at its end.
    pub(crate) fn hold(&mut self) -> Result<()> {
        self.held = Some(Tunnel::hold(&self.namespace)?);
        Ok(())
    }
}

pub struct Sessions {
    commands: TypedTx<Command, RawFd>,
}

struct Owner {
    active: Option<Active>,
    requests: TypedPipe2<Command>,
    results: TypedTx<Command, RawFd>,
    pending: VecDeque<Command>,
}

// 교시: "원격 데스크톱은 끊기는 일이 없어야 한다."
// The proposal is owned by its operation. Crossing authenticated agreements
// carry their values here; no shared flag or borrowed native state escapes.
struct Proposal {
    peer: Connection,
    choice: Option<[u8; KEY_BYTES]>,
    crossing: Vec<Agreement>,
}

struct Network {
    endpoint: Endpoint,
    message: Message,
}

enum Message {
    Peer,
    Agreement(Agreement),
    #[cfg(windows)]
    Resources,
}

impl Sessions {
    pub async fn new() -> Result<Self> {
        let (commands, _) =
            crate::task::owner(COMMAND_CAPACITY, |commands| async move {
                let results = commands.tx.detach();
                let owner = Owner {
                    active: None,
                    requests: commands,
                    results,
                    pending: VecDeque::new(),
                };
                let result = owner.run().await;
                if let Err(error) = &result {
                    crate::relay::trace(format_args!(
                        "VPN work queue: {error}"
                    ));
                }
                result
            })
            .await?;
        Ok(Self { commands })
    }

    async fn submit(&self, request: Request) -> Result<Value> {
        let reply = builtins::pipe::pipe2(REPLY_CAPACITY).await?;
        let result = match self
            .commands
            .send(Command::Call(Box::new(request), reply.tx))
            .await
        {
            Ok(()) => crate::task::receive(&reply.rx)
                .await
                .and_then(|value| value),
            Err(error) => Err(error),
        };
        let closed = reply.rx.close().await;
        let value = result?;
        closed?;
        Ok(value)
    }

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
    // 끊기지 않게 하는 것을 포함한다."
    pub(crate) async fn is_empty(&self) -> Result<bool> {
        Ok(self.submit(Request::Idle).await? == true)
    }

    pub async fn prepare(
        &self,
        settings: &Settings,
        endpoint: Endpoint,
        config: Vpn,
    ) -> Result<Value> {
        self.submit(Request::Prepare(settings.clone(), endpoint, config))
            .await
    }

    pub async fn connect(
        &self,
        settings: &Settings,
        descriptor: Descriptor,
    ) -> Result<Value> {
        let direct =
            crate::peer::direct(&descriptor.peer)
                .await?
                .and_then(|address| {
                    address
                        .strip_prefix("http://")?
                        .parse::<SocketAddrV4>()
                        .ok()
                });
        self.submit(Request::Connect(settings.clone(), descriptor, direct))
            .await
    }

    pub async fn configure(
        &self,
        settings: &Settings,
        token: &str,
        configuration: Configuration,
    ) -> Result<Value> {
        self.submit(Request::Configure(
            settings.clone(),
            token.into(),
            configuration,
        ))
        .await
    }

    pub async fn agree(
        &self,
        settings: &Settings,
        agreement: Agreement,
    ) -> Result<Value> {
        self.submit(Request::Agree(settings.clone(), agreement))
            .await
    }

    pub async fn recover(
        &self,
        settings: &Settings,
        token: &str,
        controller: &str,
        reachable: bool,
    ) -> Result<Option<String>> {
        let value = self
            .submit(Request::Recover(
                settings.clone(),
                token.into(),
                controller.into(),
                reachable,
            ))
            .await?;
        Ok(serde_json::from_value(value)?)
    }

    pub async fn endpoint(&self, controller: &str) -> Option<Endpoint> {
        self.submit(Request::Endpoint(controller.into()))
            .await
            .ok()
            .and_then(|value| serde_json::from_value(value).ok())
            .flatten()
    }

    // 교시: "한 컨트롤러가 다른 컨트롤러의 망을 사용할 수 있어야 한다."
    #[cfg(windows)]
    pub async fn network(
        &self,
        endpoint: Endpoint,
    ) -> Result<Option<Endpoint>> {
        Ok(serde_json::from_value(
            self.submit(Request::Network(endpoint)).await?,
        )?)
    }

    #[cfg(windows)]
    pub async fn lan(&self, controller: &str) -> Result<Option<Endpoint>> {
        Ok(serde_json::from_value(
            self.submit(Request::Lan(controller.into())).await?,
        )?)
    }

    pub async fn connected(
        &self,
        settings: &Settings,
        controller: &str,
        address: Option<&str>,
    ) {
        if let Err(error) = self
            .submit(Request::Connected(
                settings.clone(),
                controller.into(),
                address.map(String::from),
            ))
            .await
        {
            crate::relay::trace(format_args!("VPN peer observation: {error}"));
        }
    }

    pub async fn close(&self) {
        if let Err(error) = self.submit(Request::Close).await {
            crate::relay::trace(format_args!("VPN interface cleanup: {error}"));
        }
    }

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
    // 않게 하는 것을 포함한다."
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    pub(crate) async fn handoff(&self) -> Result<Option<Handoff>> {
        Ok(serde_json::from_value(
            self.submit(Request::Handoff).await?,
        )?)
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    pub(crate) async fn adopt(
        &self,
        settings: Settings,
        handoff: Handoff,
    ) -> Result<()> {
        self.submit(Request::Adopt(settings, handoff))
            .await
            .map(|_| ())
    }

    #[cfg(target_os = "linux")]
    pub(crate) async fn leave(&self) {
        if let Err(error) = self.submit(Request::Leave).await {
            crate::relay::trace(format_args!(
                "VPN interface handover: {error}"
            ));
        }
    }

    // 교시: "이렇게 생성한 인터페이스는 Windows/Linux/맥에서 네트워크
    // 인터페이스로 인식될 수 있어야 하며" "모든 리소스는 고유한 UUID 를
    // 가지도록 하라."
    pub async fn observation(&self) -> Result<Value> {
        self.submit(Request::Observe).await
    }

    pub async fn observe(&self, document: &mut Document) -> bool {
        match self.observation().await {
            Ok(observation) => Self::apply(document, &observation),
            Err(error) => {
                crate::relay::trace(format_args!(
                    "VPN resource observation: {error}"
                ));
                false
            }
        }
    }

    // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리"
    pub fn apply(document: &mut Document, observation: &Value) -> bool {
        if observation.is_null() {
            return false;
        }
        let id = observation["id"].as_str().unwrap().to_string();
        let address = observation["address"].as_str().unwrap();
        let mtu = observation["mtu"].as_u64().unwrap() as u32;
        let Some(node) = document.resources.values().find(|resource| {
            resource.kind == ResourceKind::Node
                && resource.details["platform"] == crate::platform::OS
        }) else {
            return false;
        };
        let owner = node.id.clone();
        let machine = node.machine.clone();
        let id = &id;
        let name = cfg_select! {
            windows => format!("Wasm Direct {id}"),
            _ => format!(
                "wd{}",
                id.chars()
                    .filter(|ch| *ch != '-')
                    .take(INTERFACE_ID_CHARS)
                    .collect::<String>()
            ),
        };
        let previous = document
            .graph
            .vertices
            .iter()
            .find(|vertex| {
                matches!(&vertex.body, Body::NetInterface(data)
                    if data.name == name)
            })
            .map(|vertex| vertex.id.clone())
            .unwrap_or_else(|| id.clone());
        let mut resource = document
            .resources
            .get(&previous)
            .or_else(|| document.resources.get(id))
            .cloned()
            .unwrap_or_else(|| Resource {
                id: id.clone(),
                uuid: id.clone(),
                kind: ResourceKind::Network,
                name: "WireGuard".into(),
                group: "Local network".into(),
                namespace: "default".into(),
                machine,
                labels: BTreeMap::new(),
                details: json!({}),
            });
        resource.id = id.clone();
        resource.uuid = id.clone();
        resource.name = "WireGuard".into();
        resource.group = "Local network".into();
        resource.details["interfaceName"] = json!(name);
        resource.details["linkUp"] = json!(true);
        resource.details["addresses"] = json!([format!("{}/32", address)]);
        resource.details["vpn"] = json!({
            "protocol":"WireGuard", "address":address,
            "port":observation["port"], "mtu":mtu,
            "keepalive":observation["keepalive"],
            "peers":observation["peers"]
        });
        let changed = previous != *id
            || document.resources.get(id).is_none_or(|known| {
                known.name != resource.name
                    || known.group != resource.group
                    || known.details != resource.details
            });
        if !changed {
            return false;
        }
        if previous != *id {
            document.resources.remove(&previous);
            for vertex in &mut document.graph.vertices {
                if vertex.id == previous {
                    vertex.id = id.clone();
                }
            }
            for edge in &mut document.graph.edges {
                if edge.from == previous {
                    edge.from = id.clone();
                }
                if edge.to == previous {
                    edge.to = id.clone();
                }
            }
        }
        document.resources.insert(id.clone(), resource);
        document.graph.upsert(Vertex::new(
            id.clone(),
            Body::NetInterface(NetInterface {
                name,
                mtu: Some(mtu),
                oper_state: Some("up".into()),
                link_kind: Some("wireguard".into()),
                addresses: alloc::vec![format!("{}/32", address)],
                ..NetInterface::default()
            }),
        ));
        document.graph.connect(Edge::new(
            owner,
            id.clone(),
            EdgeBody::Contains,
        ));
        document.revision += 1;
        true
    }
}

impl Owner {
    // 교시: "브라우저를 닫아도 컨트롤러 서버와 직접 통신하여 상태를
    // 갱신하거나 제어할 수 있어야 한다." Preserve the authenticated
    // native endpoint for this peer instance across local process restarts.
    async fn connected(
        &mut self,
        settings: &Settings,
        controller: &str,
        address: Option<&str>,
    ) -> Result<Value> {
        let Some(active) = self.active.as_mut() else {
            return Ok(Value::Null);
        };
        let Some(peer) = active.connections.get_mut(controller) else {
            return Ok(Value::Null);
        };
        peer.connected = address
            .and_then(|value| value.strip_prefix("http://"))
            .and_then(|value| value.parse::<SocketAddrV4>().ok())
            .is_some_and(|value| value.ip().to_string() == peer.address);
        #[cfg(windows)]
        if peer.connected
            && let Some(endpoint) =
                active.tunnel.peer_endpoint(&peer.public_key).await?
        {
            peer.endpoint = endpoint.to_string();
            let id = pair_id(&active.descriptor.id, &peer.id);
            let next = LearnedEndpoint {
                local_key: active.tunnel.public_key,
                remote_key: peer.public_key,
                instance: peer.peer.instance.clone(),
                address: peer.endpoint.clone(),
            };
            active.learned.insert(id, next);
        }
        let _ = settings;
        Ok(Value::Null)
    }

    async fn reply(reply: TypedTx<Result<Value>>, result: Result<Value>) {
        let sent = reply.send(result).await;
        let closed = reply.close().await;
        if let Err(error) = sent.and(closed) {
            crate::relay::trace(format_args!("VPN completion pipe: {error}"));
        }
    }

    async fn run(mut self) -> Result<()> {
        // 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만
        // 가능하고, 예외는 없다."
        let result = self.serve().await;
        let stopped = match self.active.take() {
            Some(active) => active.close().await,
            None => Ok(()),
        };
        let read = self.requests.rx.close().await;
        let write = self.requests.tx.close().await;
        result.and(stopped).and(read).and(write)
    }

    async fn serve(&mut self) -> Result<()> {
        loop {
            let command = match self.pending.pop_front() {
                Some(command) => command,
                None => self.requests.rx.next().await?,
            };
            let Command::Call(request, reply) = command else {
                return Err(ErrorKind::InvalidData.into());
            };
            let result = match *request {
                Request::Prepare(settings, endpoint, config) => {
                    self.prepare(&settings, endpoint, config).await
                }
                Request::Connect(settings, descriptor, direct) => {
                    self.connect(&settings, descriptor, direct).await
                }
                Request::Configure(settings, token, configuration) => {
                    self.configure(&settings, &token, configuration).await
                }
                Request::Agree(settings, agreement) => {
                    self.agree(&settings, agreement, true).await
                }
                Request::Recover(settings, token, controller, reachable) => {
                    self.recover(&settings, &token, &controller, reachable)
                        .await
                        .and_then(|value| Ok(serde_json::to_value(value)?))
                }
                Request::Connected(settings, controller, address) => {
                    self.connected(&settings, &controller, address.as_deref())
                        .await
                }
                Request::Close => {
                    let result = match self.active.take() {
                        Some(active) => active.close().await,
                        None => Ok(()),
                    };
                    Self::reply(reply, result.map(|_| Value::Null)).await;
                    return Ok(());
                }
                #[cfg(any(target_os = "linux", target_os = "macos", windows))]
                Request::Handoff => self.handoff().await,
                #[cfg(any(target_os = "linux", target_os = "macos", windows))]
                Request::Adopt(settings, handoff) => {
                    self.adopt(&settings, handoff).await
                }
                #[cfg(target_os = "linux")]
                Request::Leave => {
                    let result = match self.active.take() {
                        Some(active) => active.tunnel.leave().await,
                        None => Ok(()),
                    };
                    Self::reply(reply, result.map(|_| Value::Null)).await;
                    return Ok(());
                }
                request => self.observe_request(request, true),
            };
            Self::reply(reply, result).await;
        }
    }

    fn observe_request(
        &mut self,
        request: Request,
        idle: bool,
    ) -> Result<Value> {
        match request {
            Request::Idle => Ok(json!(
                idle && self.pending.is_empty() && self.active.is_none()
            )),
            Request::Endpoint(controller) => {
                Ok(serde_json::to_value(self.endpoint(&controller))?)
            }
            #[cfg(windows)]
            Request::Network(endpoint) => {
                Ok(serde_json::to_value(self.network(endpoint))?)
            }
            #[cfg(windows)]
            Request::Lan(controller) => {
                let endpoint = self
                    .active
                    .as_ref()
                    .and_then(|active| active.connections.get(&controller))
                    .and_then(|peer| self.network(peer.peer.clone()));
                Ok(serde_json::to_value(endpoint)?)
            }
            Request::Observe => {
                Ok(self.active.as_ref().map_or(Value::Null, |active| {
                    json!({
                        "id":active.descriptor.id,
                        "address":active.descriptor.address,
                        "port":active.tunnel.port,
                        "mtu":active.options.mtu,
                        "keepalive":active.options.keepalive,
                        "peers":active.connections.values().collect::<Vec<_>>()
                    })
                }))
            }
            _ => Err(ErrorKind::InvalidInput.into()),
        }
    }

    // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리"
    // The HTTP task owns its payload and sends a completion to this queue.
    // The native owner continues answering peer agreements and observations.
    async fn exchange(
        &mut self,
        settings: &Settings,
        token: &str,
        network: Network,
        proposal: &mut Proposal,
    ) -> Result<Value> {
        let settings = settings.clone();
        let token = token.to_string();
        let complete = self.results;
        runtime::spawn_local(async move {
            let result = async {
                let address = network
                    .endpoint
                    .addresses
                    .first()
                    .ok_or(ErrorKind::AddrNotAvailable)?;
                let (method, route, mut body) = match network.message {
                    Message::Agreement(agreement) => (
                        "POST",
                        "vpn",
                        serde_json::to_vec(&json!({
                            "operation":"agree", "agreement":agreement
                        }))?,
                    ),
                    Message::Peer => ("GET", "peer", Vec::new()),
                    #[cfg(windows)]
                    Message::Resources => ("GET", "resources", Vec::new()),
                };
                let result = crate::peer::request(
                    &settings,
                    &token,
                    &format!("{address}/v1/{route}"),
                    method,
                    &body,
                )
                .await;
                body.fill(0);
                result
            }
            .await;
            if let Err(error) = complete.send(Command::Received(result)).await {
                crate::relay::trace(format_args!(
                    "VPN HTTP completion: {error}"
                ));
            }
        });
        loop {
            match self.requests.rx.next().await? {
                Command::Received(result) => return result,
                Command::Call(request, reply) => match *request {
                    Request::Agree(settings, agreement) => {
                        let same_peer =
                            agreement.controller == proposal.peer.controller;
                        let result = if same_peer
                            && agreement.preshared_key != proposal.choice
                        {
                            let active = self
                                .active
                                .as_ref()
                                .ok_or(ErrorKind::NotConnected)?;
                            if agreement.recipient != active.descriptor.id
                                || agreement.public_key
                                    != proposal.peer.public_key
                            {
                                Err(ErrorKind::InvalidInput.into())
                            } else if active.descriptor.peer.controller
                                < agreement.controller
                            {
                                proposal.crossing.push(agreement);
                                Err(ErrorKind::Interrupted.into())
                            } else {
                                let choice = agreement.preshared_key;
                                let result = self
                                    .agree(
                                        &settings,
                                        Agreement {
                                            controller: agreement
                                                .controller
                                                .clone(),
                                            public_key: agreement.public_key,
                                            recipient: agreement
                                                .recipient
                                                .clone(),
                                            preshared_key: choice,
                                        },
                                        false,
                                    )
                                    .await;
                                if result.is_ok() {
                                    proposal.choice = choice;
                                    proposal.peer.key = choice;
                                    proposal.peer.preshared_key =
                                        choice.is_some();
                                    proposal.crossing.push(agreement);
                                }
                                result
                            }
                        } else {
                            self.agree(&settings, agreement, !same_peer).await
                        };
                        Self::reply(reply, result).await;
                    }
                    Request::Connected(settings, controller, address) => {
                        let result = self
                            .connected(
                                &settings,
                                &controller,
                                address.as_deref(),
                            )
                            .await;
                        Self::reply(reply, result).await;
                    }
                    request @ (Request::Endpoint(_)
                    | Request::Observe
                    | Request::Idle) => {
                        let result = self.observe_request(request, false);
                        Self::reply(reply, result).await;
                    }
                    #[cfg(windows)]
                    request @ (Request::Network(_) | Request::Lan(_)) => {
                        let result = self.observe_request(request, false);
                        Self::reply(reply, result).await;
                    }
                    request => self
                        .pending
                        .push_back(Command::Call(Box::new(request), reply)),
                },
            }
        }
    }

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
    // 않게 하는 것을 포함한다."
    // The successor opens this resident's namespace descriptor by its
    // procfs path while this resident runs its stop.
    #[cfg(target_os = "linux")]
    async fn handoff(&self) -> Result<Value> {
        let Some(active) = &self.active else {
            return Ok(Value::Null);
        };
        let process = crate::platform::link(
            &wasm_direct_core::path::PathBuf::try_from(PROCESS_SELF)?,
        )
        .await?;
        let (processes, descriptors) = NAMESPACE_DESCRIPTOR;
        Ok(serde_json::to_value(Handoff {
            namespace: format!(
                "{processes}{process}{descriptors}{}",
                active.tunnel.namespace()
            ),
            held: None,
            descriptor: active.descriptor.clone(),
            observed_endpoint: active.observed_endpoint.clone(),
            mtu: active.options.mtu,
            keepalive: active.options.keepalive,
        })?)
    }

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
    // 않게 하는 것을 포함한다."
    // The handed tunnel serves at once; each peer connection returns
    // through the handoff rounds while its kernel session keeps carrying
    // traffic.
    #[cfg(target_os = "linux")]
    async fn adopt(
        &mut self,
        settings: &Settings,
        handoff: Handoff,
    ) -> Result<Value> {
        let _ = settings;
        let address = handoff
            .descriptor
            .address
            .parse::<Ipv4Addr>()
            .map_err(|_| ErrorKind::InvalidData)?;
        let held = handoff.held.ok_or(ErrorKind::NotFound)?;
        let tunnel =
            Tunnel::adopt(&handoff.descriptor.id, held, address).await?;
        self.active = Some(Active {
            stored: Stored::default(),
            tunnel,
            descriptor: handoff.descriptor,
            observed_endpoint: handoff.observed_endpoint,
            options: Options {
                mtu: handoff.mtu,
                keepalive: handoff.keepalive,
                preshared_key: None,
            },
            connections: BTreeMap::new(),
            proposals: BTreeMap::new(),
        });
        Ok(Value::Null)
    }

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
    // 않게 하는 것을 포함한다."
    // The successor opens the same port with the stored key, so every peer
    // keeps this resident's endpoint and public key.
    #[cfg(any(target_os = "macos", windows))]
    async fn handoff(&self) -> Result<Value> {
        let Some(active) = &self.active else {
            return Ok(Value::Null);
        };
        Ok(serde_json::to_value(Handoff {
            descriptor: active.descriptor.clone(),
            observed_endpoint: active.observed_endpoint.clone(),
            port: active.tunnel.port,
            mtu: active.options.mtu,
            keepalive: active.options.keepalive,
            peers: active
                .connections
                .values()
                .map(|connection| Handed {
                    id: connection.id.clone(),
                    controller: connection.controller.clone(),
                    address: connection.address.clone(),
                    endpoint: connection.endpoint.clone(),
                    #[cfg(windows)]
                    networks: connection.networks.clone(),
                    peer: connection.peer.clone(),
                    public_key: connection.public_key,
                    key: connection.key,
                })
                .collect(),
        })?)
    }

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
    // 않게 하는 것을 포함한다."
    // The handed adapter values and peers serve at once; each peer
    // connection returns through the handoff rounds on the same tunnel.
    #[cfg(windows)]
    async fn adopt(
        &mut self,
        settings: &Settings,
        handoff: Handoff,
    ) -> Result<Value> {
        let address = handoff
            .descriptor
            .address
            .parse::<Ipv4Addr>()
            .map_err(|_| ErrorKind::InvalidData)?;
        let stored = preferences(settings)?
            .read(|state| Ok(state.vpn.clone().unwrap_or_default()))
            .await?;
        let library = crate::driver::ensure(settings, "wireguard")
            .await?
            .to_string();
        let options = Options {
            mtu: handoff.mtu,
            keepalive: handoff.keepalive,
            preshared_key: None,
        };
        let mut private_key = key::decode(&stored.key)?;
        let id = handoff.descriptor.id.clone();
        let tunnel = Tunnel::open(
            &id,
            &private_key,
            handoff.port,
            address,
            options,
            &library,
        )
        .await;
        private_key.fill(0);
        let mut tunnel = tunnel?;
        let icon = match icon::Registration::install(settings, &id, address)
            .await
        {
            Ok(icon) => icon,
            Err(error) => {
                let _ = tunnel.close().await;
                return Err(error);
            }
        };
        let mut connections = BTreeMap::new();
        let mut result = Ok(Value::Null);
        for handed in handoff.peers {
            let configured = async {
                let peer = handed
                    .address
                    .parse::<Ipv4Addr>()
                    .map_err(|_| ErrorKind::InvalidData)?;
                let endpoint = handed
                    .endpoint
                    .parse::<SocketAddrV4>()
                    .map_err(|_| ErrorKind::InvalidData)?;
                tunnel
                    .connect(
                        &Peer {
                            public_key: handed.public_key,
                            address: peer,
                            endpoint,
                        },
                        Options {
                            preshared_key: handed.key,
                            ..options
                        },
                    )
                    .await?;
                let native = handed
                    .networks
                    .iter()
                    .map(|prefix| network_prefix(prefix))
                    .collect::<Result<Vec<_>>>()?;
                tunnel.networks(&handed.public_key, peer, &native).await
            }
            .await;
            if let Err(error) = configured {
                result = Err(error);
                continue;
            }
            connections.insert(
                handed.controller.clone(),
                Connection {
                    id: handed.id,
                    controller: handed.controller,
                    address: handed.address,
                    endpoint: handed.endpoint,
                    connected: false,
                    preshared_key: handed.key.is_some(),
                    networks: handed.networks,
                    peer: handed.peer,
                    public_key: handed.public_key,
                    key: handed.key,
                },
            );
        }
        self.active = Some(Active {
            tunnel,
            icon,
            descriptor: handoff.descriptor,
            observed_endpoint: handoff.observed_endpoint,
            options,
            connections,
            proposals: BTreeMap::new(),
            learned: BTreeMap::new(),
        });
        result
    }

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
    // 않게 하는 것을 포함한다."
    // The handed utun values and peers serve at once; each peer connection
    // returns through the handoff rounds on the same port and key.
    #[cfg(target_os = "macos")]
    async fn adopt(
        &mut self,
        settings: &Settings,
        handoff: Handoff,
    ) -> Result<Value> {
        let address = handoff
            .descriptor
            .address
            .parse::<Ipv4Addr>()
            .map_err(|_| ErrorKind::InvalidData)?;
        let stored = preferences(settings)?
            .read(|state| Ok(state.vpn.clone().unwrap_or_default()))
            .await?;
        let options = Options {
            mtu: handoff.mtu,
            keepalive: handoff.keepalive,
            preshared_key: None,
        };
        let mut private_key = key::decode(&stored.key)?;
        let id = handoff.descriptor.id.clone();
        let tunnel =
            Tunnel::open(&id, &private_key, handoff.port, address, options, "")
                .await;
        private_key.fill(0);
        let tunnel = tunnel?;
        let mut connections = BTreeMap::new();
        let mut result = Ok(Value::Null);
        for handed in handoff.peers {
            let configured = async {
                let peer = handed
                    .address
                    .parse::<Ipv4Addr>()
                    .map_err(|_| ErrorKind::InvalidData)?;
                let endpoint = handed
                    .endpoint
                    .parse::<SocketAddrV4>()
                    .map_err(|_| ErrorKind::InvalidData)?;
                tunnel
                    .connect(
                        &Peer {
                            public_key: handed.public_key,
                            address: peer,
                            endpoint,
                        },
                        Options {
                            preshared_key: handed.key,
                            ..options
                        },
                    )
                    .await
            }
            .await;
            if let Err(error) = configured {
                result = Err(error);
                continue;
            }
            connections.insert(
                handed.controller.clone(),
                Connection {
                    id: handed.id,
                    controller: handed.controller,
                    address: handed.address,
                    endpoint: handed.endpoint,
                    connected: false,
                    preshared_key: handed.key.is_some(),
                    peer: handed.peer,
                    public_key: handed.public_key,
                    key: handed.key,
                },
            );
        }
        self.active = Some(Active {
            tunnel,
            descriptor: handoff.descriptor,
            observed_endpoint: handoff.observed_endpoint,
            options,
            connections,
            proposals: BTreeMap::new(),
        });
        result
    }

    // 교시: "모든 데이터는 wasm-direct-fs 체계로 관리되어야 한다."
    async fn prepare(
        &mut self,
        settings: &Settings,
        endpoint: Endpoint,
        mut config: Vpn,
    ) -> Result<Value> {
        if let Some(active) = self.active.as_mut() {
            active.endpoint(endpoint);
            return Ok(serde_json::to_value(&active.descriptor)?);
        }
        // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수
        // 없다." Rendezvous locations belong to the deployment, while this
        // native controller owns endpoint discovery and the data connection.
        if config.stun_servers.is_empty() {
            let url = format!("{}/api/config", settings.config.console_origin);
            let response = crate::relay::exchange(
                settings,
                wasm_direct_tls::Request {
                    method: "GET",
                    url: &url,
                    headers: &[],
                    body: &[],
                },
            )
            .await?;
            let public: Value = serde_json::from_slice(&response.body)?;
            let published: Vpn = serde_json::from_value(public["vpn"].clone())?;
            config.stun_servers = published.stun_servers;
        }
        // 교시: "VPN 설정은 컨트롤러 종료나 재부팅 혹은 컨테이너
        // 재시작 시 휘발되도록 보장되어야 한다."
        let stored = cfg_select! {
            target_os = "linux" => Stored::default(),
            _ => preferences(settings)?
                .read(|state| Ok(state.vpn.clone().unwrap_or_default()))
                .await?,
        };
        if let Some(saved) = stored.preferences {
            config.mtu = saved.mtu;
            config.keepalive = saved.keepalive;
        }
        if !(MIN_MTU..=MAX_MTU).contains(&config.mtu)
            || config.stun_servers.len() > MAX_STUN_SERVERS
        {
            bail!(InvalidInput, "invalid VPN parameters");
        }
        let library = cfg_select! {
            windows => crate::driver::ensure(settings, "wireguard")
                .await?
                .to_string(),
            _ => String::new(),
        };
        let mut private_key = [0; KEY_BYTES];
        if !stored.key.is_empty() {
            private_key = key::decode(&stored.key)?;
        } else {
            builtins::clock::fill_random(&mut private_key).await?;
            private_key[0] &= PRIVATE_KEY_LOW_MASK;
            private_key[KEY_BYTES - 1] = private_key[KEY_BYTES - 1]
                & PRIVATE_KEY_HIGH_MASK
                | PRIVATE_KEY_HIGH_BIT;
            #[cfg(not(target_os = "linux"))]
            {
                let value = wasm_direct_fs::hex(&private_key);
                preferences(settings)?
                    .change(move |state| {
                        state.vpn.get_or_insert_with(Stored::default).key =
                            value;
                        Ok(())
                    })
                    .await?;
            }
        }
        let id = identity::hardware("vpn", &[&endpoint.controller]);
        let hash = Sha256::digest(id.as_bytes());
        let address = Ipv4Addr::new(
            ADDRESS_NETWORK,
            ADDRESS_PREFIX | (hash[0] & ADDRESS_HOST_MASK),
            hash[1],
            hash[2],
        );
        let options = Options {
            mtu: config.mtu,
            keepalive: config.keepalive,
            preshared_key: None,
        };
        let mut observation = None;
        for server in &config.stun_servers {
            let server = server
                .strip_prefix("stun:")
                .unwrap_or(server)
                .trim_start_matches('/');
            let (host, port) = server
                .rsplit_once(':')
                .map_or((server, STUN_PORT), |(host, port)| {
                    (host, port.parse::<u16>().unwrap_or(STUN_PORT))
                });
            let address = match host.parse::<Ipv4Addr>() {
                Ok(address) => address,
                Err(_) => match wasm_direct_tls::resolve(host).await {
                    Ok(address) => address,
                    Err(_) => continue,
                },
            };
            match wasm_direct_vpn::observe(SocketAddrV4::new(address, port))
                .await
            {
                Ok(value) => {
                    observation = Some(value);
                    break;
                }
                Err(error) => crate::relay::trace(format_args!(
                    "VPN endpoint discovery: {error}"
                )),
            }
        }
        let tunnel = Tunnel::open(
            &id,
            &private_key,
            observation.as_ref().map_or(0, |value| value.local_port),
            address,
            options,
            &library,
        )
        .await;
        private_key.fill(0);
        let tunnel = tunnel?;
        #[cfg(windows)]
        let icon = match icon::Registration::install(settings, &id, address)
            .await
        {
            Ok(icon) => icon,
            Err(error) => {
                let _ = tunnel.close().await;
                return Err(error);
            }
        };
        let descriptor = Descriptor {
            id,
            public_key: wasm_direct_fs::hex(&tunnel.public_key),
            address: address.to_string(),
            endpoints: Vec::new(),
            peer: endpoint.clone(),
        };
        self.active = Some(Active {
            #[cfg(target_os = "linux")]
            stored,
            tunnel,
            #[cfg(windows)]
            icon,
            descriptor,
            observed_endpoint: observation
                .map(|value| value.endpoint.to_string()),
            options,
            connections: BTreeMap::new(),
            proposals: BTreeMap::new(),
            #[cfg(windows)]
            learned: BTreeMap::new(),
        });
        self.active.as_mut().unwrap().endpoint(endpoint);
        Ok(serde_json::to_value(
            &self.active.as_ref().unwrap().descriptor,
        )?)
    }

    // 교시: "원격 리소스 간 직접 연결이 불가능한 경우, 반드시 홀펀칭해
    // 고성능 VPN 을 뚫어 사용하라고 했다."
    async fn connect(
        &mut self,
        settings: &Settings,
        descriptor: Descriptor,
        direct: Option<SocketAddrV4>,
    ) -> Result<Value> {
        let active = self.active.as_mut().ok_or(ErrorKind::NotConnected)?;
        let address = descriptor
            .address
            .parse::<Ipv4Addr>()
            .map_err(|_| ErrorKind::InvalidInput)?;
        if address == active.tunnel.address {
            bail!(AddrInUse, "VPN addresses collide")
        }
        let mut public_key = [0; KEY_BYTES];
        if descriptor.public_key.len() != KEY_HEX_BYTES
            || !descriptor
                .public_key
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
        {
            bail!(InvalidInput, "invalid WireGuard public key")
        }
        for (index, byte) in public_key.iter_mut().enumerate() {
            *byte = u8::from_str_radix(
                &descriptor.public_key[index * 2..index * 2 + 2],
                16,
            )
            .map_err(|_| ErrorKind::InvalidInput)?;
        }
        let endpoints = || {
            descriptor.endpoints.iter().filter_map(|address| {
                address
                    .parse::<SocketAddrV4>()
                    .ok()
                    .filter(|address| address.port() != 0)
            })
        };
        let id = pair_id(&active.descriptor.id, &descriptor.id);
        let restored = cfg_select! {
            windows => {
                active
                    .learned
                    .get(&id)
                    .filter(|value| {
                        value.local_key == active.tunnel.public_key
                            && value.remote_key == public_key
                            && value.instance == descriptor.peer.instance
                    })
                    .and_then(|value| {
                        value.address.parse::<SocketAddrV4>().ok()
                    })
            }
            _ => None,
        };
        // 교시: "원격 리소스 간 직접 연결이 불가능한 경우, 반드시 홀펀칭해
        // 고성능 VPN 을 뚫어 사용하라고 했다." A peer observed at our own
        // public address shares our NAT, so its LAN endpoint nearest to our
        // LAN endpoints takes the place of the hairpin public endpoint. An
        // address one of our own interfaces carries names this host, so the
        // choice takes the peer's other LAN endpoints.
        let public = active
            .observed_endpoint
            .as_deref()
            .and_then(|value| value.parse::<SocketAddrV4>().ok())
            .map(|value| *value.ip());
        let lan = || {
            active
                .descriptor
                .endpoints
                .iter()
                .filter_map(|value| value.parse::<SocketAddrV4>().ok())
                .filter(|address| Some(*address.ip()) != public)
        };
        let shared = endpoints()
            .next()
            .filter(|address| Some(*address.ip()) == public)
            .and_then(|_| {
                endpoints()
                    .filter(|address| Some(*address.ip()) != public)
                    .filter(|address| lan().all(|own| own.ip() != address.ip()))
                    .min_by_key(|address| {
                        lan()
                            .map(|own| {
                                own.ip().to_bits() ^ address.ip().to_bits()
                            })
                            .min()
                    })
            });
        let endpoint = endpoints()
            .find(|address| {
                direct.is_some_and(|direct| direct.ip() == address.ip())
            })
            .or(restored)
            .or(shared)
            .or_else(|| endpoints().next())
            .ok_or(ErrorKind::AddrNotAvailable)?;
        let saved = read_pair(active, settings, &id).await?;
        let preshared_key = saved
            .filter(|pair| {
                pair.local_key == active.tunnel.public_key
                    && pair.remote_key == public_key
            })
            .and_then(|pair| pair.preshared_key);
        // 교시: "원격 데스크톱은 끊기는 일이 없어야 한다."
        // A new peer instance starts with a fresh handshake. Keep
        // the native transport state for an already owned peer instance.
        #[cfg(windows)]
        if active
            .connections
            .get(&descriptor.peer.controller)
            .is_some_and(|peer| peer.peer.instance != descriptor.peer.instance)
        {
            active.tunnel.forget_peer(&public_key).await?;
        }
        active
            .tunnel
            .connect(
                &Peer {
                    public_key,
                    address,
                    endpoint,
                },
                Options {
                    preshared_key,
                    ..active.options
                },
            )
            .await?;
        // 교시: "브라우저를 닫아도 컨트롤러 서버와 직접 통신하여
        // 상태를 갱신하거나 제어할 수 있어야 한다."
        #[cfg(windows)]
        let networks = {
            let saved = read_networks(settings, &id).await?;
            let prefixes = saved
                .filter(|saved| {
                    saved.local_key == active.tunnel.public_key
                        && saved.remote_key == public_key
                })
                .map_or_else(Vec::new, |saved| saved.prefixes);
            let native = prefixes
                .iter()
                .map(|prefix| network_prefix(prefix))
                .collect::<Result<Vec<_>>>()?;
            active
                .tunnel
                .networks(&public_key, address, &native)
                .await?;
            prefixes
        };
        let source = descriptor
            .peer
            .addresses
            .first()
            .and_then(|value| value.strip_prefix("http://"))
            .and_then(|value| value.parse::<SocketAddrV4>().ok())
            .ok_or(ErrorKind::InvalidInput)?;
        active.connections.insert(
            descriptor.peer.controller.clone(),
            Connection {
                id: descriptor.id,
                controller: descriptor.peer.controller.clone(),
                address: address.to_string(),
                endpoint: endpoint.to_string(),
                connected: false,
                preshared_key: preshared_key.is_some(),
                #[cfg(windows)]
                networks,
                peer: descriptor.peer.clone(),
                public_key,
                key: preshared_key,
            },
        );
        Ok(json!({
            "address":format!("http://{address}:{}",source.port()),
            "peer":descriptor.peer
        }))
    }

    // 교시: "암호화 등 각종 옵션은 모두 사용자가 선택할 수 있어야 하고"
    async fn configure(
        &mut self,
        settings: &Settings,
        token: &str,
        configuration: Configuration,
    ) -> Result<Value> {
        if !(MIN_MTU..=MAX_MTU).contains(&configuration.mtu) {
            bail!(InvalidInput, "invalid VPN MTU")
        }
        let preferences = Preferences {
            mtu: configuration.mtu,
            keepalive: configuration.keepalive,
        };
        let active = self.active.as_ref().ok_or(ErrorKind::NotConnected)?;
        for preference in &configuration.peers {
            if !active.connections.contains_key(&preference.controller) {
                bail!(NotFound, "VPN peer is no longer present")
            }
        }
        let peers = active.connections.values().cloned().collect::<Vec<_>>();
        for peer in peers {
            let desired = configuration
                .peers
                .iter()
                .find(|value| value.controller == peer.controller)
                .map_or(peer.preshared_key, |value| value.preshared_key);
            if desired == peer.preshared_key {
                continue;
            }
            let active = self.active.as_ref().ok_or(ErrorKind::NotConnected)?;
            let id = pair_id(&active.descriptor.id, &peer.id);
            let saved = active.proposals.get(&id);
            let mut choice = saved
                .filter(|pair| {
                    pair.local_key == active.tunnel.public_key
                        && pair.remote_key == peer.public_key
                })
                .and_then(|pair| pair.preshared_key);
            if desired && choice.is_none() {
                let mut bytes = [0; KEY_BYTES];
                builtins::clock::fill_random(&mut bytes).await?;
                choice = Some(bytes);
                bytes.fill(0);
            } else if !desired {
                choice = None;
            }
            let mut proposal = Proposal {
                peer,
                choice,
                crossing: Vec::new(),
            };
            self.stage_pair(settings, &proposal.peer, choice).await?;
            let result = async {
                self.negotiate(settings, token, &mut proposal).await?;
                self.apply_pair(settings, &proposal.peer, proposal.choice)
                    .await?;
                self.finish_pair(settings, &proposal.peer).await
            }
            .await;
            if let Err(error) = result {
                proposal.choice = proposal.peer.key;
                let restored = async {
                    self.negotiate(settings, token, &mut proposal).await?;
                    self.apply_pair(settings, &proposal.peer, proposal.choice)
                        .await?;
                    self.finish_pair(settings, &proposal.peer).await
                }
                .await;
                if let Err(cause) = restored {
                    crate::relay::trace(format_args!(
                        "VPN key recovery remains recorded: {cause}"
                    ));
                }
                return Err(error);
            }
        }
        #[cfg(windows)]
        for preference in &configuration.peers {
            if let Some(prefixes) = &preference.networks {
                self.configure_networks(
                    settings,
                    token,
                    &preference.controller,
                    prefixes,
                )
                .await?;
            }
        }
        let active = self.active.as_mut().ok_or(ErrorKind::NotConnected)?;
        let previous = Preferences {
            mtu: active.options.mtu,
            keepalive: active.options.keepalive,
        };
        // 교시: "원격 데스크톱은 끊기는 일이 없어야 한다."
        // Retain the applied choices until both the native update and its
        // durable preferences complete. Peer keys and routes stay in place.
        let mut saving = false;
        let result = async {
            active.configure(preferences).await?;
            saving = true;
            write_preferences(active, settings, preferences).await
        }
        .await;
        if let Err(error) = result {
            if let Err(cause) = active.configure(previous).await {
                crate::relay::trace(format_args!(
                    "VPN native option recovery: {cause}"
                ));
            }
            if saving {
                let restored =
                    write_preferences(active, settings, previous).await;
                if let Err(cause) = restored {
                    crate::relay::trace(format_args!(
                        "VPN stored option recovery: {cause}"
                    ));
                }
            }
            return Err(error);
        }
        active.options.mtu = preferences.mtu;
        active.options.keepalive = preferences.keepalive;
        Ok(json!({
            "mtu":preferences.mtu, "keepalive":preferences.keepalive,
            "peers":active.connections.values().collect::<Vec<_>>()
        }))
    }

    // 교시: "한 컨트롤러가 다른 컨트롤러의 망을 사용할 수 있어야 한다."
    // Prefixes come from the peer's native inventory. The choice belongs to
    // the authenticated pair, and only this owner changes its native routes.
    #[cfg(windows)]
    async fn configure_networks(
        &mut self,
        settings: &Settings,
        token: &str,
        controller: &str,
        prefixes: &[String],
    ) -> Result<()> {
        let peer = self
            .active
            .as_ref()
            .and_then(|active| active.connections.get(controller))
            .ok_or(ErrorKind::NotConnected)?
            .clone();
        let mut prefixes = prefixes.to_vec();
        prefixes.sort();
        prefixes.dedup();
        if prefixes == peer.networks {
            return Ok(());
        }
        let native = prefixes
            .iter()
            .map(|prefix| network_prefix(prefix))
            .collect::<Result<Vec<_>>>()?;
        if !prefixes.is_empty() {
            let endpoint =
                self.endpoint(controller).ok_or(ErrorKind::NotConnected)?;
            let mut proposal = Proposal {
                peer: peer.clone(),
                choice: peer.key,
                crossing: Vec::new(),
            };
            let document: Document = serde_json::from_value(
                self.exchange(
                    settings,
                    token,
                    Network {
                        endpoint,
                        message: Message::Resources,
                    },
                    &mut proposal,
                )
                .await?,
            )?;
            let available = network_prefixes(&document);
            if prefixes.iter().any(|prefix| !available.contains(prefix)) {
                bail!(InvalidInput, "VPN network is absent from peer inventory")
            }
            let endpoint = peer
                .endpoint
                .parse::<SocketAddrV4>()
                .map_err(|_| ErrorKind::InvalidData)?;
            if native.iter().any(|network| {
                let mask = u32::MAX << (IPV4_BITS - network.prefix);
                u32::from(*endpoint.ip()) & mask == u32::from(network.address)
            }) {
                bail!(
                    InvalidInput,
                    "VPN endpoint belongs to the selected network"
                )
            }
        }
        let active = self.active.as_mut().ok_or(ErrorKind::NotConnected)?;
        let address = peer
            .address
            .parse::<Ipv4Addr>()
            .map_err(|_| ErrorKind::InvalidData)?;
        let id = pair_id(&active.descriptor.id, &peer.id);
        let saved = read_networks(settings, &id).await?;
        let next = Networks {
            local_key: active.tunnel.public_key,
            remote_key: peer.public_key,
            prefixes: prefixes.clone(),
        };
        active
            .tunnel
            .networks(&peer.public_key, address, &native)
            .await?;
        if let Err(error) = write_networks(settings, &id, next.clone()).await {
            let previous = peer
                .networks
                .iter()
                .map(|prefix| network_prefix(prefix))
                .collect::<Result<Vec<_>>>()?;
            active
                .tunnel
                .networks(&peer.public_key, address, &previous)
                .await?;
            let previous = saved.unwrap_or(Networks {
                prefixes: peer.networks,
                ..next
            });
            write_networks(settings, &id, previous).await?;
            return Err(error);
        }
        active
            .connections
            .get_mut(controller)
            .ok_or(ErrorKind::NotConnected)?
            .networks = prefixes;
        Ok(())
    }

    // 교시: "Wireguard 를 응용하되, 전 구간 암호화가 보장되어야 하며"
    async fn agree(
        &mut self,
        settings: &Settings,
        agreement: Agreement,
        record: bool,
    ) -> Result<Value> {
        let active = self.active.as_ref().ok_or(ErrorKind::NotConnected)?;
        let peer = active
            .connections
            .get(&agreement.controller)
            .ok_or(ErrorKind::NotFound)?
            .clone();
        if agreement.recipient != active.descriptor.id
            || agreement.public_key != peer.public_key
        {
            bail!(InvalidInput, "VPN peer identity changed")
        }
        if record {
            self.stage_pair(settings, &peer, agreement.preshared_key)
                .await?;
        }
        let result = async {
            self.apply_pair(settings, &peer, agreement.preshared_key)
                .await?;
            if record {
                self.finish_pair(settings, &peer).await?;
            }
            Ok(json!({"presharedKey":agreement.preshared_key.is_some()}))
        }
        .await;
        if result.is_err() {
            if let Err(cause) = self.apply_pair(settings, &peer, peer.key).await
            {
                crate::relay::trace(format_args!(
                    "VPN key recovery remains recorded: {cause}"
                ));
            }
        }
        result
    }

    // 교시: "모든 데이터는 wasm-direct-fs 체계로 관리되어야 한다."
    async fn stage_pair(
        &mut self,
        _settings: &Settings,
        peer: &Connection,
        preshared_key: Option<[u8; KEY_BYTES]>,
    ) -> Result<()> {
        let active = self.active.as_mut().ok_or(ErrorKind::NotConnected)?;
        let id = pair_id(&active.descriptor.id, &peer.id);
        let pair = Pair {
            local_key: active.tunnel.public_key,
            remote_key: peer.public_key,
            preshared_key,
        };
        active.proposals.insert(id, pair);
        Ok(())
    }

    // 교시: "원격 데스크톱은 끊기는 일이 없어야 한다."
    // Native state and the committed row move together. A storage failure
    // restores the key that was already carrying the user's connection.
    async fn apply_pair(
        &mut self,
        settings: &Settings,
        peer: &Connection,
        preshared_key: Option<[u8; KEY_BYTES]>,
    ) -> Result<()> {
        let active = self.active.as_mut().ok_or(ErrorKind::NotConnected)?;
        let previous = active
            .connections
            .get(&peer.controller)
            .ok_or(ErrorKind::NotFound)?
            .key;
        let id = pair_id(&active.descriptor.id, &peer.id);
        let saved = read_pair(active, settings, &id).await?;
        let pair = Pair {
            local_key: active.tunnel.public_key,
            remote_key: peer.public_key,
            preshared_key,
        };
        active
            .tunnel
            .configure_peer(
                &peer.public_key,
                Options {
                    preshared_key,
                    ..active.options
                },
            )
            .await?;
        let connection = active.connections.get_mut(&peer.controller).unwrap();
        connection.key = preshared_key;
        connection.preshared_key = preshared_key.is_some();
        if let Err(error) =
            write_pair(active, settings, &id, pair.clone()).await
        {
            let restored = active
                .tunnel
                .configure_peer(
                    &peer.public_key,
                    Options {
                        preshared_key: previous,
                        ..active.options
                    },
                )
                .await;
            match restored {
                Ok(()) => {
                    let connection =
                        active.connections.get_mut(&peer.controller).unwrap();
                    connection.key = previous;
                    connection.preshared_key = previous.is_some();
                }
                Err(cause) => crate::relay::trace(format_args!(
                    "VPN native key recovery: {cause}"
                )),
            }
            let previous = saved.unwrap_or(Pair {
                preshared_key: previous,
                ..pair
            });
            let restored = write_pair(active, settings, &id, previous).await;
            if let Err(cause) = restored {
                crate::relay::trace(format_args!(
                    "VPN stored key recovery: {cause}"
                ));
            }
            return Err(error);
        }
        Ok(())
    }

    // 교시: "모든 검증은 실행을 통해 확인환다."
    // Crossing proposals use controller identity ordering. The later HTTP
    // completion cannot overwrite an agreement already accepted from the
    // elected peer; the chosen key is acknowledged again before publication.
    async fn negotiate(
        &mut self,
        settings: &Settings,
        token: &str,
        proposal: &mut Proposal,
    ) -> Result<()> {
        loop {
            let active = self.active.as_ref().ok_or(ErrorKind::NotConnected)?;
            let choice = proposal.choice;
            let agreement = Agreement {
                controller: active.descriptor.peer.controller.clone(),
                public_key: active.tunnel.public_key,
                recipient: proposal.peer.id.clone(),
                preshared_key: choice,
            };
            let endpoint = self
                .endpoint(&proposal.peer.controller)
                .ok_or(ErrorKind::NotConnected)?;
            let result = self
                .exchange(
                    settings,
                    token,
                    Network {
                        endpoint,
                        message: Message::Agreement(agreement),
                    },
                    proposal,
                )
                .await;
            if !proposal.crossing.is_empty() {
                proposal.crossing.clear();
                if proposal.choice == choice {
                    result?;
                }
                self.stage_pair(settings, &proposal.peer, proposal.choice)
                    .await?;
                continue;
            }
            let value = result?;
            if value["presharedKey"].as_bool() != Some(choice.is_some()) {
                bail!(InvalidData, "VPN peer returned another key choice")
            }
            return Ok(());
        }
    }

    async fn finish_pair(
        &mut self,
        _settings: &Settings,
        peer: &Connection,
    ) -> Result<()> {
        let active = self.active.as_mut().ok_or(ErrorKind::NotConnected)?;
        let id = pair_id(&active.descriptor.id, &peer.id);
        active.proposals.remove(&id);
        Ok(())
    }

    // 교시: "브라우저를 닫아도 컨트롤러 서버와 직접 통신하여 상태를
    // 갱신하거나 제어할 수 있어야 한다."
    async fn recover(
        &mut self,
        settings: &Settings,
        token: &str,
        controller: &str,
        reachable: bool,
    ) -> Result<Option<String>> {
        let active = self.active.as_ref().ok_or(ErrorKind::NotConnected)?;
        let peer = active
            .connections
            .get(controller)
            .ok_or(ErrorKind::NotFound)?
            .clone();
        let id = pair_id(&active.descriptor.id, &peer.id);
        let pending = active.proposals.get(&id).cloned();
        let Some(pending) = pending.filter(|pair| {
            pair.local_key == active.tunnel.public_key
                && pair.remote_key == peer.public_key
        }) else {
            return Ok(None);
        };
        let committed = read_pair(active, settings, &id).await?;
        let committed = committed
            .filter(|pair| {
                pair.local_key == active.tunnel.public_key
                    && pair.remote_key == peer.public_key
            })
            .and_then(|pair| pair.preshared_key);
        let mut proposal = Proposal {
            peer,
            choice: committed,
            crossing: Vec::new(),
        };
        let result = async {
            let endpoint =
                self.endpoint(controller).ok_or(ErrorKind::NotConnected)?;
            let address = endpoint
                .addresses
                .first()
                .ok_or(ErrorKind::AddrNotAvailable)?
                .clone();
            if !reachable {
                let active =
                    self.active.as_mut().ok_or(ErrorKind::NotConnected)?;
                active
                    .tunnel
                    .configure_peer(
                        &proposal.peer.public_key,
                        Options {
                            preshared_key: pending.preshared_key,
                            ..active.options
                        },
                    )
                    .await?;
                let peer = active
                    .connections
                    .get_mut(controller)
                    .ok_or(ErrorKind::NotFound)?;
                peer.key = pending.preshared_key;
                peer.preshared_key = pending.preshared_key.is_some();
                let reply = self
                    .exchange(
                        settings,
                        token,
                        Network {
                            endpoint: endpoint.clone(),
                            message: Message::Peer,
                        },
                        &mut proposal,
                    )
                    .await?;
                if reply["controller"] != endpoint.controller
                    || reply["instance"] != endpoint.instance
                {
                    bail!(InvalidData, "VPN peer identity changed")
                }
            }
            self.negotiate(settings, token, &mut proposal).await?;
            self.apply_pair(settings, &proposal.peer, proposal.choice)
                .await?;
            self.finish_pair(settings, &proposal.peer).await?;
            Ok(Some(address))
        }
        .await;
        if result.is_err() {
            if let Err(cause) = self
                .apply_pair(settings, &proposal.peer, proposal.peer.key)
                .await
            {
                crate::relay::trace(format_args!(
                    "VPN key recovery remains recorded: {cause}"
                ));
            }
        }
        result
    }

    // 교시: "한 컨트롤러가 다른 컨트롤러의 망을 사용할 수 있어야 한다."
    // The native route owner selects its LAN endpoints before an existing
    // host tunnel. The returned addresses are an operation-owned snapshot.
    #[cfg(windows)]
    fn network(&self, mut endpoint: Endpoint) -> Option<Endpoint> {
        let active = self.active.as_ref()?;
        endpoint.addresses.retain(|address| {
            let Some(address) = address
                .strip_prefix("http://")
                .and_then(|value| value.parse::<SocketAddrV4>().ok())
            else {
                return false;
            };
            active.connections.values().any(|peer| {
                peer.networks.iter().any(|prefix| {
                    network_prefix(prefix).is_ok_and(|network| {
                        let mask = u32::MAX << (IPV4_BITS - network.prefix);
                        u32::from(*address.ip()) & mask
                            == u32::from(network.address)
                    })
                })
            })
        });
        (!endpoint.addresses.is_empty()).then_some(endpoint)
    }

    // 교시: "리소스에 대한 모든 접근은 로컬 컨트롤러를 통해야 한다."
    fn endpoint(&self, controller: &str) -> Option<Endpoint> {
        let connection = self.active.as_ref()?.connections.get(controller)?;
        let port = connection
            .peer
            .addresses
            .iter()
            .find_map(|address| {
                address
                    .strip_prefix("http://")?
                    .parse::<SocketAddrV4>()
                    .ok()
            })?
            .port();
        Some(Endpoint {
            addresses: alloc::vec![format!(
                "http://{}:{port}",
                connection.address
            )],
            ..connection.peer.clone()
        })
    }
}

// 교시: "이 UUID 는 마운트 시의 디렉토리명 등 충돌이 발생하지 않아야
// 하는 모든 곳에 사용하되, 별칭이나 human-readable UI/UX 등 표현법과는
// 구분하라."
fn pair_id(local: &str, remote: &str) -> String {
    let mut peers = [local, remote];
    peers.sort_unstable();
    identity::hardware("vpn-pair", &peers)
}

// 교시: "인지가능한 모든 리소스를 등록해야 하므로"
#[cfg(windows)]
fn network_prefixes(
    document: &Document,
) -> alloc::collections::BTreeSet<String> {
    let mut prefixes = alloc::collections::BTreeSet::new();
    for vertex in &document.graph.vertices {
        let Body::NetInterface(interface) = &vertex.body else {
            continue;
        };
        if !vertex.realm.is_owned()
            || interface.link_kind.as_deref() == Some("wireguard")
            || document
                .resources
                .get(&vertex.id)
                .is_some_and(|resource| !resource.details["vpn"].is_null())
        {
            continue;
        }
        for address in &interface.addresses {
            if let Ok(network) = network_prefix(address) {
                prefixes
                    .insert(format!("{}/{}", network.address, network.prefix));
            }
        }
    }
    prefixes
}

#[cfg(windows)]
fn network_prefix(value: &str) -> Result<wasm_direct_vpn::Network> {
    let (address, prefix) =
        value.split_once('/').ok_or(ErrorKind::InvalidInput)?;
    let address = address
        .parse::<Ipv4Addr>()
        .map_err(|_| ErrorKind::InvalidInput)?;
    let prefix = prefix.parse::<u8>().map_err(|_| ErrorKind::InvalidInput)?;
    if prefix == 0
        || prefix >= IPV4_BITS
        || address.is_unspecified()
        || address.is_loopback()
        || address.is_link_local()
        || address.is_multicast()
        || address.is_broadcast()
    {
        bail!(InvalidInput, "invalid VPN LAN prefix")
    }
    let mask = u32::MAX << (IPV4_BITS - prefix);
    Ok(wasm_direct_vpn::Network {
        address: Ipv4Addr::from(u32::from(address) & mask),
        prefix,
    })
}
