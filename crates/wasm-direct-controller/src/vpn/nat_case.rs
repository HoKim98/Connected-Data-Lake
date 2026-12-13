//! Isolated NAT case driven by
//! crates/wasm-direct-controller/scripts/vpn-nat.sh.

use alloc::{format, string::String, vec, vec::Vec};
use core::net::{SocketAddr, SocketAddrV4};

use wasm_direct_core::{RuntimeBuilder, default::TryDefault};
use wasm_direct_http::HttpClient;

use crate::identity::Identity;

use super::*;

const RELAY_ENV: &str = "CONTROLLER_NAT_RELAY";

fn argument(id: &'static str) -> Arg {
    Arg::new(id).env(id).action(ArgAction::Set)
}

pub(super) fn relay_address() -> Option<SocketAddr> {
    let matches = Command::new("nat-case")
        .arg(argument(RELAY_ENV))
        .try_get_matches_from(["nat-case"])
        .unwrap();
    matches.get_one::<String>(RELAY_ENV)?.parse().ok()
}

pub(super) async fn http(
    address: SocketAddr,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<(u16, Vec<u8>)> {
    let mut client = HttpClient::connect(address).await?;
    let request = if method == POST {
        client.post(path).body(body.to_vec()).await?
    } else {
        client.get(path).send().await?
    };
    let response = request.response().await?;
    let result = (response.status(), response.body().await?);
    client.close().await?;
    Ok(result)
}

#[test]
#[ignore = "requires isolated Linux network namespaces and iptables"]
fn controller_nat() {
    const CONFIG: &str = "CONTROLLER_NAT_CONFIG";
    let runtime = RuntimeBuilder::try_default()
        .unwrap()
        .build_local()
        .unwrap();
    runtime.block_on(async {
        let matches = Command::new("nat-case")
            .arg(argument(CONFIG).required(true))
            .try_get_matches_from(["nat-case"])
            .unwrap();
        let config = matches.get_one::<String>(CONFIG).unwrap();
        let config = PathBuf::try_from(config.clone()).unwrap();
        let config = wasm_direct_core::fs::read(&config).await.unwrap();
        let config: Config =
            config.as_slice().parse_json_bytes().await.unwrap();
        let logs = pipe::pipe2::<String>(32).await.unwrap();
        let log = logs.tx.detach();
        spawn_local(async move {
            while let Ok(line) = logs.rx.next().await {
                wasm_direct_core::tracing::info!("{line}");
            }
        });
        let root = pipe::pipe2::<Result<()>>(4).await.unwrap();
        let serve = match config {
            Config::Node {
                listen,
                stun,
                account,
                keepalive,
            } => {
                let live = listen.is_none();
                assert_eq!(live, relay_address().is_none());
                let mut switches = vec!["controller", "--vpn"];
                if live {
                    switches.extend(["--http", "--relay"]);
                }
                let switches = Relay::switch(Http::switch(Vpn::switch(
                    Command::new("controller"),
                )))
                .try_get_matches_from(switches)
                .unwrap();
                let mut http = if let Some(listen) = listen {
                    Http::listen(listen, log.detach()).await.unwrap()
                } else {
                    Http::bind(&switches, log.detach()).await.unwrap().unwrap()
                };
                if live {
                    Identity::read()
                        .await
                        .unwrap()
                        .register(&mut http, &switches)
                        .await
                        .unwrap();
                }
                let mut stage = "initial";
                let options = VpnOptions {
                    keepalive,
                    mtu: MTU,
                    preshared: Vec::new(),
                    via: BTreeMap::new(),
                    stun: Some(stun),
                };
                let vpn = Vpn::open(
                    &switches,
                    log.detach(),
                    PathBuf::try_from(String::from("settings.json")).unwrap(),
                    Some(options),
                    None,
                    Trust::open().await,
                    &mut stage,
                )
                .await
                .unwrap_or_else(|error| panic!("VPN {stage}: {error}"))
                .unwrap();
                vpn.register(&mut http);
                let user = User {
                    email: None,
                    issuer: String::new(),
                    key: Some(account.clone()),
                    name: None,
                    sub: format!("{account}-console"),
                    username: None,
                };
                let account = if live {
                    let relay =
                        Relay::open(&switches, Some(vpn.accounts()), log)
                            .await
                            .unwrap()
                            .unwrap();
                    spawn_local(relay.run(
                        Some(user),
                        Vec::new(),
                        root.tx.detach(),
                    ));
                    None
                } else {
                    Some(user)
                };
                let owner = vpn.run(
                    account,
                    root.tx.detach(),
                    None::<fn() -> core::future::Ready<Result<()>>>,
                );
                spawn_local(owner);
                http
            }
            Config::Relay {
                listen,
                stun,
                directory,
            } => {
                let mut http = Http::listen(listen, log).await.unwrap();
                let directory = PathBuf::try_from(directory).unwrap();
                let listing = directory.clone();
                http.register("^/remote$", move || {
                    let listing = listing.clone();
                    Some(move |handle| {
                        let listing = listing.clone();
                        async move {
                            let keys: Vec<_> =
                                members(&listing).await?.into_keys().collect();
                            Http::ok(handle)
                                .await?
                                .body(keys.to_json_bytes().await?)
                                .await
                        }
                    })
                });
                http.register("^/remote/[^/]+/v1/vpn(?:/echo)?$", move || {
                    let directory = directory.clone();
                    Some(move |handle| forward(handle, directory.clone()))
                });
                let stun =
                    socket::bind_udp(SocketAddr::V4(stun)).await.unwrap();
                spawn_local(async move { stun_loop(stun).await.unwrap() });
                http
            }
            Config::Stun { listen } => {
                let stun =
                    socket::bind_udp(SocketAddr::V4(listen)).await.unwrap();
                stun_loop(stun).await.unwrap();
                return;
            }
        };
        let status = root.tx.detach();
        spawn_local(async move {
            panic!("case process stopped: {:?}", root.rx.next().await)
        });
        serve.run(status).await.unwrap();
    });
}

#[derive(Deserialize)]
#[serde(tag = "role", rename_all = "snake_case")]
enum Config {
    Node {
        // Omit for an isolated relay reached through the controller's normal
        // registration and discovery paths.
        listen: Option<SocketAddr>,
        stun: SocketAddrV4,
        account: String,
        #[serde(default)]
        keepalive: u16,
    },
    Relay {
        listen: SocketAddr,
        stun: SocketAddrV4,
        directory: String,
    },
    Stun {
        listen: SocketAddrV4,
    },
}

async fn members(
    directory: &PathBuf,
) -> Result<BTreeMap<String, SocketAddrV4>> {
    let bytes = wasm_direct_core::fs::read(directory).await?;
    bytes.as_slice().parse_json_bytes().await
}

async fn forward(
    mut handle: HttpHandle,
    directory: PathBuf,
) -> Result<HttpResponse> {
    let (key, path) = handle
        .path()
        .strip_prefix(REMOTE)
        .and_then(|path| path.split_once('/'))
        .ok_or(ErrorKind::InvalidData)?;
    let peers = members(&directory).await?;
    let Some(&target) = peers.get(key) else {
        return Http::start(handle, 404).await?.body(Vec::new()).await;
    };
    if *handle.method() != HttpMethod::POST {
        return Http::ok(handle)
            .await?
            .body(target.ip().to_json_bytes().await?)
            .await;
    }
    let path = format!("/{path}");
    let body = handle.body().await?;
    let (status, response) =
        http(SocketAddr::V4(target), POST, &path, &body).await?;
    Http::start(handle, status).await?.body(response).await
}

async fn stun_loop(socket: OwnedFd) -> Result<()> {
    loop {
        let mut request = Vec::new();
        let (_, sender) =
            socket::recv_from(socket.as_raw_fd(), &mut request, PACKET).await?;
        let SocketAddr::V4(sender) = sender else {
            continue;
        };
        if request.len() != STUN_HEADER_BYTES
            || request[..2] != STUN_BINDING_REQUEST
            || request[4..8] != STUN_COOKIE
        {
            continue;
        }
        // RFC 8489 §14.2. Use the actual translated source of the request.
        request[..2].copy_from_slice(&STUN_BINDING_SUCCESS);
        request[2..4].copy_from_slice(&12_u16.to_be_bytes());
        request.extend_from_slice(&STUN_XOR_MAPPED_ADDRESS.to_be_bytes());
        request.extend_from_slice(&8_u16.to_be_bytes());
        request.extend_from_slice(&[0, STUN_IPV4_FAMILY]);
        let cookie = u32::from_be_bytes(STUN_COOKIE);
        request.extend_from_slice(
            &(sender.port() ^ (cookie >> 16) as u16).to_be_bytes(),
        );
        request
            .extend_from_slice(&(sender.ip().to_bits() ^ cookie).to_be_bytes());

        let mut to = [0_u8; ADDRESS];
        to[..2].copy_from_slice(&FAMILY);
        to[2..4].copy_from_slice(&sender.port().to_be_bytes());
        to[4..8].copy_from_slice(&sender.ip().octets());
        // SAFETY: The borrowed descriptor and both arrays are live through the
        // call.
        let sent = unsafe {
            sendto(
                socket.as_raw_fd(),
                request.as_ptr(),
                request.len(),
                DONTWAIT,
                to.as_ptr(),
                ADDRESS_LENGTH,
            )
        };
        assert_eq!(usize::try_from(sent).unwrap(), request.len());
    }
}
