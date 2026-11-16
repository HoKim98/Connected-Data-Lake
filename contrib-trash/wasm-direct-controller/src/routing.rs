//! The routing task owns native route reads and mutations.

pub(crate) mod consts;
#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "linux")]
use linux::{change, read};

use crate::task::LocalJoinHandle;
#[cfg(windows)]
use crate::tool::{Job, Probe};
use crate::{Settings, tool::Tools};
use alloc::string::String;
#[cfg(windows)]
use alloc::{format, string::ToString, vec, vec::Vec};
use core::net::IpAddr;
#[cfg(windows)]
use core::time::Duration;
use serde::{Deserialize, Serialize};
use serde_json::Value;
#[cfg(windows)]
use serde_json::json;
#[cfg(windows)]
use wasm_direct_core::error::bail;
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::RawFd,
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};

// 교시: "모든 권한과 기능이 콘솔에서 제어할 수 있어야 하며"
#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Route {
    prefix: String,
    next_hop: IpAddr,
    interface_index: u32,
    metric: u32,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Action {
    Add,
    Set,
    Delete,
}

#[derive(Deserialize)]
struct Change {
    operation: Action,
    #[cfg(target_os = "linux")]
    id: Option<String>,
    #[serde(flatten)]
    route: Route,
}

enum Operation {
    Read,
    Change(Change),
}

enum Command {
    Execute(Operation, TypedTx<Result<Value>>),
    Close(TypedTx<bool>),
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로"
#[derive(Clone)]
pub(crate) struct Owner {
    commands: TypedTx<Command, RawFd>,
}

impl Owner {
    pub(crate) async fn open(
        settings: &Settings,
        machine: String,
    ) -> Result<(Self, LocalJoinHandle<Result<()>>)> {
        let tools = settings.tools();
        let (commands, work) =
            crate::task::owner(consts::REQUESTS, move |commands| {
                run(commands, tools, machine)
            })
            .await?;
        Ok((Self { commands }, work))
    }

    pub(crate) async fn request(
        &self,
        method: &str,
        body: &[u8],
    ) -> Result<Value> {
        let operation = match method {
            consts::GET => Operation::Read,
            consts::POST => Operation::Change(serde_json::from_slice(body)?),
            _ => return Err(ErrorKind::NotFound.into()),
        };
        let replies = builtins::pipe::pipe2(consts::REPLIES).await?;
        let sent = self
            .commands
            .send(Command::Execute(operation, replies.tx))
            .await;
        let answer = match sent {
            Ok(()) => replies.rx.next().await,
            Err(error) => Err(error),
        };
        let closed = replies.rx.close().await;
        let answer = answer??;
        closed?;
        Ok(answer)
    }

    pub(crate) async fn close(&self) -> Result<()> {
        let replies = builtins::pipe::pipe2(consts::REPLIES).await?;
        let sent = self.commands.send(Command::Close(replies.tx)).await;
        let answer = match sent {
            Ok(()) => replies.rx.next().await,
            Err(error) => Err(error),
        };
        let closed = replies.rx.close().await;
        answer.map(|_| ()).and(closed)
    }
}

// 교시: "모든 리소스는 고유한 UUID 를 가지도록 하라."
#[cfg(windows)]
async fn read(tools: &Tools, machine: &str) -> Result<Value> {
    let observed = tools.probe(Probe::Inventory).await?;
    let snapshot: Value = serde_json::from_str(&observed.stdout)?;
    let topology = &snapshot["topology"];
    let rows = topology["routes"]
        .as_array()
        .ok_or(ErrorKind::InvalidData)?;
    let mut routes = Vec::with_capacity(rows.len());
    for row in rows {
        let prefix = row["DestinationPrefix"]
            .as_str()
            .ok_or(ErrorKind::InvalidData)?;
        let next_hop = row["NextHop"].as_str().ok_or(ErrorKind::InvalidData)?;
        let interface = row["InterfaceAlias"]
            .as_str()
            .ok_or(ErrorKind::InvalidData)?;
        let uuid = topology["interfaces"][interface]
            .as_str()
            .ok_or(ErrorKind::InvalidData)?;
        routes.push(json!({
            "id": wasm_direct_console::identity::hardware(consts::ID_KIND,
                &[machine, uuid, prefix, next_hop]),
            "prefix": prefix,
            "nextHop": next_hop,
            "interfaceIndex": row["InterfaceIndex"],
            "interfaceName": interface,
            "interfaceId": uuid,
            "metric": row["RouteMetric"],
        }));
    }
    Ok(json!({"routes": routes}))
}

// 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능하고,
// 예외는 없다." "그 어떤 경우에도 내 화면에 터미널 창 따위를 띄우는 일이
// 없어야 한다."
#[cfg(windows)]
async fn change(tools: &Tools, _machine: &str, change: Change) -> Result<()> {
    let Route {
        prefix,
        next_hop,
        interface_index,
        metric,
    } = change.route;
    let (address, length) =
        prefix.split_once('/').ok_or(ErrorKind::InvalidInput)?;
    let address = address
        .parse::<IpAddr>()
        .map_err(|_| ErrorKind::InvalidInput)?;
    let length = length.parse::<u8>().map_err(|_| ErrorKind::InvalidInput)?;
    let (protocol, bits) = match address {
        IpAddr::V4(_) => (consts::IPV4, consts::IPV4_BITS),
        IpAddr::V6(_) => (consts::IPV6, consts::IPV6_BITS),
    };
    if length > bits || address.is_ipv4() != next_hop.is_ipv4() {
        return Err(ErrorKind::InvalidInput.into());
    }
    let action = match change.operation {
        Action::Add => consts::ADD,
        Action::Set => consts::SET,
        Action::Delete => consts::DELETE,
    };
    let mut args = vec![
        consts::INTERFACE.to_string(),
        protocol.to_string(),
        action.to_string(),
        consts::ROUTE.to_string(),
        format!("{}{address}/{length}", consts::PREFIX),
        format!("{}{interface_index}", consts::INTERFACE_INDEX),
        format!("{}{next_hop}", consts::NEXT_HOP),
        consts::STORE.to_string(),
    ];
    if !matches!(change.operation, Action::Delete) {
        args.push(format!("{}{metric}", consts::METRIC));
    }
    let exit = tools
        .run(
            Job {
                tool: consts::COMMAND.to_string(),
                args,
            },
            Duration::from_secs(consts::COMMAND_SECONDS),
        )
        .await;
    if !exit.ok() {
        bail!(InvalidData, "{} {}", exit.reason(), exit.stdout.trim());
    }
    Ok(())
}

// 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
async fn run(
    commands: TypedPipe2<Command>,
    tools: Tools,
    machine: String,
) -> Result<()> {
    let result = async {
        loop {
            match commands.rx.next().await? {
                Command::Execute(operation, reply) => {
                    let result = async {
                        if let Operation::Change(change) = operation {
                            self::change(&tools, &machine, change).await?;
                        }
                        read(&tools, &machine).await
                    }
                    .await;
                    let _ = reply.send(result).await;
                    let _ = reply.close().await;
                }
                Command::Close(reply) => {
                    // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로
                    // 하는데"
                    // A completion carries data so its receiver awaits it.
                    let sent = reply.send(true).await;
                    return sent.and(reply.close().await);
                }
            }
        }
    }
    .await;
    let read = commands.rx.close().await;
    let write = commands.tx.close().await;
    result.and(read).and(write)
}
