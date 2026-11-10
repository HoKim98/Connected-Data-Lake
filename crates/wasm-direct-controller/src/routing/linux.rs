//! Linux routing uses the kernel's route Netlink API.

mod consts;

use super::{Action, Change, Route};
use crate::tool::Tools;
use alloc::{
    collections::BTreeMap,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use serde_json::{Value, json};
use wasm_direct_console::identity;
use wasm_direct_core::{
    builtins,
    error::{Error, ErrorKind},
    fd::{AsRawFd, FromRawFd, OwnedFd},
    result::Result,
};

fn aligned(length: usize) -> usize {
    length.div_ceil(consts::ALIGNMENT) * consts::ALIGNMENT
}

fn word(bytes: &[u8]) -> Result<u32> {
    Ok(u32::from_ne_bytes(
        bytes.try_into().map_err(|_| ErrorKind::InvalidData)?,
    ))
}

fn attributes(mut bytes: &[u8]) -> Result<Vec<(u16, &[u8])>> {
    let mut values = Vec::new();
    while !bytes.is_empty() {
        let header = bytes
            .get(..consts::ATTRIBUTE)
            .ok_or(ErrorKind::InvalidData)?;
        let length = usize::from(u16::from_ne_bytes([header[0], header[1]]));
        if length < consts::ATTRIBUTE {
            return Err(ErrorKind::InvalidData.into());
        }
        let kind =
            u16::from_ne_bytes([header[2], header[3]]) & consts::ATTRIBUTE_KIND;
        values.push((
            kind,
            bytes
                .get(consts::ATTRIBUTE..length)
                .ok_or(ErrorKind::InvalidData)?,
        ));
        bytes = bytes.get(aligned(length)..).ok_or(ErrorKind::InvalidData)?;
    }
    Ok(values)
}

fn attribute(bytes: &mut Vec<u8>, kind: u16, value: &[u8]) {
    let length = value.len() + consts::ATTRIBUTE;
    bytes.extend_from_slice(&(length as u16).to_ne_bytes());
    bytes.extend_from_slice(&kind.to_ne_bytes());
    bytes.extend_from_slice(value);
    bytes.resize(aligned(bytes.len()), 0);
}

// 교시: "모든 I/O 와 프로세스 관리는 eDMA 를 통해서만 가능하며,
// OS 의존성이 극도로 높은 경우 외엔 예외는 없다."
// The native socket bootstrap transfers one descriptor to the eDMA owner.
// Every kernel request, response and close then uses that owned descriptor.
async fn exchange(kind: u16, flags: u16, body: &[u8]) -> Result<Vec<Vec<u8>>> {
    // SAFETY: Netlink socket construction has no borrowed memory.
    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if raw < 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: The new descriptor has one owner until its eDMA close.
    let socket: OwnedFd = unsafe { FromRawFd::from_raw_fd(raw)? };
    let result = async {
        // SAFETY: Zero initializes the complete native kernel address.
        let mut address: libc::sockaddr_nl = unsafe { core::mem::zeroed() };
        address.nl_family = libc::AF_NETLINK as u16;
        // SAFETY: The address remains live for the native socket bootstrap.
        if unsafe {
            libc::connect(
                raw,
                (&raw const address).cast(),
                core::mem::size_of_val(&address) as libc::socklen_t,
            )
        } != 0
        {
            return Err(Error::last_os_error());
        }
        let mut message = Vec::with_capacity(consts::HEADER + body.len());
        message.extend_from_slice(
            &((consts::HEADER + body.len()) as u32).to_ne_bytes(),
        );
        message.extend_from_slice(&kind.to_ne_bytes());
        message.extend_from_slice(
            &(flags | libc::NLM_F_REQUEST as u16).to_ne_bytes(),
        );
        message.extend_from_slice(&consts::SEQUENCE.to_ne_bytes());
        message.extend_from_slice(&0u32.to_ne_bytes());
        message.extend_from_slice(body);
        builtins::socket::send_exact(message.as_slice(), socket.as_raw_fd())
            .await?;
        let mut result = Vec::new();
        loop {
            let mut bytes = Vec::with_capacity(consts::DATAGRAM);
            builtins::socket::recv(
                socket.as_raw_fd(),
                &mut bytes,
                consts::DATAGRAM as u64,
                true,
            )
            .await?;
            let mut offset = 0;
            while offset < bytes.len() {
                let header = bytes
                    .get(offset..offset + consts::HEADER)
                    .ok_or(ErrorKind::InvalidData)?;
                let length = word(&header[..4])? as usize;
                if length < consts::HEADER {
                    return Err(ErrorKind::InvalidData.into());
                }
                let kind = u16::from_ne_bytes([header[4], header[5]]);
                let flags = u16::from_ne_bytes([header[6], header[7]]);
                if word(&header[8..12])? != consts::SEQUENCE
                    || flags & libc::NLM_F_DUMP_INTR as u16 != 0
                {
                    return Err(ErrorKind::Interrupted.into());
                }
                let value = bytes
                    .get(offset + consts::HEADER..offset + length)
                    .ok_or(ErrorKind::InvalidData)?;
                if kind == libc::NLMSG_ERROR as u16
                    || kind == libc::NLMSG_DONE as u16
                {
                    if let Some(error) = value.get(..4) {
                        let error = word(error)? as i32;
                        if error != 0 {
                            return Err(Error::from_raw_os_error(-error));
                        }
                    } else if kind == libc::NLMSG_ERROR as u16 {
                        return Err(ErrorKind::InvalidData.into());
                    }
                    return Ok(result);
                }
                result.push(value.to_vec());
                offset += aligned(length);
            }
        }
    }
    .await;
    let closed = socket.close().await;
    let result = result?;
    closed?;
    Ok(result)
}

struct Interface {
    name: String,
    uuid: String,
}

// 교시: "모든 리소스는 고유한 UUID 를 가지도록 하라."
async fn interfaces(controller: &str) -> Result<BTreeMap<u32, Interface>> {
    // 교시: "고유 UUID 를 지원하는 경우 그 값을 그대로 사용하고, 그렇지
    // 않다면 식별가능하고 불변하며 고유한 물리적 값들을 활용해 재현가능한
    // UUID 를 사용하라."
    let machine = crate::platform::machine_uuid().await;
    // 교시: "모든 리소스는 고유한 UUID 를 가지도록 하라."
    let vpn = identity::hardware(consts::VPN_ID_KIND, &[controller]);
    let vpn_name = format!(
        "{}{}",
        consts::VPN_NAME_PREFIX,
        vpn.chars()
            .filter(|character| *character != '-')
            .take(consts::VPN_NAME_CHARS)
            .collect::<String>()
    );
    let mut result = BTreeMap::new();
    for bytes in exchange(
        libc::RTM_GETLINK,
        libc::NLM_F_DUMP as u16,
        &[0; consts::LINK],
    )
    .await?
    {
        let header = bytes.get(..consts::LINK).ok_or(ErrorKind::InvalidData)?;
        let index = word(&header[4..8])?;
        let mut name = None;
        let mut address = None;
        let mut permanent = None;
        let mut logical = false;
        for (kind, value) in attributes(&bytes[consts::LINK..])? {
            match kind {
                consts::NAME => {
                    name = Some(
                        core::str::from_utf8(
                            value.strip_suffix(&[0]).unwrap_or(value),
                        )
                        .map_err(|_| ErrorKind::InvalidData)?
                        .to_string(),
                    );
                }
                consts::ADDRESS => address = Some(value),
                consts::PERMANENT_ADDRESS => permanent = Some(value),
                consts::LINK_INFO => {
                    for (kind, value) in attributes(value)? {
                        if kind == consts::LINK_KIND {
                            let kind = core::str::from_utf8(
                                value.strip_suffix(&[0]).unwrap_or(value),
                            )
                            .map_err(|_| ErrorKind::InvalidData)?;
                            logical = consts::LOGICAL_LINKS.contains(&kind);
                        }
                    }
                }
                _ => (),
            }
        }
        let name = name.ok_or(ErrorKind::InvalidData)?;
        let hardware = permanent
            .or(address)
            .filter(|address| address.iter().any(|byte| *byte != 0));
        // 교시: "이 UUID 는 마운트 시의 디렉토리명 등 충돌이 발생하지
        // 않아야 하는 모든 곳에 사용하되, 별칭이나 human-readable UI/UX 등
        // 표현법과는 구분하라."
        let uuid = if name == vpn_name {
            vpn.clone()
        } else if logical {
            identity::hardware(
                consts::LINK_ID_KIND,
                &[&machine, &index.to_string()],
            )
        } else if let Some(hardware) = hardware {
            let mac = hardware
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<Vec<_>>()
                .join(":");
            identity::hardware(consts::NETWORK_KIND, &[&machine, &mac])
        } else {
            identity::hardware(consts::INTERFACE_KIND, &[&machine, &name])
        };
        result.insert(index, Interface { name, uuid });
    }
    Ok(result)
}

fn address(family: u8, bytes: &[u8]) -> Result<IpAddr> {
    match i32::from(family) {
        libc::AF_INET => Ok(Ipv4Addr::from(
            <[u8; 4]>::try_from(bytes).map_err(|_| ErrorKind::InvalidData)?,
        )
        .into()),
        libc::AF_INET6 => Ok(Ipv6Addr::from(
            <[u8; 16]>::try_from(bytes).map_err(|_| ErrorKind::InvalidData)?,
        )
        .into()),
        _ => Err(ErrorKind::InvalidData.into()),
    }
}

struct Observed {
    id: String,
    metric: u32,
    body: Vec<u8>,
    value: Value,
}

// 교시: "모든 권한과 기능이 콘솔에서 제어할 수 있어야 하며, 사용자가
// 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
async fn routes(machine: &str) -> Result<Vec<Observed>> {
    let interfaces = interfaces(machine).await?;
    let mut result = Vec::new();
    for bytes in exchange(
        libc::RTM_GETROUTE,
        libc::NLM_F_DUMP as u16,
        &[0; consts::ROUTE],
    )
    .await?
    {
        let header =
            bytes.get(..consts::ROUTE).ok_or(ErrorKind::InvalidData)?;
        let family = header[0];
        if ![libc::AF_INET as u8, libc::AF_INET6 as u8].contains(&family)
            || header[7] != libc::RTN_UNICAST
        {
            continue;
        }
        let zero = if family == libc::AF_INET as u8 {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        };
        let mut destination = zero;
        let mut gateway = zero;
        let mut interface = None;
        let mut metric = 0;
        let mut table = u32::from(header[4]);
        for (kind, value) in attributes(&bytes[consts::ROUTE..])? {
            match kind {
                consts::DESTINATION => destination = address(family, value)?,
                consts::GATEWAY => gateway = address(family, value)?,
                consts::INTERFACE => interface = Some(word(value)?),
                consts::METRIC => metric = word(value)?,
                consts::TABLE => table = word(value)?,
                _ => (),
            }
        }
        if table != u32::from(libc::RT_TABLE_MAIN) {
            continue;
        }
        let Some(index) = interface else { continue };
        let Some(interface) = interfaces.get(&index) else {
            continue;
        };
        let prefix = format!("{destination}/{}", header[1]);
        let next_hop = gateway.to_string();
        let id = identity::hardware(
            consts::ID_KIND,
            &[
                machine,
                &interface.uuid,
                &prefix,
                &next_hop,
                &metric.to_string(),
            ],
        );
        let value = json!({
            "id":id,"prefix":prefix,"nextHop":next_hop,
            "interfaceIndex":index,"interfaceName":interface.name,
            "interfaceId":interface.uuid,"metric":metric,
        });
        result.push(Observed {
            id,
            metric,
            body: bytes,
            value,
        });
    }
    result.sort_by(|left, right| left.id.cmp(&right.id));
    Ok(result)
}

pub(super) async fn read(_tools: &Tools, machine: &str) -> Result<Value> {
    Ok(json!({"routes":routes(machine).await?.into_iter()
        .map(|route| route.value).collect::<Vec<_>>()}))
}

fn native(route: &Route) -> Result<Vec<u8>> {
    let (destination, prefix) = route
        .prefix
        .split_once('/')
        .ok_or(ErrorKind::InvalidInput)?;
    let destination = destination
        .parse::<IpAddr>()
        .map_err(|_| ErrorKind::InvalidInput)?;
    let prefix = prefix.parse::<u8>().map_err(|_| ErrorKind::InvalidInput)?;
    let (family, maximum, destination) = match destination {
        IpAddr::V4(value) => {
            (libc::AF_INET, Ipv4Addr::BITS, value.octets().to_vec())
        }
        IpAddr::V6(value) => {
            (libc::AF_INET6, Ipv6Addr::BITS, value.octets().to_vec())
        }
    };
    if u32::from(prefix) > maximum
        || route.next_hop.is_ipv4() != (family == libc::AF_INET)
    {
        return Err(ErrorKind::InvalidInput.into());
    }
    let mut body = vec![0; consts::ROUTE];
    body[0] = family as u8;
    body[1] = prefix;
    body[4] = libc::RT_TABLE_MAIN;
    body[5] = libc::RTPROT_STATIC;
    body[6] = if route.next_hop.is_unspecified() {
        libc::RT_SCOPE_LINK
    } else {
        libc::RT_SCOPE_UNIVERSE
    };
    body[7] = libc::RTN_UNICAST;
    attribute(&mut body, consts::DESTINATION, &destination);
    attribute(
        &mut body,
        consts::INTERFACE,
        &route.interface_index.to_ne_bytes(),
    );
    attribute(&mut body, consts::METRIC, &route.metric.to_ne_bytes());
    if !route.next_hop.is_unspecified() {
        let bytes = match route.next_hop {
            IpAddr::V4(value) => value.octets().to_vec(),
            IpAddr::V6(value) => value.octets().to_vec(),
        };
        attribute(&mut body, consts::GATEWAY, &bytes);
    }
    Ok(body)
}

// 교시: "컨트롤러가 ip 등 외부 프로그램 실행을 실행하는 역겨운 행위는
// gst-launch-1.0 등 내가 친히 명시적 허가한 것들 외에 절대 허가하지 않는다."
pub(super) async fn change(
    _tools: &Tools,
    machine: &str,
    change: Change,
) -> Result<()> {
    let ack = libc::NLM_F_ACK as u16;
    if matches!(change.operation, Action::Add) {
        exchange(
            libc::RTM_NEWROUTE,
            ack | libc::NLM_F_CREATE as u16 | libc::NLM_F_EXCL as u16,
            &native(&change.route)?,
        )
        .await?;
        return Ok(());
    }
    let id = change.id.ok_or(ErrorKind::InvalidInput)?;
    let observed = routes(machine)
        .await?
        .into_iter()
        .find(|route| route.id == id)
        .ok_or(ErrorKind::NotFound)?;
    if matches!(change.operation, Action::Delete) {
        exchange(libc::RTM_DELROUTE, ack, &observed.body).await?;
        return Ok(());
    }
    if observed.metric == change.route.metric {
        return Ok(());
    }
    // Preserve every original kernel route attribute while changing priority.
    let mut body = observed.body[..consts::ROUTE].to_vec();
    for (kind, value) in attributes(&observed.body[consts::ROUTE..])? {
        if kind != consts::METRIC {
            attribute(&mut body, kind, value);
        }
    }
    attribute(
        &mut body,
        consts::METRIC,
        &change.route.metric.to_ne_bytes(),
    );
    // 교시: "검증 머신의 네트워크 설정은 VPN 및 이에 수반되는 라우팅을
    // 제외하곤 변경할 수 없으며, VPN 설정은 컨트롤러 종료나 재부팅 혹은
    // 컨테이너 재시작 시 휘발되도록 보장되어야 한다."
    // Preserve other interfaces sharing this prefix and metric. The kernel
    // still identifies a duplicate by its actual next hop and interface.
    exchange(libc::RTM_NEWROUTE, ack | libc::NLM_F_CREATE as u16, &body)
        .await?;
    if let Err(error) = exchange(libc::RTM_DELROUTE, ack, &observed.body).await
    {
        exchange(libc::RTM_DELROUTE, ack, &body).await?;
        return Err(error);
    }
    Ok(())
}
