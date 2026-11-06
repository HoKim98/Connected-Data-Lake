use alloc::{format, string::String, vec, vec::Vec};
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use wasm_direct_core::{
    builtins,
    error::{Error, ErrorKind},
    fd::{AsRawFd, RawFd},
    fs,
    path::PathBuf,
    result::Result,
};

use crate::consts;

// 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능하고,
// 예외는 없다."
// DNS messages use the guest's eDMA TCP stream and RFC 1035 framing.
pub(crate) struct Answer {
    pub(crate) name: String,
    pub(crate) addresses: Vec<IpAddr>,
    pub(crate) ttl: u32,
}

struct Resolver {
    servers: Vec<IpAddr>,
    search: Vec<String>,
    ndots: usize,
}

pub(crate) async fn resolve(name: &str, ipv6: bool) -> Result<Answer> {
    let path = PathBuf::try_from(consts::RESOLVER_PATH)?;
    let bytes = fs::read(&path).await?;
    let resolver = Resolver::parse(&bytes)?;
    let kind = if ipv6 {
        consts::DNS_TYPE_AAAA
    } else {
        consts::DNS_TYPE_A
    };
    let mut last: Error = ErrorKind::NotFound.into();
    for name in resolver.names(name) {
        for server in &resolver.servers {
            match query(*server, &name, kind).await {
                Ok(answer) if !answer.addresses.is_empty() => {
                    return Ok(answer);
                }
                Ok(_) => break,
                Err(error) if error.kind() == &ErrorKind::NotFound => {
                    last = error;
                    break;
                }
                Err(error) => last = error,
            }
        }
    }
    Err(last)
}

impl Resolver {
    fn parse(bytes: &[u8]) -> Result<Self> {
        let text =
            core::str::from_utf8(bytes).map_err(|_| ErrorKind::InvalidData)?;
        let mut resolver = Self {
            servers: Vec::new(),
            search: Vec::new(),
            ndots: consts::DEFAULT_NDOTS,
        };
        for line in text.lines() {
            let mut words = line
                .split(['#', ';'])
                .next()
                .unwrap_or("")
                .split_ascii_whitespace();
            match words.next() {
                Some(consts::RESOLVER_NAMESERVER) => {
                    if let Some(address) = words.next() {
                        resolver.servers.push(
                            address
                                .parse()
                                .map_err(|_| ErrorKind::InvalidData)?,
                        );
                    }
                }
                Some(consts::RESOLVER_SEARCH | consts::RESOLVER_DOMAIN) => {
                    resolver.search = words.map(String::from).collect();
                }
                Some(consts::RESOLVER_OPTIONS) => {
                    for word in words {
                        if let Some(value) =
                            word.strip_prefix(consts::RESOLVER_NDOTS)
                        {
                            resolver.ndots = value
                                .parse()
                                .map_err(|_| ErrorKind::InvalidData)?;
                        }
                    }
                }
                _ => {}
            }
        }
        if resolver.servers.is_empty() {
            return Err(ErrorKind::NotFound.into());
        }
        Ok(resolver)
    }

    fn names(&self, name: &str) -> Vec<String> {
        let mut names = Vec::new();
        if name.ends_with('.') {
            names.push(String::from(name));
            return names;
        }
        let exact_first =
            name.bytes().filter(|byte| *byte == b'.').count() >= self.ndots;
        if exact_first {
            names.push(String::from(name));
        }
        for suffix in &self.search {
            names.push(format!("{name}.{suffix}"));
        }
        if !exact_first {
            names.push(String::from(name));
        }
        names
    }
}

async fn query(server: IpAddr, name: &str, kind: u16) -> Result<Answer> {
    let mut id = [0; consts::DNS_PREFIX_BYTES];
    builtins::clock::fill_random(&mut id).await?;
    let id = u16::from_be_bytes(id);
    let message = question(id, name, kind)?;
    let socket = builtins::socket::connect_tcp(SocketAddr::new(
        server,
        consts::DNS_PORT,
    ))
    .await?;
    let result = exchange(socket.as_raw_fd(), &message).await;
    let closed = socket.close().await;
    let message = result?;
    closed?;
    answer(&message, id, name, kind)
}

async fn exchange(fd: RawFd, question: &[u8]) -> Result<Vec<u8>> {
    let length =
        u16::try_from(question.len()).map_err(|_| ErrorKind::InvalidInput)?;
    // 교시: "KV 와 Relay 가 항상 20 쓰레드에서 60초간 무한한 동시 부하
    // 요청에서도 90% 가 10ms 내에, 99% 가 20ms 내에, 최악의 경우가
    // 80ms 내에 반응할 수 있도록 실시간성을 보장해라."
    // Send one complete DNS frame without a delayed partial-prefix write.
    let mut frame =
        Vec::with_capacity(consts::DNS_PREFIX_BYTES + question.len());
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(question);
    send(fd, &frame).await?;
    let length = receive(fd, consts::DNS_PREFIX_BYTES).await?;
    let length = usize::from(word(&length, 0)?);
    if length < consts::DNS_HEADER_BYTES {
        return Err(ErrorKind::InvalidData.into());
    }
    receive(fd, length).await
}

async fn send(fd: RawFd, mut bytes: &[u8]) -> Result<()> {
    while !bytes.is_empty() {
        let count =
            builtins::socket::send(bytes, fd, bytes.len() as u64, false)
                .await?;
        if count == 0 {
            return Err(ErrorKind::WriteZero.into());
        }
        bytes = &bytes[count as usize..];
    }
    Ok(())
}

async fn receive(fd: RawFd, length: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(length);
    while bytes.len() < length {
        let remaining = (length - bytes.len()) as u64;
        let count =
            builtins::socket::recv(fd, &mut bytes, remaining, false).await?;
        if count == 0 {
            return Err(ErrorKind::UnexpectedEof.into());
        }
    }
    Ok(bytes)
}

fn question(id: u16, name: &str, kind: u16) -> Result<Vec<u8>> {
    let mut message = vec![0; consts::DNS_HEADER_BYTES];
    message[consts::DNS_ID_OFFSET..consts::DNS_FLAGS_OFFSET]
        .copy_from_slice(&id.to_be_bytes());
    message[consts::DNS_FLAGS_OFFSET..consts::DNS_QUESTIONS_OFFSET]
        .copy_from_slice(&consts::DNS_REQUEST_FLAGS.to_be_bytes());
    message[consts::DNS_QUESTIONS_OFFSET..consts::DNS_ANSWERS_OFFSET]
        .copy_from_slice(&consts::DNS_CLASS_IN.to_be_bytes());
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty()
            || label.len() > consts::DNS_LABEL_BYTES
            || !label.is_ascii()
        {
            return Err(ErrorKind::InvalidInput.into());
        }
        message.push(label.len() as u8);
        message.extend_from_slice(label.as_bytes());
    }
    message.push(0);
    if message.len() - consts::DNS_HEADER_BYTES > consts::DNS_NAME_BYTES {
        return Err(ErrorKind::InvalidInput.into());
    }
    message.extend_from_slice(&kind.to_be_bytes());
    message.extend_from_slice(&consts::DNS_CLASS_IN.to_be_bytes());
    Ok(message)
}

fn answer(message: &[u8], id: u16, name: &str, kind: u16) -> Result<Answer> {
    let flags = word(message, consts::DNS_FLAGS_OFFSET)?;
    if word(message, consts::DNS_ID_OFFSET)? != id
        || flags & consts::DNS_RESPONSE_FLAG == 0
        || flags & (consts::DNS_OPCODE_MASK | consts::DNS_TRUNCATED_FLAG) != 0
        || word(message, consts::DNS_QUESTIONS_OFFSET)? != 1
    {
        return Err(ErrorKind::InvalidData.into());
    }
    match flags & consts::DNS_RESULT_MASK {
        0 => {}
        consts::DNS_NAME_ERROR => return Err(ErrorKind::NotFound.into()),
        _ => return Err(ErrorKind::InvalidData.into()),
    }
    let mut offset = consts::DNS_HEADER_BYTES;
    let question = read_name(message, &mut offset)?;
    if !question.eq_ignore_ascii_case(name.trim_end_matches('.'))
        || word(message, offset)? != kind
        || word(message, offset + consts::DNS_PREFIX_BYTES)?
            != consts::DNS_CLASS_IN
    {
        return Err(ErrorKind::InvalidData.into());
    }
    offset += consts::DNS_QUESTION_BYTES;
    let mut answer = Answer {
        name: String::from(name.trim_end_matches('.')),
        addresses: Vec::new(),
        ttl: u32::MAX,
    };
    let mut names = vec![question];
    let mut records = Vec::new();
    for _ in 0..word(message, consts::DNS_ANSWERS_OFFSET)? {
        let owner = read_name(message, &mut offset)?;
        let record_type = word(message, offset)?;
        let class = word(message, offset + consts::DNS_RECORD_CLASS_OFFSET)?;
        let ttl = dword(message, offset + consts::DNS_RECORD_TTL_OFFSET)?;
        let length = usize::from(word(
            message,
            offset + consts::DNS_RECORD_LENGTH_OFFSET,
        )?);
        offset += consts::DNS_RECORD_BYTES;
        let end = offset.checked_add(length).ok_or(ErrorKind::InvalidData)?;
        let data = message.get(offset..end).ok_or(ErrorKind::InvalidData)?;
        if class == consts::DNS_CLASS_IN {
            if record_type == consts::DNS_TYPE_CNAME {
                let mut target_offset = offset;
                let target = read_name(message, &mut target_offset)?;
                if target_offset != end {
                    return Err(ErrorKind::InvalidData.into());
                }
                records.push((owner, ttl, Record::Name(target)));
            } else if record_type == kind {
                let address = match record_type {
                    consts::DNS_TYPE_A if length == consts::DNS_IPV4_BYTES => {
                        let octets: [u8; consts::DNS_IPV4_BYTES] = data
                            .try_into()
                            .map_err(|_| ErrorKind::InvalidData)?;
                        IpAddr::V4(Ipv4Addr::from(octets))
                    }
                    consts::DNS_TYPE_AAAA
                        if length == consts::DNS_IPV6_BYTES =>
                    {
                        let octets: [u8; consts::DNS_IPV6_BYTES] = data
                            .try_into()
                            .map_err(|_| ErrorKind::InvalidData)?;
                        IpAddr::V6(Ipv6Addr::from(octets))
                    }
                    _ => return Err(ErrorKind::InvalidData.into()),
                };
                records.push((owner, ttl, Record::Address(address)));
            }
        }
        offset = end;
    }
    // Follow aliases independent of record ordering and retain the shortest
    // TTL among the name chain and its headless Service address records.
    let mut cursor = 0;
    while cursor < names.len() {
        for (owner, ttl, record) in &records {
            if !owner.eq_ignore_ascii_case(&names[cursor]) {
                continue;
            }
            answer.ttl = answer.ttl.min(*ttl);
            match record {
                Record::Address(address) => answer.addresses.push(*address),
                Record::Name(target) => {
                    if !names
                        .iter()
                        .any(|name| name.eq_ignore_ascii_case(target))
                    {
                        names.push(target.clone());
                    }
                }
            }
        }
        cursor += 1;
    }
    answer.addresses.sort_unstable();
    answer.addresses.dedup();
    Ok(answer)
}

enum Record {
    Address(IpAddr),
    Name(String),
}

fn word(message: &[u8], offset: usize) -> Result<u16> {
    let bytes = message
        .get(offset..offset + consts::DNS_PREFIX_BYTES)
        .ok_or(ErrorKind::InvalidData)?;
    Ok(u16::from_be_bytes(
        bytes.try_into().map_err(|_| ErrorKind::InvalidData)?,
    ))
}

fn dword(message: &[u8], offset: usize) -> Result<u32> {
    let bytes = message
        .get(offset..offset + consts::DNS_IPV4_BYTES)
        .ok_or(ErrorKind::InvalidData)?;
    Ok(u32::from_be_bytes(
        bytes.try_into().map_err(|_| ErrorKind::InvalidData)?,
    ))
}

fn read_name(message: &[u8], offset: &mut usize) -> Result<String> {
    let mut position = *offset;
    let mut jumped = false;
    let mut steps = 0;
    let mut name = String::new();
    loop {
        steps += 1;
        if steps > message.len() {
            return Err(ErrorKind::InvalidData.into());
        }
        let length = *message.get(position).ok_or(ErrorKind::InvalidData)?;
        if length & consts::DNS_POINTER_MASK == consts::DNS_POINTER_MASK {
            let low =
                *message.get(position + 1).ok_or(ErrorKind::InvalidData)?;
            let target = (usize::from(length & consts::DNS_POINTER_HIGH_MASK)
                << consts::DNS_POINTER_SHIFT)
                | usize::from(low);
            if target >= position {
                return Err(ErrorKind::InvalidData.into());
            }
            if !jumped {
                *offset = position + consts::DNS_PREFIX_BYTES;
                jumped = true;
            }
            position = target;
            continue;
        }
        if length & consts::DNS_POINTER_MASK != 0 {
            return Err(ErrorKind::InvalidData.into());
        }
        position += 1;
        if length == 0 {
            if !jumped {
                *offset = position;
            }
            return Ok(name);
        }
        let end = position + usize::from(length);
        let label = message.get(position..end).ok_or(ErrorKind::InvalidData)?;
        if !label.is_ascii() {
            return Err(ErrorKind::InvalidData.into());
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(
            core::str::from_utf8(label).map_err(|_| ErrorKind::InvalidData)?,
        );
        if name.len() + 1 > consts::DNS_NAME_BYTES {
            return Err(ErrorKind::InvalidData.into());
        }
        position = end;
    }
}
