//! macOS WireGuard runs on a utun interface through one tunnel owner task.

use alloc::{vec, vec::Vec};
use chacha20poly1305::{
    ChaCha20Poly1305, Key, KeyInit, Nonce, Tag, aead::AeadInPlace,
};
use core::{
    net::{Ipv4Addr, SocketAddrV4},
    pin::pin,
    time::Duration,
};
use wasm_direct_core::{
    RuntimeBuilder, builtins,
    default::TryDefault,
    error::{Error, ErrorKind},
    fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    futures::future::{Either, select},
    pipe::{TypedRx, TypedTx},
    result::Result,
    thread::pool::{PoolBuilder, ThreadArgs, ThreadPool},
};
use wasm_direct_tls::x25519;

use crate::consts::{KEY_BYTES, macos::*};

use super::{Options, Peer};

pub(super) struct Interface {
    requests: TypedTx<Request, RawFd>,
    pool: ThreadPool<Start>,
}

struct Start {
    owner: Owner,
    started: TypedTx<Result<TypedTx<Request, RawFd>>>,
}

struct Request {
    work: Work,
    reply: TypedTx<Result<()>>,
}

enum Work {
    Connect {
        public_key: [u8; KEY_BYTES],
        address: Ipv4Addr,
        endpoint: SocketAddrV4,
        options: Options,
    },
    Configure(u32),
    Peer([u8; KEY_BYTES], Options),
    Close,
}

// 교시: "각 task 는 VPN, 파일시스템 등 각각의 전문분야를 가지는
// 서브시스템이기도 하다." The owner alone holds the utun descriptor, the UDP
// endpoints and every WireGuard session.
struct Owner {
    device: OwnedFd,
    name: [u8; NAME_BYTES],
    endpoint: OwnedFd,
    port: u16,
    address: Ipv4Addr,
    private_key: [u8; KEY_BYTES],
    public_key: [u8; KEY_BYTES],
    mac1: [u8; KEY_BYTES],
    peers: Vec<Remote>,
}

struct Remote {
    public_key: [u8; KEY_BYTES],
    address: Ipv4Addr,
    endpoint: SocketAddrV4,
    socket: OwnedFd,
    keepalive: u16,
    preshared_key: [u8; KEY_BYTES],
    mac1: [u8; KEY_BYTES],
    static_secret: [u8; KEY_BYTES],
    timestamp: [u8; TIMESTAMP_BYTES],
    pending: Option<Pending>,
    current: Option<Session>,
    next: Option<Session>,
    previous: Option<Session>,
    sent: i128,
}

struct Pending {
    index: u32,
    ephemeral: [u8; KEY_BYTES],
    chaining: [u8; KEY_BYTES],
    transcript: [u8; KEY_BYTES],
    at: i128,
}

struct Session {
    local: u32,
    remote: u32,
    send: ChaCha20Poly1305,
    receive: ChaCha20Poly1305,
    counter: u64,
    greatest: Option<u64>,
    window: u64,
    created: i128,
    initiator: bool,
}

// 교시: "이렇게 생성한 인터페이스는 Windows/Linux/맥에서 네트워크
// 인터페이스로 인식될 수 있어야 하며" "Wireguard 를 응용하되, 전 구간
// 암호화가 보장되어야 하며"
impl Interface {
    pub(super) async fn open(
        key: &[u8; KEY_BYTES],
        port: u16,
        address: Ipv4Addr,
        options: Options,
    ) -> Result<(Self, [u8; KEY_BYTES], u16)> {
        let (device, name) = utun()?;
        let endpoint = match configure(&name, address, options.mtu)
            .await
            .and_then(|()| udp(port, None))
        {
            Ok(endpoint) => endpoint,
            Err(error) => {
                let _ = device.close().await;
                return Err(error);
            }
        };
        let port = local_port(endpoint.as_raw_fd())?;
        let public_key = x25519::public_key(key);
        let owner = Owner {
            device,
            name,
            endpoint,
            port,
            address,
            private_key: *key,
            public_key,
            mac1: blake2s(&[LABEL_MAC1, &public_key]),
            peers: Vec::new(),
        };
        let started = builtins::pipe::pipe2(OWNER_REPLIES).await?;
        let pool = PoolBuilder {
            cpu_affinity: false,
            max_local_threads: OWNER_THREADS,
            rt: RuntimeBuilder::try_default()?,
        }
        .build(run)
        .await?;
        pool.send(Start {
            owner,
            started: started.tx,
        })
        .await?;
        let answer = receive(&started.rx).await;
        let closed = started.rx.close().await;
        let requests = answer??;
        closed?;
        Ok((Self { requests, pool }, public_key, port))
    }

    pub(super) async fn connect(
        &self,
        peer: &Peer,
        options: Options,
    ) -> Result<()> {
        self.submit(Work::Connect {
            public_key: peer.public_key,
            address: peer.address,
            endpoint: peer.endpoint,
            options,
        })
        .await
    }

    pub(super) async fn configure(&self, mtu: u32) -> Result<()> {
        self.submit(Work::Configure(mtu)).await
    }

    pub(super) async fn configure_peer(
        &self,
        public_key: &[u8; KEY_BYTES],
        options: Options,
    ) -> Result<()> {
        self.submit(Work::Peer(*public_key, options)).await
    }

    // 교시: "VPN 설정은 컨트롤러 종료나 재부팅 혹은 컨테이너 재시작 시
    // 휘발되도록 보장되어야 한다." The utun descriptor carries the interface,
    // its address and its routes; the owner closes it on its way out.
    pub(super) async fn close(self) -> Result<()> {
        let answer = self.submit(Work::Close).await;
        drop(self.pool);
        answer
    }

    async fn submit(&self, work: Work) -> Result<()> {
        let reply = builtins::pipe::pipe2(OWNER_REPLIES).await?;
        let answer = match self
            .requests
            .send(Request {
                work,
                reply: reply.tx,
            })
            .await
        {
            Ok(()) => receive(&reply.rx).await,
            Err(error) => Err(error),
        };
        let closed = reply.rx.close().await;
        answer??;
        closed
    }
}

// 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데, 작업이
// 없으면 스케줄러가 CPU를 할당하지 않고, 여러 작업이 동시에 닥쳐 바쁠 땐
// 스케줄러가 자동으로 busy-poll 을 하므로"
// The owner drains the utun and UDP receives on every turn; a quiet turn
// sleeps one slice on the owner thread, one step longer per quiet turn up to
// the last step, and a busy turn loops at once.
async fn run(args: ThreadArgs<Start>) -> Result<()> {
    let Start { mut owner, started } = args.signal.next().await?;
    let requests = builtins::pipe::pipe2(OWNER_REQUESTS).await;
    let endpoint = requests.as_ref().map(|queue| queue.tx.detach());
    let sent = started.send(endpoint.map_err(Clone::clone)).await;
    let closed = started.close().await;
    let requests = requests?;
    sent.and(closed)?;
    let mut quiet = 0;
    loop {
        let slice = Duration::from_millis(OWNER_SLICE_MILLISECONDS * quiet);
        let served = match select(
            pin!(requests.rx.next()),
            pin!(builtins::time::sleep(slice)),
        )
        .await
        {
            Either::Left((Ok(Request { work, reply }), _)) => {
                if let Work::Close = work {
                    let answer = owner.close().await;
                    let _ = reply.send(answer).await;
                    let _ = reply.close().await;
                    return Ok(());
                }
                let now = clock().await?;
                let answer = owner.serve(work, now).await;
                let _ = reply.send(answer).await;
                let _ = reply.close().await;
                true
            }
            Either::Left((Err(_), _)) => return owner.close().await,
            Either::Right((slept, _)) => {
                slept?;
                false
            }
        };
        quiet = if owner.pump().await? || served {
            0
        } else {
            OWNER_SLICE_STEPS.min(quiet + 1)
        };
    }
}

impl Owner {
    async fn serve(&mut self, work: Work, now: i128) -> Result<()> {
        match work {
            Work::Connect {
                public_key,
                address,
                endpoint,
                options,
            } => {
                self.connect(public_key, address, endpoint, options, now)
                    .await
            }
            Work::Configure(mtu) => {
                let control = native(libc::AF_INET, libc::SOCK_DGRAM, 0)?;
                let result = set_mtu(control.as_raw_fd(), &self.name, mtu);
                let closed = control.close().await;
                result.and(closed)
            }
            Work::Peer(public_key, options) => {
                if let Some(peer) = self
                    .peers
                    .iter_mut()
                    .find(|peer| peer.public_key == public_key)
                {
                    peer.keepalive = options.keepalive;
                    peer.preshared_key =
                        options.preshared_key.unwrap_or([0; KEY_BYTES]);
                }
                Ok(())
            }
            Work::Close => Ok(()),
        }
    }

    // 교시: "원격 리소스 간 직접 연결이 불가능한 경우, 반드시 홀펀칭해
    // 고성능 VPN 을 뚫어 사용하라고 했다." Each peer owns one UDP socket on
    // the shared WireGuard port, connected to its endpoint.
    async fn connect(
        &mut self,
        public_key: [u8; KEY_BYTES],
        address: Ipv4Addr,
        endpoint: SocketAddrV4,
        options: Options,
        now: i128,
    ) -> Result<()> {
        match route(address, self.address).await {
            Err(error) if !matches!(error.kind(), ErrorKind::AlreadyExists) => {
                return Err(error);
            }
            _ => (),
        }
        let preshared_key = options.preshared_key.unwrap_or([0; KEY_BYTES]);
        if let Some(peer) = self
            .peers
            .iter_mut()
            .find(|peer| peer.public_key == public_key)
        {
            if peer.endpoint != endpoint {
                let socket = udp(self.port, Some(endpoint))?;
                let previous = core::mem::replace(&mut peer.socket, socket);
                peer.endpoint = endpoint;
                previous.close().await?;
            }
            peer.address = address;
            peer.keepalive = options.keepalive;
            peer.preshared_key = preshared_key;
            return Ok(());
        }
        // 교시: "VPN 명세를 준수하라." A WireGuard allowed address belongs to
        // one peer: the new key of a restarted controller takes its address
        // over together with the outbound route.
        if let Some(index) =
            self.peers.iter().position(|peer| peer.address == address)
        {
            let holder = self.peers.swap_remove(index);
            holder.socket.close().await?;
        }
        let socket = udp(self.port, Some(endpoint))?;
        self.peers.push(Remote {
            public_key,
            address,
            endpoint,
            socket,
            keepalive: options.keepalive,
            preshared_key,
            mac1: blake2s(&[LABEL_MAC1, &public_key]),
            static_secret: x25519::scalar_mul(&self.private_key, &public_key),
            timestamp: [0; TIMESTAMP_BYTES],
            pending: None,
            current: None,
            next: None,
            previous: None,
            sent: now,
        });
        self.initiate(self.peers.len() - 1, now).await
    }

    async fn close(self) -> Result<()> {
        let mut result = Ok(());
        for peer in self.peers {
            result = result.and(peer.socket.close().await);
        }
        let endpoint = self.endpoint.close().await;
        let device = self.device.close().await;
        result.and(endpoint).and(device)
    }

    // 교시: "느긋할 땐 자원을 절약하고 바쁠 땐 DPDK 가 되는"
    async fn pump(&mut self) -> Result<bool> {
        let now = clock().await?;
        let mut busy = false;
        let mut packet = Vec::with_capacity(PACKET_BYTES);
        for _ in 0..BURST {
            packet.clear();
            if !next(self.device.as_raw_fd(), &mut packet, PACKET_BYTES).await {
                break;
            }
            busy = true;
            self.outbound(&packet, now).await?;
        }
        let mut sockets = vec![self.endpoint.as_raw_fd()];
        sockets.extend(self.peers.iter().map(|peer| peer.socket.as_raw_fd()));
        for socket in sockets {
            for _ in 0..BURST {
                packet.clear();
                if !next(socket, &mut packet, DATAGRAM_BYTES).await {
                    break;
                }
                busy = true;
                self.inbound(&packet, now).await?;
            }
        }
        self.tick(now).await?;
        Ok(busy)
    }

    async fn outbound(&mut self, packet: &[u8], now: i128) -> Result<()> {
        let Some(packet) = packet.get(FAMILY_HEADER.len()..) else {
            return Ok(());
        };
        if packet.len() < IPV4_HEADER_BYTES || packet[0] >> 4 != IPV4_VERSION {
            return Ok(());
        }
        let destination =
            Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
        let Some(index) = self
            .peers
            .iter()
            .position(|peer| peer.address == destination)
        else {
            return Ok(());
        };
        let peer = &mut self.peers[index];
        let Some(session) = peer.current.as_ref() else {
            return self.rekey(index, now).await;
        };
        let stale = session.initiator
            && now - session.created >= REKEY_AFTER_NANOSECONDS;
        peer.transmit(packet, now).await?;
        if stale {
            self.rekey(index, now).await?;
        }
        Ok(())
    }

    async fn inbound(&mut self, message: &[u8], now: i128) -> Result<()> {
        if message.len() < FAMILY_HEADER.len() || message[1..4] != [0; 3] {
            return Ok(());
        }
        match (message[0], message.len()) {
            (INITIATION, INITIATION_BYTES) => self.respond(message, now).await,
            (RESPONSE, RESPONSE_BYTES) => self.complete(message, now).await,
            (TRANSPORT, length)
                if length >= TRANSPORT_HEADER_BYTES + TAG_BYTES =>
            {
                self.receive(message, now).await
            }
            _ => Ok(()),
        }
    }

    // 교시: "VPN 명세를 준수하라." WireGuard handshake initiation:
    // Noise_IKpsk2 message one with the TAI64N timestamp.
    async fn initiate(&mut self, index: usize, now: i128) -> Result<()> {
        let mut ephemeral = [0; KEY_BYTES];
        builtins::clock::fill_random(&mut ephemeral).await?;
        let local = random_index().await?;
        let peer = &mut self.peers[index];
        let ephemeral_public = x25519::public_key(&ephemeral);
        let mut chaining = blake2s(&[CONSTRUCTION]);
        let mut transcript = blake2s(&[&chaining, IDENTIFIER]);
        transcript = blake2s(&[&transcript, &peer.public_key]);
        chaining = kdf::<1>(&chaining, &ephemeral_public)?[0];
        transcript = blake2s(&[&transcript, &ephemeral_public]);
        let [next, key] = kdf::<2>(
            &chaining,
            &x25519::scalar_mul(&ephemeral, &peer.public_key),
        )?;
        chaining = next;
        let mut message = vec![0; INITIATION_BYTES];
        message[0] = INITIATION;
        message[4..8].copy_from_slice(&local.to_le_bytes());
        message[8..40].copy_from_slice(&ephemeral_public);
        message[40..72].copy_from_slice(&self.public_key);
        let tag = seal(&key, &mut message[40..72], &transcript)?;
        message[72..88].copy_from_slice(&tag);
        transcript = blake2s(&[&transcript, &message[40..88]]);
        let [next, key] = kdf::<2>(&chaining, &peer.static_secret)?;
        chaining = next;
        message[88..100].copy_from_slice(&tai64n(now));
        let tag = seal(&key, &mut message[88..100], &transcript)?;
        message[100..116].copy_from_slice(&tag);
        transcript = blake2s(&[&transcript, &message[88..116]]);
        let mac = mac(&peer.mac1, &message[..116])?;
        message[116..132].copy_from_slice(&mac);
        peer.pending = Some(Pending {
            index: local,
            ephemeral,
            chaining,
            transcript,
            at: now,
        });
        let _ = builtins::socket::send_exact(
            message.as_slice(),
            peer.socket.as_raw_fd(),
        )
        .await;
        peer.sent = now;
        Ok(())
    }

    // 교시: "VPN 명세를 준수하라." WireGuard handshake response to a peer's
    // initiation; the session waits as next until its first transport data.
    async fn respond(&mut self, message: &[u8], now: i128) -> Result<()> {
        if mac(&self.mac1, &message[..116])? != message[116..132] {
            return Ok(());
        }
        let initiator_ephemeral: [u8; KEY_BYTES] = message[8..40]
            .try_into()
            .map_err(|_| ErrorKind::InvalidData)?;
        let mut chaining = blake2s(&[CONSTRUCTION]);
        let mut transcript = blake2s(&[&chaining, IDENTIFIER]);
        transcript = blake2s(&[&transcript, &self.public_key]);
        chaining = kdf::<1>(&chaining, &initiator_ephemeral)?[0];
        transcript = blake2s(&[&transcript, &initiator_ephemeral]);
        let [next, key] = kdf::<2>(
            &chaining,
            &x25519::scalar_mul(&self.private_key, &initiator_ephemeral),
        )?;
        chaining = next;
        let mut initiator_static = [0; KEY_BYTES];
        initiator_static.copy_from_slice(&message[40..72]);
        if !open(&key, &mut initiator_static, &message[72..88], &transcript) {
            return Ok(());
        }
        transcript = blake2s(&[&transcript, &message[40..88]]);
        let Some(index) = self
            .peers
            .iter()
            .position(|peer| peer.public_key == initiator_static)
        else {
            return Ok(());
        };
        let mut ephemeral = [0; KEY_BYTES];
        builtins::clock::fill_random(&mut ephemeral).await?;
        let local = random_index().await?;
        let peer = &mut self.peers[index];
        let [next, key] = kdf::<2>(&chaining, &peer.static_secret)?;
        chaining = next;
        let mut timestamp = [0; TIMESTAMP_BYTES];
        timestamp.copy_from_slice(&message[88..100]);
        if !open(&key, &mut timestamp, &message[100..116], &transcript)
            || timestamp <= peer.timestamp
        {
            return Ok(());
        }
        peer.timestamp = timestamp;
        transcript = blake2s(&[&transcript, &message[88..116]]);
        let remote = u32::from_le_bytes(
            message[4..8]
                .try_into()
                .map_err(|_| ErrorKind::InvalidData)?,
        );
        let ephemeral_public = x25519::public_key(&ephemeral);
        chaining = kdf::<1>(&chaining, &ephemeral_public)?[0];
        transcript = blake2s(&[&transcript, &ephemeral_public]);
        chaining = kdf::<1>(
            &chaining,
            &x25519::scalar_mul(&ephemeral, &initiator_ephemeral),
        )?[0];
        chaining = kdf::<1>(
            &chaining,
            &x25519::scalar_mul(&ephemeral, &peer.public_key),
        )?[0];
        let [next, tau, key] = kdf::<3>(&chaining, &peer.preshared_key)?;
        chaining = next;
        transcript = blake2s(&[&transcript, &tau]);
        let mut response = vec![0; RESPONSE_BYTES];
        response[0] = RESPONSE;
        response[4..8].copy_from_slice(&local.to_le_bytes());
        response[8..12].copy_from_slice(&remote.to_le_bytes());
        response[12..44].copy_from_slice(&ephemeral_public);
        let tag = seal(&key, &mut [], &transcript)?;
        response[44..60].copy_from_slice(&tag);
        let mac = mac(&peer.mac1, &response[..60])?;
        response[60..76].copy_from_slice(&mac);
        let [receive, send] = kdf::<2>(&chaining, &[])?;
        peer.next =
            Some(Session::new(local, remote, &send, &receive, now, false));
        let _ = builtins::socket::send_exact(
            response.as_slice(),
            peer.socket.as_raw_fd(),
        )
        .await;
        peer.sent = now;
        Ok(())
    }

    // 교시: "VPN 명세를 준수하라." The initiator confirms the new session
    // with one keepalive right after the response.
    async fn complete(&mut self, message: &[u8], now: i128) -> Result<()> {
        if mac(&self.mac1, &message[..60])? != message[60..76] {
            return Ok(());
        }
        let local = u32::from_le_bytes(
            message[8..12]
                .try_into()
                .map_err(|_| ErrorKind::InvalidData)?,
        );
        let private_key = self.private_key;
        let Some(peer) = self.peers.iter_mut().find(|peer| {
            peer.pending
                .as_ref()
                .is_some_and(|pending| pending.index == local)
        }) else {
            return Ok(());
        };
        let Some(pending) = peer.pending.as_ref() else {
            return Ok(());
        };
        let responder_ephemeral: [u8; KEY_BYTES] =
            message[12..44]
                .try_into()
                .map_err(|_| ErrorKind::InvalidData)?;
        let mut chaining =
            kdf::<1>(&pending.chaining, &responder_ephemeral)?[0];
        let mut transcript =
            blake2s(&[&pending.transcript, &responder_ephemeral]);
        chaining = kdf::<1>(
            &chaining,
            &x25519::scalar_mul(&pending.ephemeral, &responder_ephemeral),
        )?[0];
        chaining = kdf::<1>(
            &chaining,
            &x25519::scalar_mul(&private_key, &responder_ephemeral),
        )?[0];
        let [next, tau, key] = kdf::<3>(&chaining, &peer.preshared_key)?;
        chaining = next;
        transcript = blake2s(&[&transcript, &tau]);
        if !open(&key, &mut [], &message[44..60], &transcript) {
            return Ok(());
        }
        let remote = u32::from_le_bytes(
            message[4..8]
                .try_into()
                .map_err(|_| ErrorKind::InvalidData)?,
        );
        let [send, receive] = kdf::<2>(&chaining, &[])?;
        peer.pending = None;
        peer.previous = peer.current.take();
        peer.current =
            Some(Session::new(local, remote, &send, &receive, now, true));
        peer.transmit(&[], now).await
    }

    // 교시: "Wireguard 를 응용하되, 전 구간 암호화가 보장되어야 하며"
    async fn receive(&mut self, message: &[u8], now: i128) -> Result<()> {
        let local = u32::from_le_bytes(
            message[4..8]
                .try_into()
                .map_err(|_| ErrorKind::InvalidData)?,
        );
        let counter = u64::from_le_bytes(
            message[8..16]
                .try_into()
                .map_err(|_| ErrorKind::InvalidData)?,
        );
        let device = self.device.as_raw_fd();
        let Some(peer) = self.peers.iter_mut().find(|peer| {
            [&peer.current, &peer.next, &peer.previous]
                .into_iter()
                .flatten()
                .any(|session| session.local == local)
        }) else {
            return Ok(());
        };
        let next = peer
            .next
            .as_ref()
            .is_some_and(|session| session.local == local);
        let Some(session) =
            [&mut peer.current, &mut peer.next, &mut peer.previous]
                .into_iter()
                .flatten()
                .find(|session| session.local == local)
        else {
            return Ok(());
        };
        let tag = message.len() - TAG_BYTES;
        let mut payload = message[TRANSPORT_HEADER_BYTES..tag].to_vec();
        if now - session.created >= REJECT_AFTER_NANOSECONDS
            || !session.admissible(counter)
            || session
                .receive
                .decrypt_in_place_detached(
                    &nonce(counter),
                    &[],
                    &mut payload,
                    Tag::from_slice(&message[tag..]),
                )
                .is_err()
        {
            return Ok(());
        }
        session.admit(counter);
        if next {
            peer.previous = peer.current.take();
            peer.current = peer.next.take();
        }
        if payload.len() < IPV4_HEADER_BYTES || payload[0] >> 4 != IPV4_VERSION
        {
            return Ok(());
        }
        let length = usize::from(u16::from_be_bytes([payload[2], payload[3]]));
        let source =
            Ipv4Addr::new(payload[12], payload[13], payload[14], payload[15]);
        if length < IPV4_HEADER_BYTES
            || length > payload.len()
            || source != peer.address
        {
            return Ok(());
        }
        let mut frame = Vec::with_capacity(FAMILY_HEADER.len() + length);
        frame.extend_from_slice(&FAMILY_HEADER);
        frame.extend_from_slice(&payload[..length]);
        let _ = builtins::socket::send_exact(frame.as_slice(), device).await;
        Ok(())
    }

    // 교시: "사용자가 직접 종료하거나 장소를 떠나기 전까진 반드시
    // 연결되어있어야 한다." Sessions rekey after 120 s, expire after 180 s,
    // handshakes retry every 5 s and keepalives follow the peer option.
    async fn tick(&mut self, now: i128) -> Result<()> {
        for index in 0..self.peers.len() {
            let peer = &mut self.peers[index];
            for slot in [&mut peer.current, &mut peer.next, &mut peer.previous]
            {
                if slot.as_ref().is_some_and(|session| {
                    now - session.created >= REJECT_AFTER_NANOSECONDS
                }) {
                    *slot = None;
                }
            }
            let stale = peer.current.as_ref().is_none_or(|session| {
                session.initiator
                    && now - session.created >= REKEY_AFTER_NANOSECONDS
            });
            if stale {
                self.rekey(index, now).await?;
                continue;
            }
            if peer.keepalive > 0
                && now - peer.sent >= i128::from(peer.keepalive) * NANOSECONDS
            {
                peer.transmit(&[], now).await?;
            }
        }
        Ok(())
    }

    async fn rekey(&mut self, index: usize, now: i128) -> Result<()> {
        if self.peers[index]
            .pending
            .as_ref()
            .is_some_and(|pending| now - pending.at < REKEY_TIMEOUT_NANOSECONDS)
        {
            return Ok(());
        }
        self.initiate(index, now).await
    }
}

impl Remote {
    async fn transmit(&mut self, payload: &[u8], now: i128) -> Result<()> {
        let Some(session) = self.current.as_mut() else {
            return Ok(());
        };
        if session.counter >= REJECT_AFTER_MESSAGES {
            self.current = None;
            return Ok(());
        }
        let padded = payload.len().next_multiple_of(PADDING_BYTES);
        let mut message =
            Vec::with_capacity(TRANSPORT_HEADER_BYTES + padded + TAG_BYTES);
        message.extend_from_slice(&[TRANSPORT, 0, 0, 0]);
        message.extend_from_slice(&session.remote.to_le_bytes());
        message.extend_from_slice(&session.counter.to_le_bytes());
        message.extend_from_slice(payload);
        message.resize(TRANSPORT_HEADER_BYTES + padded, 0);
        let tag = session
            .send
            .encrypt_in_place_detached(
                &nonce(session.counter),
                &[],
                &mut message[TRANSPORT_HEADER_BYTES..],
            )
            .map_err(|_| Error::from(ErrorKind::InvalidData))?;
        message.extend_from_slice(&tag);
        session.counter += 1;
        let _ = builtins::socket::send_exact(
            message.as_slice(),
            self.socket.as_raw_fd(),
        )
        .await;
        self.sent = now;
        Ok(())
    }
}

impl Session {
    fn new(
        local: u32,
        remote: u32,
        send: &[u8; KEY_BYTES],
        receive: &[u8; KEY_BYTES],
        now: i128,
        initiator: bool,
    ) -> Self {
        Self {
            local,
            remote,
            send: ChaCha20Poly1305::new(Key::from_slice(send)),
            receive: ChaCha20Poly1305::new(Key::from_slice(receive)),
            counter: 0,
            greatest: None,
            window: 0,
            created: now,
            initiator,
        }
    }

    // 교시: "VPN 명세를 준수하라." A sliding window of the last 64 counters
    // keeps every replayed message out.
    fn admissible(&self, counter: u64) -> bool {
        counter < REJECT_AFTER_MESSAGES
            && self.greatest.is_none_or(|greatest| {
                counter > greatest
                    || (greatest - counter < WINDOW_BITS
                        && self.window & (1 << (greatest - counter)) == 0)
            })
    }

    fn admit(&mut self, counter: u64) {
        match self.greatest {
            Some(greatest) if counter <= greatest => {
                self.window |= 1 << (greatest - counter);
            }
            Some(greatest) => {
                let shift = counter - greatest;
                self.window = if shift >= WINDOW_BITS {
                    1
                } else {
                    (self.window << shift) | 1
                };
                self.greatest = Some(counter);
            }
            None => {
                self.window = 1;
                self.greatest = Some(counter);
            }
        }
    }
}

// 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능"
// One eDMA receive takes one utun packet or one UDP datagram. It takes one
// turn against a zero sleep, so a quiet descriptor hands the owner back to its
// request queue at once.
async fn next(socket: RawFd, buffer: &mut Vec<u8>, capacity: usize) -> bool {
    let received = match select(
        pin!(builtins::socket::recv(
            socket,
            buffer,
            capacity as u64,
            true
        )),
        pin!(builtins::time::sleep(Duration::ZERO)),
    )
    .await
    {
        Either::Left((received, _)) => received.is_ok(),
        Either::Right(_) => false,
    };
    received && !buffer.is_empty()
}

async fn receive<T: Send + Unpin>(reply: &TypedRx<T>) -> Result<T> {
    let value = reply.next().await?;
    let mut end = Vec::<u8>::new();
    builtins::pipe::read(
        reply.as_raw_fd(),
        &mut end,
        OWNER_REPLY_END_BYTES,
        false,
    )
    .await?;
    Ok(value)
}

async fn clock() -> Result<i128> {
    Ok(builtins::clock::wall_clock_now().await?.as_nanosecond())
}

async fn random_index() -> Result<u32> {
    let mut index = [0; 4];
    builtins::clock::fill_random(&mut index).await?;
    Ok(u32::from_le_bytes(index))
}

// 교시: "VPN 명세를 준수하라." WireGuard BLAKE2s, MAC, HMAC, KDF, AEAD and
// TAI64N primitives.
fn blake2s(parts: &[&[u8]]) -> [u8; KEY_BYTES] {
    let mut state = Blake2s::new(KEY_BYTES, &[]);
    for part in parts {
        state.update(part);
    }
    state.finalize()
}

fn mac(key: &[u8; KEY_BYTES], bytes: &[u8]) -> Result<[u8; MAC_BYTES]> {
    let mut state = Blake2s::new(MAC_BYTES, key);
    state.update(bytes);
    let mut mac = [0; MAC_BYTES];
    mac.copy_from_slice(&state.finalize()[..MAC_BYTES]);
    Ok(mac)
}

// RFC 2104 HMAC over BLAKE2s-256 with its 64-byte block.
fn hmac(key: &[u8; KEY_BYTES], parts: &[&[u8]]) -> Result<[u8; KEY_BYTES]> {
    let mut inner_key = [HMAC_INNER; BLAKE2S_BLOCK_BYTES];
    let mut outer_key = [HMAC_OUTER; BLAKE2S_BLOCK_BYTES];
    for (index, byte) in key.iter().enumerate() {
        inner_key[index] ^= byte;
        outer_key[index] ^= byte;
    }
    let mut inner = Blake2s::new(KEY_BYTES, &[]);
    inner.update(&inner_key);
    for part in parts {
        inner.update(part);
    }
    let mut outer = Blake2s::new(KEY_BYTES, &[]);
    outer.update(&outer_key);
    outer.update(&inner.finalize());
    Ok(outer.finalize())
}

// 교시: "VPN 명세를 준수하라." RFC 7693 BLAKE2s: the last block, whole or
// partial, compresses with the final flag.
struct Blake2s {
    state: [u32; 8],
    block: [u8; BLAKE2S_BLOCK_BYTES],
    filled: usize,
    counter: u64,
}

impl Blake2s {
    fn new(length: usize, key: &[u8]) -> Self {
        let mut state = BLAKE2S_IV;
        state[0] ^=
            BLAKE2S_PARAMETER ^ ((key.len() as u32) << 8) ^ length as u32;
        let mut block = [0; BLAKE2S_BLOCK_BYTES];
        block[..key.len()].copy_from_slice(key);
        Self {
            state,
            block,
            filled: if key.is_empty() {
                0
            } else {
                BLAKE2S_BLOCK_BYTES
            },
            counter: 0,
        }
    }

    fn update(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            if self.filled == BLAKE2S_BLOCK_BYTES {
                self.counter += BLAKE2S_BLOCK_BYTES as u64;
                compress(&mut self.state, &self.block, self.counter, false);
                self.filled = 0;
            }
            let take = (BLAKE2S_BLOCK_BYTES - self.filled).min(bytes.len());
            self.block[self.filled..self.filled + take]
                .copy_from_slice(&bytes[..take]);
            self.filled += take;
            bytes = &bytes[take..];
        }
    }

    fn finalize(mut self) -> [u8; KEY_BYTES] {
        self.counter += self.filled as u64;
        self.block[self.filled..].fill(0);
        compress(&mut self.state, &self.block, self.counter, true);
        let mut output = [0; KEY_BYTES];
        for (chunk, word) in output.chunks_exact_mut(4).zip(self.state) {
            chunk.copy_from_slice(&word.to_le_bytes());
        }
        output
    }
}

fn compress(
    state: &mut [u32; 8],
    block: &[u8; BLAKE2S_BLOCK_BYTES],
    counter: u64,
    last: bool,
) {
    let mut words = [0u32; 16];
    for (word, chunk) in words.iter_mut().zip(block.chunks_exact(4)) {
        *word = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    let mut v = [0u32; 16];
    v[..8].copy_from_slice(state);
    v[8..].copy_from_slice(&BLAKE2S_IV);
    v[12] ^= counter as u32;
    v[13] ^= (counter >> 32) as u32;
    if last {
        v[14] = !v[14];
    }
    for sigma in BLAKE2S_SIGMA {
        for (lane, [a, b, c, d]) in BLAKE2S_LANES.into_iter().enumerate() {
            let x = words[sigma[2 * lane]];
            let y = words[sigma[2 * lane + 1]];
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
            v[d] = (v[d] ^ v[a]).rotate_right(16);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(12);
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
            v[d] = (v[d] ^ v[a]).rotate_right(8);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(7);
        }
    }
    for (index, word) in state.iter_mut().enumerate() {
        *word ^= v[index] ^ v[index + 8];
    }
}

fn kdf<const N: usize>(
    key: &[u8; KEY_BYTES],
    input: &[u8],
) -> Result<[[u8; KEY_BYTES]; N]> {
    let secret = hmac(key, &[input])?;
    let mut outputs = [[0; KEY_BYTES]; N];
    let mut previous = [0; KEY_BYTES];
    for (index, output) in outputs.iter_mut().enumerate() {
        let counter = [index as u8 + 1];
        let parts: [&[u8]; 2] = if index == 0 {
            [&[], &counter]
        } else {
            [&previous, &counter]
        };
        *output = hmac(&secret, &parts)?;
        previous = *output;
    }
    Ok(outputs)
}

fn nonce(counter: u64) -> Nonce {
    let mut nonce = [0; 12];
    nonce[4..].copy_from_slice(&counter.to_le_bytes());
    Nonce::clone_from_slice(&nonce)
}

fn seal(
    key: &[u8; KEY_BYTES],
    buffer: &mut [u8],
    data: &[u8],
) -> Result<[u8; TAG_BYTES]> {
    ChaCha20Poly1305::new(Key::from_slice(key))
        .encrypt_in_place_detached(&nonce(0), data, buffer)
        .map(Into::into)
        .map_err(|_| ErrorKind::InvalidData.into())
}

fn open(
    key: &[u8; KEY_BYTES],
    buffer: &mut [u8],
    tag: &[u8],
    data: &[u8],
) -> bool {
    ChaCha20Poly1305::new(Key::from_slice(key))
        .decrypt_in_place_detached(
            &nonce(0),
            data,
            buffer,
            Tag::from_slice(tag),
        )
        .is_ok()
}

fn tai64n(now: i128) -> [u8; TIMESTAMP_BYTES] {
    let seconds = TAI64_EPOCH + (now / NANOSECONDS) as u64;
    let nanoseconds = (now % NANOSECONDS) as u32;
    let mut stamp = [0; TIMESTAMP_BYTES];
    stamp[..8].copy_from_slice(&seconds.to_be_bytes());
    stamp[8..].copy_from_slice(&nanoseconds.to_be_bytes());
    stamp
}

// 교시: "이렇게 생성한 인터페이스는 Windows/Linux/맥에서 네트워크
// 인터페이스로 인식될 수 있어야 하며" The utun kernel control opens one
// utunN interface that lives as long as its descriptor.
fn utun() -> Result<(OwnedFd, [u8; NAME_BYTES])> {
    let device =
        native(libc::PF_SYSTEM, libc::SOCK_DGRAM, libc::SYSPROTO_CONTROL)?;
    let raw = device.as_raw_fd();
    // SAFETY: ctl_info is plain data; zero is its empty value.
    let mut info: libc::ctl_info = unsafe { core::mem::zeroed() };
    for (slot, byte) in info.ctl_name.iter_mut().zip(UTUN_CONTROL.to_bytes()) {
        *slot = *byte as libc::c_char;
    }
    control(raw, CTLIOCGINFO, &mut info)?;
    // SAFETY: sockaddr_ctl is plain data; zero is its empty value.
    let mut address: libc::sockaddr_ctl = unsafe { core::mem::zeroed() };
    address.sc_len = core::mem::size_of::<libc::sockaddr_ctl>() as u8;
    address.sc_family = libc::AF_SYSTEM as u8;
    address.ss_sysaddr = libc::AF_SYS_CONTROL as u16;
    address.sc_id = info.ctl_id;
    // SAFETY: The complete native sockaddr_ctl names the utun control.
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
    let mut name = [0; NAME_BYTES];
    let mut length = NAME_BYTES as libc::socklen_t;
    // SAFETY: The name buffer holds IFNAMSIZ bytes as its length states.
    if unsafe {
        libc::getsockopt(
            raw,
            libc::SYSPROTO_CONTROL,
            UTUN_OPT_IFNAME,
            name.as_mut_ptr().cast(),
            &raw mut length,
        )
    } != 0
    {
        return Err(Error::last_os_error());
    }
    Ok((device, name))
}

#[repr(C)]
struct Alias {
    name: [u8; NAME_BYTES],
    address: [u8; SOCKADDR_BYTES],
    destination: [u8; SOCKADDR_BYTES],
    mask: [u8; SOCKADDR_BYTES],
}

#[repr(C)]
struct InterfaceRequest {
    name: [u8; NAME_BYTES],
    value: [u8; SOCKADDR_BYTES],
}

// 교시: "암호화 등 각종 옵션은 모두 사용자가 선택할 수 있어야 하고"
// The point-to-point address, the MTU and the up flag of the interface.
async fn configure(
    name: &[u8; NAME_BYTES],
    address: Ipv4Addr,
    mtu: u32,
) -> Result<()> {
    let socket = native(libc::AF_INET, libc::SOCK_DGRAM, 0)?;
    let result = assign(socket.as_raw_fd(), name, address, mtu);
    let closed = socket.close().await;
    result.and(closed)
}

fn assign(
    socket: RawFd,
    name: &[u8; NAME_BYTES],
    address: Ipv4Addr,
    mtu: u32,
) -> Result<()> {
    let mut alias = Alias {
        name: *name,
        address: sockaddr(address, 0),
        destination: sockaddr(address, 0),
        mask: sockaddr(Ipv4Addr::BROADCAST, 0),
    };
    control(socket, SIOCAIFADDR, &mut alias)?;
    set_mtu(socket, name, mtu)?;
    let mut request = InterfaceRequest {
        name: *name,
        value: [0; SOCKADDR_BYTES],
    };
    control(socket, SIOCGIFFLAGS, &mut request)?;
    let flags = i16::from_ne_bytes([request.value[0], request.value[1]])
        | (libc::IFF_UP | libc::IFF_RUNNING) as i16;
    request.value[..2].copy_from_slice(&flags.to_ne_bytes());
    control(socket, SIOCSIFFLAGS, &mut request)
}

fn set_mtu(socket: RawFd, name: &[u8; NAME_BYTES], mtu: u32) -> Result<()> {
    let mut request = InterfaceRequest {
        name: *name,
        value: [0; SOCKADDR_BYTES],
    };
    request.value[..4].copy_from_slice(&(mtu as i32).to_ne_bytes());
    control(socket, SIOCSIFMTU, &mut request)
}

// 교시: "한 컨트롤러가 다른 컨트롤러의 망을 사용할 수 있어야 한다."
// One routing socket message adds the peer host route through the
// interface address; the route leaves with the interface.
async fn route(destination: Ipv4Addr, gateway: Ipv4Addr) -> Result<()> {
    let mut message = vec![0; ROUTE_HEADER_BYTES];
    let length = (ROUTE_HEADER_BYTES + 2 * SOCKADDR_BYTES) as u16;
    message[0..2].copy_from_slice(&length.to_ne_bytes());
    message[2] = ROUTE_VERSION;
    message[3] = ROUTE_ADD;
    message[8..12].copy_from_slice(&ROUTE_FLAGS.to_ne_bytes());
    message[12..16].copy_from_slice(&ROUTE_ADDRESSES.to_ne_bytes());
    message[20..24].copy_from_slice(&ROUTE_SEQUENCE.to_ne_bytes());
    message.extend_from_slice(&sockaddr(destination, 0));
    message.extend_from_slice(&sockaddr(gateway, 0));
    let socket = native(libc::PF_ROUTE, libc::SOCK_RAW, 0)?;
    let result =
        builtins::socket::send_exact(message.as_slice(), socket.as_raw_fd())
            .await;
    let closed = socket.close().await;
    result.map(|_| ()).and(closed)
}

// 교시: "반드시 홀펀칭해 고성능 VPN 을 뚫어 사용하라고 했다."
// Every endpoint socket shares the observed WireGuard port.
fn udp(port: u16, peer: Option<SocketAddrV4>) -> Result<OwnedFd> {
    let socket = native(libc::AF_INET, libc::SOCK_DGRAM, 0)?;
    let raw = socket.as_raw_fd();
    let enabled: libc::c_int = 1;
    for option in [libc::SO_REUSEADDR, libc::SO_REUSEPORT] {
        // SAFETY: The option value is one native int.
        if unsafe {
            libc::setsockopt(
                raw,
                libc::SOL_SOCKET,
                option,
                (&raw const enabled).cast(),
                core::mem::size_of_val(&enabled) as libc::socklen_t,
            )
        } != 0
        {
            return Err(Error::last_os_error());
        }
    }
    let local = sockaddr(Ipv4Addr::UNSPECIFIED, port);
    // SAFETY: The complete native sockaddr_in names the local endpoint.
    if unsafe {
        libc::bind(
            raw,
            local.as_ptr().cast(),
            SOCKADDR_BYTES as libc::socklen_t,
        )
    } != 0
    {
        return Err(Error::last_os_error());
    }
    if let Some(peer) = peer {
        let remote = sockaddr(*peer.ip(), peer.port());
        // SAFETY: The complete native sockaddr_in names the peer endpoint.
        if unsafe {
            libc::connect(
                raw,
                remote.as_ptr().cast(),
                SOCKADDR_BYTES as libc::socklen_t,
            )
        } != 0
        {
            return Err(Error::last_os_error());
        }
    }
    Ok(socket)
}

fn local_port(socket: RawFd) -> Result<u16> {
    let mut address = [0u8; SOCKADDR_BYTES];
    let mut length = SOCKADDR_BYTES as libc::socklen_t;
    // SAFETY: The buffer holds one native sockaddr_in as its length states.
    if unsafe {
        libc::getsockname(socket, address.as_mut_ptr().cast(), &raw mut length)
    } != 0
    {
        return Err(Error::last_os_error());
    }
    Ok(u16::from_be_bytes([address[2], address[3]]))
}

fn sockaddr(address: Ipv4Addr, port: u16) -> [u8; SOCKADDR_BYTES] {
    let mut bytes = [0; SOCKADDR_BYTES];
    bytes[0] = SOCKADDR_BYTES as u8;
    bytes[1] = libc::AF_INET as u8;
    bytes[2..4].copy_from_slice(&port.to_be_bytes());
    bytes[4..8].copy_from_slice(&address.octets());
    bytes
}

fn native(domain: i32, kind: i32, protocol: i32) -> Result<OwnedFd> {
    // SAFETY: Native socket bootstrap has no pointers or borrowed buffers.
    let raw = unsafe { libc::socket(domain, kind, protocol) };
    if raw < 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: The newly opened socket transfers to one owned descriptor.
    let socket: OwnedFd = unsafe { FromRawFd::from_raw_fd(raw)? };
    // SAFETY: The descriptor flag change has no pointers.
    if unsafe { libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
        return Err(Error::last_os_error());
    }
    Ok(socket)
}

fn control<T>(
    socket: RawFd,
    request: libc::c_ulong,
    value: &mut T,
) -> Result<()> {
    // SAFETY: The request value is the complete native argument of the
    // request code.
    if unsafe { libc::ioctl(socket, request, core::ptr::from_mut(value)) } != 0
    {
        return Err(Error::last_os_error());
    }
    Ok(())
}
