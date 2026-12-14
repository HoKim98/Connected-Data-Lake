//! The recursive name servers of the machine and the IPv4 addresses they
//! answer for a name.

mod consts;

use alloc::vec::Vec;
use core::{
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    pin::pin,
};

use wasm_direct_core::{
    builtins::{clock, socket, time},
    error::{ErrorKind, bail},
    fd::{AsRawFd, RawFd},
    futures::future::{Either, select},
    result::Result,
};
#[cfg(not(target_os = "linux"))]
use wasm_direct_core::{fs, path::PathBuf};

use crate::query::Query;

use self::consts::{COMMENT, HOSTS, LINE, PORT, REPLY, WAIT};

// 교시: "Ops 는 등록한 계정 관리 시스템의 공유하기 버튼을 눌러서 익명링크를
// 얻는다." and "릴레이 서버는 https://relay.mobilex.kr/local/<key> WS endpoint
// 를 가진다." and "버전은 get.mobilex.kr 에서 공표하며"
/// The recursive name servers of the machine, IPv4 ones on port 53 (the
/// `nameserver` lines of `/etc/resolv.conf` on Linux and macOS, the DNS
/// server list of `GetNetworkParams` on Windows), asked in their order for
/// the IPv4 addresses of a name over one eDMA UDP socket each, after the
/// lines of the hosts file of the machine.
pub struct Resolver {
    hosts: Vec<u8>,
    servers: Vec<SocketAddr>,
}

impl Resolver {
    /// Reads the IPv4 name servers of the machine and its hosts file in one
    /// eDMA read of the whole file; a machine with no name server answers
    /// `NotFound`, and an absent hosts file holds no line.
    /// On Linux the service can supply absolute paths through
    /// `WASM_DIRECT_RESOLV_CONF_FILE` and `WASM_DIRECT_HOSTS_FILE`.
    pub async fn open() -> Result<Self> {
        #[cfg(target_os = "linux")]
        let environment = Self::environment().await?;
        #[cfg(target_os = "linux")]
        let servers = Self::machine(&environment).await?;
        #[cfg(not(target_os = "linux"))]
        let servers = Self::machine().await?;
        if servers.is_empty() {
            bail!(NotFound, "zero IPv4 name servers");
        }
        #[cfg(target_os = "linux")]
        let hosts =
            Self::system_file(HOSTS, &environment, b"WASM_DIRECT_HOSTS_FILE=")
                .await?;
        #[cfg(not(target_os = "linux"))]
        let hosts = match Self::hosts_path()? {
            Some(path) => match fs::read(&path).await {
                Err(error) if *error.kind() == ErrorKind::NotFound => {
                    Vec::new()
                }
                hosts => hosts?,
            },
            None => Vec::new(),
        };
        Ok(Self { hosts, servers })
    }

    /// The name servers, in the order the resolver asks them.
    pub fn servers(&self) -> &[SocketAddr] {
        &self.servers
    }

    /// Answers the IPv4 addresses of the lines of the hosts file that name
    /// `name`; for a name without such a line, asks the name servers in
    /// their order and answers those of the first reply that holds any; once
    /// every server answers a fault, the fault of the last one: `TimedOut`
    /// after five seconds without a reply, `NotFound` for a name absent or
    /// without addresses, the faults of `Query` for a name out of form and a
    /// reply out of form, and the faults of the socket.
    pub async fn resolve(&self, name: &str) -> Result<Vec<Ipv4Addr>> {
        let addresses = self.lines(name);
        if !addresses.is_empty() {
            return Ok(addresses);
        }
        let servers = self.servers.split_last();
        let (last, servers) = servers.ok_or(ErrorKind::NotFound)?;
        for server in servers {
            if let Ok(addresses) = Self::ask(*server, name).await {
                return Ok(addresses);
            }
        }
        Self::ask(*last, name).await
    }

    /// The IPv4 addresses of the lines of the hosts file that name `name`,
    /// in their order: each line an address and its names, a `#` starting
    /// its comment (hosts(5)).
    fn lines(&self, name: &str) -> Vec<Ipv4Addr> {
        let mut addresses = Vec::new();
        for line in self.hosts.split(|byte| *byte == LINE) {
            let line = line.split(|byte| *byte == COMMENT).next();
            let line = str::from_utf8(line.unwrap_or_default());
            let mut words = line.unwrap_or_default().split_ascii_whitespace();
            if let Some(Ok(address)) = words.next().map(str::parse)
                && words.any(|word| word.eq_ignore_ascii_case(name))
            {
                addresses.push(address);
            }
        }
        addresses
    }

    /// Asks `server` once for the IPv4 addresses of `name` under an
    /// identifier of two random bytes of the runtime.
    async fn ask(server: SocketAddr, name: &str) -> Result<Vec<Ipv4Addr>> {
        let mut id = u16::MIN.to_ne_bytes();
        clock::fill_random(&mut id).await?;
        let query = Query::new(u16::from_ne_bytes(id), name)?;
        let fd = socket::connect_udp(server).await?;
        let mut reply = Vec::new();
        let asked = Self::exchange(&query, fd.as_raw_fd(), &mut reply).await;
        fd.close().await?;
        asked?;
        query.answers(&reply)
    }

    /// Sends the message of `query` on the connected socket `fd` and reads
    /// one datagram into `reply` within the wait; the read that the wait
    /// outlasts drops and aborts its work.
    async fn exchange(
        query: &Query,
        fd: RawFd,
        reply: &mut Vec<u8>,
    ) -> Result<()> {
        socket::send_exact(query.message(), fd).await?;
        let read = pin!(socket::recv(fd, reply, REPLY, true));
        match select(read, pin!(time::sleep(WAIT))).await {
            Either::Left((read, _)) => read.map(drop),
            Either::Right((waited, _)) => {
                waited?;
                bail!(TimedOut, "no reply within {WAIT:?}")
            }
        }
    }
}

cfg_select! {
    windows => {
        use core::{ffi::CStr, ptr};

        use wasm_direct_core::primitive::Primitive;

        use crate::os::windows::{
            FixedInfo, GetNetworkParams, tcpip_database_directory,
        };

        use self::consts::{BUFFER_OVERFLOW, FILLED, WORD};

        impl Resolver {
            /// Answers the hosts file from the Windows TCP/IP database path.
            fn hosts_path() -> Result<Option<PathBuf>> {
                tcpip_database_directory()?
                    .map(|directory| {
                        Ok(PathBuf::try_from(directory)?.join(HOSTS))
                    })
                    .transpose()
            }

            /// Answers the IPv4 DNS servers of the machine through two
            /// calls of `GetNetworkParams`, the first for the length of its
            /// buffer.
            async fn machine() -> Result<Vec<SocketAddr>> {
                let mut len = u32::MIN;
                // SAFETY: A null buffer of zero bytes asks for the length.
                let code =
                    unsafe { GetNetworkParams(ptr::null_mut(), &mut len) };
                if code != BUFFER_OVERFLOW {
                    bail!(NotFound, "network parameters, status {code}");
                }
                let words = len.to_usize_or_max().div_ceil(WORD);
                let mut buffer = alloc::vec![u64::MIN; words];
                let info = buffer.as_mut_ptr().cast::<FixedInfo>();
                // SAFETY: The buffer holds `len` bytes aligned to a word.
                let code = unsafe { GetNetworkParams(info, &mut len) };
                if code != FILLED {
                    bail!(NotFound, "network parameters, status {code}");
                }
                let mut servers = Vec::new();
                // SAFETY: The call filled the list inside the buffer.
                let mut next = unsafe { &raw const (*info).dns_server_list };
                // SAFETY: Each entry of the list stands in the buffer, and a
                // null pointer ends the list.
                while let Some(entry) = unsafe { next.as_ref() } {
                    let text = CStr::from_bytes_until_nul(&entry.ip_address);
                    let text = text.ok().and_then(|text| text.to_str().ok());
                    if let Some(Ok(address)) = text.map(str::parse) {
                        servers.push(Self::server(address));
                    }
                    next = entry.next;
                }
                Ok(servers)
            }
        }
    }
    _ => {
        use self::consts::{NAMESERVER, RESOLV_CONF};

        impl Resolver {
            /// Answers the hosts file of the machine.
            #[cfg(not(target_os = "linux"))]
            fn hosts_path() -> Result<Option<PathBuf>> {
                PathBuf::try_new(HOSTS).map(Some)
            }

            #[cfg(target_os = "linux")]
            async fn environment() -> Result<Vec<u8>> {
                use wasm_direct_host::mounts::Mounts;

                let environment = match Mounts::read().await {
                    Ok(mounts) => mounts.process_environment().await,
                    Err(error) => Err(error),
                };
                match environment {
                    Err(error)
                        if matches!(
                            error.kind(),
                            ErrorKind::NotFound | ErrorKind::PermissionDenied
                        ) =>
                    {
                        Ok(Vec::new())
                    }
                    environment => environment,
                }
            }

            /// An explicit service path takes precedence over the OS file.
            #[cfg(target_os = "linux")]
            async fn system_file(
                path: &str,
                environment: &[u8],
                key: &[u8],
            ) -> Result<Vec<u8>> {
                use wasm_direct_core::{fs, path::PathBuf};
                use wasm_direct_host::mounts::Mounts;

                if let Some(path) = environment
                    .split(|&byte| byte == 0)
                    .find_map(|entry| entry.strip_prefix(key))
                    .filter(|path| !path.is_empty())
                {
                    if !path.starts_with(b"/") {
                        bail!(
                            InvalidInput,
                            "the resolver file path must be absolute"
                        );
                    }
                    return fs::read(&PathBuf::try_new(path)?).await;
                }
                match Mounts::read_system_file(&[path]).await {
                    Err(error)
                        if path == HOSTS
                            && *error.kind() == ErrorKind::NotFound =>
                    {
                        Ok(Vec::new())
                    }
                    result => result,
                }
            }

            /// Answers the IPv4 name servers of the `nameserver` lines of
            /// `/etc/resolv.conf` through one eDMA read of the whole file.
            async fn machine(
                #[cfg(target_os = "linux")] environment: &[u8],
            ) -> Result<Vec<SocketAddr>> {
                #[cfg(target_os = "linux")]
                let text = Self::system_file(
                    RESOLV_CONF,
                    environment,
                    b"WASM_DIRECT_RESOLV_CONF_FILE=",
                )
                .await?;
                #[cfg(not(target_os = "linux"))]
                let text = fs::read(&PathBuf::try_new(RESOLV_CONF)?).await?;
                let mut servers = Vec::new();
                for line in text.split(|byte| *byte == LINE) {
                    let line = str::from_utf8(line).unwrap_or_default();
                    let mut words = line.split_ascii_whitespace();
                    if words.next() == Some(NAMESERVER)
                        && let Some(Ok(address)) = words.next().map(str::parse)
                    {
                        servers.push(Self::server(address));
                    }
                }
                Ok(servers)
            }
        }
    }
}

impl Resolver {
    /// The socket address of the name server at `address`.
    const fn server(address: Ipv4Addr) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(address, PORT))
    }
}

#[cfg(test)]
mod cases {
    use alloc::{string::String, vec::Vec};
    use core::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

    use wasm_direct_core::{
        RuntimeBuilder, builtins::socket, default::TryDefault, error::ErrorKind,
    };

    use super::Resolver;

    /// The machine names at least one IPv4 name server, each on port 53;
    /// they answer the addresses of `go.mobilex.kr` and
    /// `relay.mobilex.kr`, the same set on a second ask, and `NotFound` for
    /// a name under the reserved domain `invalid` and `InvalidInput` for a
    /// name out of form, before any server is asked.
    #[test]
    fn names_of_this_machine() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let resolver = Resolver::open().await.unwrap();
            assert!(!resolver.servers().is_empty());
            for server in resolver.servers() {
                assert_eq!(server.port(), 53);
            }
            for name in ["go.mobilex.kr", "relay.mobilex.kr."] {
                let mut first = resolver.resolve(name).await.unwrap();
                let mut second = resolver.resolve(name).await.unwrap();
                first.sort_unstable();
                second.sort_unstable();
                assert!(!first.is_empty());
                assert_eq!(first, second, "{name}");
            }
            let absent = resolver.resolve("absent.invalid").await;
            assert_eq!(*absent.unwrap_err().kind(), ErrorKind::NotFound);
            let label = String::from_iter(['a'; 64]);
            let wrong = resolver.resolve(&label).await;
            assert_eq!(*wrong.unwrap_err().kind(), ErrorKind::InvalidInput);
        })
    }

    /// A name server that reads the question and answers nothing leaves the
    /// resolver with `TimedOut` after its wait, and the next name server of
    /// the list answers in its place.
    #[test]
    fn silent_server() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let local = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 17_853);
            let silent_server = SocketAddr::V4(local);
            let silent = socket::bind_udp(silent_server).await.unwrap();
            let machine = Resolver::open().await.unwrap();
            let alone = Resolver {
                hosts: Vec::new(),
                servers: Vec::from([silent_server]),
            };
            let fault = alone.resolve("go.mobilex.kr").await.unwrap_err();
            assert_eq!(*fault.kind(), ErrorKind::TimedOut);
            let mut servers = Vec::from([silent_server]);
            servers.extend_from_slice(machine.servers());
            let both = Resolver {
                hosts: Vec::new(),
                servers,
            };
            let addresses = both.resolve("go.mobilex.kr").await.unwrap();
            assert!(!addresses.is_empty());
            silent.close().await.unwrap();
        })
    }

    /// The lines of the hosts file answer the names they hold, in their
    /// order and in any case of letters, ahead of every name server; a
    /// comment, an IPv6 line and a name of no line answer nothing of them.
    #[test]
    fn lines_of_the_hosts_file() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let hosts = b"# 127.0.0.9 get.example\r\n127.0.0.2 get.example\r\n\
                ::1 get.example\n127.0.0.3\tGET.Example # get.invalid\n";
            let alone = Resolver {
                hosts: Vec::from(hosts.as_slice()),
                servers: Vec::new(),
            };
            let both =
                [Ipv4Addr::new(127, 0, 0, 2), Ipv4Addr::new(127, 0, 0, 3)];
            for name in ["get.example", "Get.Example"] {
                let addresses = alone.resolve(name).await.unwrap();
                assert_eq!(addresses, both, "{name}");
            }
            for name in ["get.invalid", "127.0.0.2", "absent.invalid"] {
                let fault = alone.resolve(name).await.unwrap_err();
                assert_eq!(*fault.kind(), ErrorKind::NotFound, "{name}");
            }
        })
    }
}
