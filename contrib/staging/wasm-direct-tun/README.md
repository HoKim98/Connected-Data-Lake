# wasm-direct-tun

The virtual network interface of a tunnel, each IP packet one eDMA read or one
eDMA write of wasm-direct-core.

This crate is a pull request to the user and to the industries that
wasm-direct-core serves. It offers the one part every virtual private network,
every overlay network and every user-space network stack needs first: a
layer 3 interface of the kernel whose packets a program reads and writes, in
the form and the style of wasm-direct-core, and it asks for review toward
wasm-direct-core on that ground.

## What it does

Each mod exposes one struct:

| Mod    | Struct | Role                                                                      |
| ------ | ------ | ------------------------------------------------------------------------- |
| `tun`  | `Tun`  | A layer 3 interface of the TUN driver of Linux, one packet per eDMA work  |
| `utun` | `Tun`  | A utun interface of the kernel control of macOS, one packet per eDMA work |
| `tap`  | `Tun`  | A layer 3 interface of the TAP-Windows6 driver of Windows, one packet per eDMA work on the completion port |

The three structs answer the same calls:

| Call                          | Work                                                                                       |
| ----------------------------- | ------------------------------------------------------------------------------------------ |
| `Tun::open(name).await`       | Linux: opens `/dev/net/tun` through the eDMA open and attaches it to a new interface (`%d` numbered); macOS: connects a kernel control socket to `com.apple.net.utun_control` (`utun%d` or `utun<number>`); Windows: opens through the eDMA open the device `\\.\Global\{GUID}.tap` of the interface of the TAP-Windows6 driver that Windows names `name`, which the installer makes |
| `tun.name()`                  | the name the kernel gave the interface                                                     |
| `tun.address(address, prefix).await` | gives the interface its IPv4 address and netmask and sets it up; on macOS also the route of its network, one eDMA write of a routing socket; on Windows three `builtins::fs::device_control` works on the device: the layer 3 mode of the address, its network and mask (`TAP_WIN_IOCTL_CONFIG_TUN`), the DHCP answers of the driver that hand Windows that address (`TAP_WIN_IOCTL_CONFIG_DHCP_MASQ`) and the connected media (`TAP_WIN_IOCTL_SET_MEDIA_STATUS`), answering once the row Windows makes for the lease of this open stands preferred and a datagram the device writes from the DHCP server of the driver reaches a socket bound on the address, the witness of one eDMA receive raced every 10 ms with one eDMA sleep and one more write, since Windows drops the packets that reach the address through the first few hundred milliseconds of that row |
| `tun.receive(&mut packet).await` | one eDMA read, complete at its first progress: one packet the kernel routes out, on macOS past its four-byte family head |
| `tun.send(&packet).await`     | one eDMA write: one packet the kernel takes as arrived on the interface, on macOS behind the family head of its version |
| `tun.close().await`           | the eDMA close of the descriptor, which ends the interface and its routes                  |

An interface at rest holds one pending eDMA read, so it spends zero CPU while
no packet comes, and the scheduler of wasm-direct-core runs each packet the
moment it arrives. The interface stands while its descriptor stays open, so a
program that ends leaves zero interfaces behind.

## OS items

| Platform | Item       | Library | Ground                                                                                                   |
| -------- | ---------- | ------- | -------------------------------------------------------------------------------------------------------- |
| Linux    | `ioctl(2)` | libc    | `TUNSETIFF` attaches the descriptor and `SIOCSIFADDR`, `SIOCSIFNETMASK`, `SIOCGIFFLAGS`, `SIOCSIFFLAGS` address the interface; `builtins::fs::device_control` of wasm-direct-core runs on the completion port of Windows alone and answers `Unsupported` on Linux, which the case shows on each run |
| macOS    | `socket(2)` | libSystem | the `PF_SYSTEM` kernel control socket of the interface and the `PF_ROUTE` socket of its route; the sockets of `builtins::socket` stand at a `SocketAddr` or a path |
| macOS    | `connect(2)` | libSystem | the `struct sockaddr_ctl` of `com.apple.net.utun_control`, which makes the interface |
| macOS    | `getsockopt(2)` | libSystem | `UTUN_OPT_IFNAME`, the name of the interface |
| macOS    | `ioctl(2)` | libSystem | `CTLIOCGINFO` turns the control name into its id, `FIONBIO` lets each eDMA read wait in the kqueue kind, `SIOCAIFADDR`, `SIOCGIFFLAGS`, `SIOCSIFFLAGS` address the interface; `builtins::fs::device_control` answers `Unsupported` on macOS, which the case shows on each run |
| Windows  | `ConvertInterfaceAliasToLuid` | iphlpapi | the name of the interface turns into its locally unique identifier; wasm-direct-core names no interface, and the eDMA open of the device under that name answers `NotFound`, which the case shows on each run |
| Windows  | `ConvertInterfaceLuidToGuid` | iphlpapi | that identifier turns into the instance GUID that names the device of the driver |
| Windows  | `GetUnicastIpAddressEntry` | iphlpapi | the state and the creation stamp of the address row on that interface, so `address` answers once the row Windows makes for the lease of this open stands preferred, while a UDP bind answers Ok on the row a former open left (DataPond-VM), which Windows removes 20 to 30 ms after the media connects, a socket bound to it then receiving nothing (DataPond-VM) |

## Why it stands as a crate

A tunnel interface serves every program that carries IP packets in user space:
the VPN owner of the controller, a hole-punched link between two machines, a
user-space router or a packet capture. It needs nothing of the controller, so
it stands beside `wasm-direct-dns` and `wasm-direct-host` as a facility other
crates take as it is.

## The wasm-direct-core parts it carries out

| wasm-direct-core part                                    | Where                                                  |
| -------------------------------------------------------- | ------------------------------------------------------ |
| `builtins::fs::open_file` with `FileOptions::read_write` | the descriptor of `/dev/net/tun`, the device of the TAP-Windows6 interface |
| `builtins::fs::device_control` on the completion port    | the three requests of the TAP-Windows6 interface       |
| `fd::FromRawFd` for `OwnedFd`                            | the kernel control socket and the routing socket of macOS, closed through eDMA |
| `builtins::pipe::read` at its first progress             | each packet out of the interface                       |
| `builtins::pipe::write`                                  | each packet into the interface, the route message of macOS |
| `builtins::socket::bind_udp`                             | the socket the address requests of the interface ride  |
| `fd::OwnedFd::close`                                     | the end of the socket and of the interface             |
| `error::Error::last_os_error`, `error::bail!`            | a request the kernel declines, a name or prefix out of form |
| `RuntimeBuilder::try_default()`, `build_local()`, `block_on` | the mod-local case on the default eDMA runtime     |

## Principles kept

- `#![no_std]` with `alloc`; zero `std` paths, zero locks, zero spin.
- Every byte of every packet moves through an eDMA work of wasm-direct-core.
- The OS items live in `src/os/linux.rs`, `src/os/macos.rs` and
  `src/os/windows.rs`, each file with its ground above them.
- Every value of the kernel interface stands in `src/tun/consts.rs`,
  `src/utun/consts.rs` and `src/tap/consts.rs`.
- `cfg_select!` for the platform and for the request type of ioctl(2) under
  glibc and musl.
- The one dependency is wasm-direct-core.

## Case run

| Stage                                                                  | Answer |
| ---------------------------------------------------------------------- | ------ |
| rustfmt                                                                | clean  |
| clippy `-D warnings`, x86_64-unknown-linux-gnu, every target           | clean  |
| clippy `-D warnings`, x86_64-pc-windows-msvc, `-Zbuild-std=core,alloc` | clean  |
| clippy `-D warnings`, x86_64-apple-darwin, `-Zbuild-std=core,alloc`    | clean  |
| `cargo check --lib` alone, x86_64 Linux and x86_64 macOS               | clean  |
| `tun::cases::packets_both_ways`, x86_64 Linux as root, io_uring eDMA kind | passed |
| `utun::cases::packets_both_ways`, x86_64 macOS 15 as root, kqueue eDMA kind | passed |
| `tap::cases::packets_both_ways`, Windows 11 x86_64 over SSH with an elevated token, windows eDMA kind | passed |
| `tap::cases::packets_both_ways`, Windows 11 x86_64 as a task of the signed-in user with its limited token, windows eDMA kind | passed |
| spin in the normal dependency tree, x86_64 Linux                       | 0      |

`tun::cases::packets_both_ways` opens `pondcase%d` in `198.18.17.0/24`, the
network RFC 2544 keeps for the benchmarks of network devices, sends a UDP
datagram of a local socket to the peer and reads it out of the interface as
one packet, writes a datagram of the peer into the interface and reads it at
a local socket, and reads `NotFound` for the interface after its close.
`utun::cases::packets_both_ways` runs the same packets through `utun%d` with
the route of `198.18.17.0/24`, and the flags request of the interface
answers an error after its close, with the count of utun interfaces and the
routes of the network as they stood before the case.
`tap::cases::packets_both_ways` reads `NotFound` for the eDMA open of the
device under the name of the interface, opens the interface `Data Pond` of
the driver, which the installer makes, gives it `100.64.17.1/24` in the shared address space of RFC 6598, whose packets the inbound rule `DataPond` of the installer admits, binds that
address once Windows takes the lease of the driver and the witness takes its datagram, sends a UDP datagram of a
local socket to the peer and reads it out of the interface as one packet, and
writes the answer of the peer into the interface, which reaches that socket
through the firewall of Windows as the answer of the flow the socket opened.
Under the load of a host build of the Windows cases, `vpn::cases` of the
controller holds its first packets in 2 of 8 runs on an address answered at
its row alone and passes 8 of 8 on the witness; with the host at rest both
pass 16 of 16.
The run with the limited token of the user shows the resident of the MSIX
package, which runs with that token, carrying packets with zero elevation.
Each case also reads the answers of its exceptional inputs: `InvalidInput`
for a Linux name of 16 bytes, for a macOS name beside `utun%d` and for
`utun4294967295`, whose unit runs past the last, for a Windows name with a
NUL byte and for a prefix past the longest of its platform, and `NotFound`
for a Windows name no interface carries. The mods `tun`, `utun` and `tap` and the os mod stand
frozen on these runs, their files without write permission.

## Review

- Each read of the device answers one packet, so the read completes at its
  first progress and a packet never waits for the next one.
- A name of 16 bytes or more answers `InvalidInput` before any work; a prefix
  beyond 32 bits answers `InvalidInput` before the socket opens.
- An attach the kernel declines closes the device before its error answers;
  the socket of the address requests closes on every path.
- Packets of other families that the kernel routes through a new interface,
  such as the IPv6 router solicitations of its link-local address, reach
  `receive` like any other packet; the caller reads the version nibble.
- A utun socket of macOS reads and writes each packet behind four bytes of
  its address family; `receive` drains them and `send` writes them from the
  version nibble, so both structs carry the same packets.
- A macOS name outside `utun%d` and `utun<number>` answers `InvalidInput`
  before any socket opens; a step the kernel declines closes the control
  socket before its error answers, and the routing socket closes on every
  path.
- The interface of TAP-Windows6 admits a process of the user without
  elevation (`AllowNonAdmin` of its driver); the Wintun and WireGuardNT
  devices admit SYSTEM and the administrators alone, so the resident of the
  user takes TAP-Windows6.
- A Windows name with a NUL byte answers `InvalidInput`, since Windows reads
  the name up to its first NUL, and a name no interface carries answers
  `NotFound`, both before any open; a prefix beyond 30 bits answers
  `InvalidInput` before any request, since the DHCP server of the driver
  takes a host address of the network beside the
  interface: the last one, or the one before it when the interface holds the
  last.
- The device answers one IP packet per read in its layer 3 mode, with the
  same bytes as `tun` on Linux; the close of the device disconnects the media,
  and `netsh interface show interface` reads `Disconnected` for it after the
  case, while the interface itself stands for the next open.
- Windows drops the packets that reach a socket bound on a new address
  through the first few hundred milliseconds of its row (Packet Monitor
  names `INET: transport endpoint was not found`, then `Inspection drop`,
  while the row stands preferred and the socket stands bound), so `address`
  answers once a datagram of the witness reaches its socket: one eDMA receive
  stays posted through every round, and each round writes the datagram
  through the device and races that receive with one eDMA sleep of 10 ms
  through `select` of the futures of wasm-direct-core; the witness socket
  closes on every path before its datagram or its error answers.
- The datagram of the witness reaches its socket unasked, so the firewall of
  Windows admits it through an inbound rule of its network: the rule
  `DataPond` of the installer admits `100.64.0.0/10`, the network of the
  VPN and of the Windows case, and an address in a network outside every rule
  answers `TimedOut` after 3,000 writes. A bind of the witness that Windows
  answers with an error, such as `AddrInUse` for a port another socket holds
  on the address, answers that error before any write.
