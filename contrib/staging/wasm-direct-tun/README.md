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

Both structs answer the same calls:

| Call                          | Work                                                                                       |
| ----------------------------- | ------------------------------------------------------------------------------------------ |
| `Tun::open(name).await`       | Linux: opens `/dev/net/tun` through the eDMA open and attaches it to a new interface (`%d` numbered); macOS: connects a kernel control socket to `com.apple.net.utun_control` (`utun%d` or `utun<number>`) |
| `tun.name()`                  | the name the kernel gave the interface                                                     |
| `tun.address(address, prefix).await` | gives the interface its IPv4 address and netmask and sets it up; on macOS also the route of its network, one eDMA write of a routing socket |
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

## Why it stands as a crate

A tunnel interface serves every program that carries IP packets in user space:
the VPN owner of the controller, a hole-punched link between two machines, a
user-space router or a packet capture. It needs nothing of the controller, so
it stands beside `wasm-direct-dns` and `wasm-direct-host` as a facility other
crates take as it is.

## The wasm-direct-core parts it carries out

| wasm-direct-core part                                    | Where                                                  |
| -------------------------------------------------------- | ------------------------------------------------------ |
| `builtins::fs::open_file` with `FileOptions::read_write` | the descriptor of `/dev/net/tun`                       |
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
- The OS items live in `src/os/linux.rs` and `src/os/macos.rs`, each file
  with its ground above them.
- Every value of the kernel interface stands in `src/tun/consts.rs` and
  `src/utun/consts.rs`.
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
- The Windows interface follows as its own mod.
