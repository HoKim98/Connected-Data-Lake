# wasm-direct-dns

The IPv4 addresses of a domain name, asked of the recursive name servers of
the machine over wasm-direct-core eDMA.

This crate is a pull request to the user and to the industries that
wasm-direct-core serves. Every client of wasm-direct-core and
wasm-direct-http opens its connection to a `SocketAddr`, and every service it
reaches carries a name: a release origin, a relay, a link service. This crate
turns the name into the addresses, written in the form and the style of
wasm-direct-core, and asks for review toward wasm-direct-core on that ground.

## What it does

Each mod exposes one struct:

| Mod     | Struct  | Role                                                                          |
| ------- | ------- | ----------------------------------------------------------------------------- |
| `query` | `Query` | One question of the domain name system for the IPv4 addresses of a name, and the reading of its reply |
| `resolver` | `Resolver` | The recursive name servers of the machine, asked in their order for the IPv4 addresses of a name |

`Query::new(id, name)` writes the message of RFC 1035 that asks a recursive
name server for the records of type `A` and class `IN` of `name`, under the
identifier `id` and with recursion desired, one UDP datagram that `message()`
answers. `answers(reply)` reads the IPv4 addresses of the reply in the order
of its records, past the canonical names a recursive server answers on the
way, and owner names in labels or through pointers.

`Resolver::open()` reads the IPv4 name servers of the machine: the
`nameserver` lines of `/etc/resolv.conf` through one eDMA read of the whole
file on Linux and macOS, the DNS server list of `GetNetworkParams` on
Windows, and the hosts file of the machine (`/etc/hosts` on Linux and macOS,
`C:\Windows\System32\drivers\etc\hosts` on Windows) through one eDMA read of
the whole file. `resolve(name)` answers the IPv4 addresses of the lines of
the hosts file that name `name`, in their order and in any case of letters;
for a name of no such line it asks the servers in their order and answers
the addresses of the first reply that holds any: for each server two random
bytes of the
runtime name the question, one eDMA UDP socket connects to the server, the
question leaves in one send, and one receive of the reply races the sleep of
wasm-direct-core for five seconds.

The os mod holds the one external item of Windows the resolver must use,
`GetNetworkParams` of the IP Helper, with its ground above it: Windows keeps
its DNS servers in the IP Helper and in one registry value per interface, no
file holds them, wasm-direct-core offers no network parameter or registry
work, and a start of `ipconfig /all` through the process builtins takes
37.9 ms in DataPond-VM against 16.5 ms for an in-process IP Helper read of
every interface there.

## Why it stands as a crate

Name resolution serves every program that connects anywhere, apart from the
layout of any one crate: the controller reaches `go.mobilex.kr`,
`relay.mobilex.kr` and `get.mobilex.kr` through it, and every client of
wasm-direct-http reaches a named host the same way. wasm-direct-core and
wasm-direct-http connect to addresses alone (`builtins::socket::connect_tcp`,
`connect_udp`, `HttpClient::connect`) and hold no resolver, so the work
stands as its own unit beside them.

## The wasm-direct-core parts it carries out

| wasm-direct-core part                                        | Use                                                 |
| ------------------------------------------------------------ | --------------------------------------------------- |
| `error::{bail, error}` and `result::Result`                  | every fault of a name or a reply with its kind      |
| the IPv4 sockets of `net` (`SocketAddr` holds `V4`)          | the reason the question asks type `A`               |
| `fs::read` and `path::PathBuf`                               | `/etc/resolv.conf` on Linux and macOS and the hosts file of every OS, one eDMA read each |
| `builtins::clock::fill_random`                               | the identifier of each question                     |
| `builtins::socket::{connect_udp, send_exact, recv}` and `fd::OwnedFd::close` | one UDP exchange per server          |
| `builtins::time::sleep` and the `futures` re-export (`select`) | the wait of five seconds for each reply           |
| the abort of an eDMA work whose future drops (`edma/result.rs:196-207`) | the receive or the sleep that loses the race leaves zero works |
| `RuntimeBuilder::try_default` and `build_local`              | the cases on the shipped eDMA runtime of each platform |

## Principles kept

- `#![no_std]` with `alloc`; zero `std` paths, zero locks, zero atomics.
- One dependency, `wasm-direct-core`, with its features `alloc`,
  `builtins-clock`, `builtins-fs`, `builtins-socket` and `builtins-time`;
  the cases add `foreign-lang-items` and `runtime` with the eDMA
  backend each target ships (`edma-io-uring` on Linux, `edma-windows` on
  Windows), since the case binary links `std` beneath its harness; the macOS
  cases run on the async Darwin eDMA kind of wasm-direct-core.
- Every literal stands in the `consts.rs` of its mod, each named after its
  place in RFC 1035, resolv.conf(5) or winerror.h, and `ONE` in the form of
  the consts of wasm-direct-core.
- The one external item of the operating system, `GetNetworkParams` on
  Windows, stands in `src/os/windows.rs` with its ground and its measured
  numbers; the os mod holds no logic.
- `query` and `resolver` hold no task, timer or poll; a resolve spends its
  works on its exchange alone and leaves zero works after its answer, so the
  crate spends zero CPU at rest.
- Each mod stands frozen after its review: its files and its directory carry
  zero write bits.

## Case run

| Stage                                                          | Answer   |
| -------------------------------------------------------------- | -------- |
| `rustfmt --edition 2024 --check`                               | 0        |
| `cargo clippy` x86_64 Linux, every target, `-D warnings`       | 0        |
| the `query` cases, x86_64 Linux                                | 2 passed |
| the `query` cases, x86_64 Windows 11 VM and macOS 15 VM        | 2 passed, 2 passed on edma-kqueue |
| the lib cases with `resolver`, x86_64 Linux io_uring           | 4 passed in 10.02 s (the silent server answers `TimedOut` after 5 s, the next server answers) |
| the lib cases with `resolver`, x86_64 Windows 11 VM edma-windows | 4 passed in 10.04 s |
| the lib cases with `resolver`, x86_64 macOS 15 VM              | 4 passed in 15.00 s on edma-kqueue |
| the lib cases at the freeze of `resolver`, x86_64 Linux io_uring and Windows 11 VM edma-windows | 4 passed in 10.01 s, 4 passed in 10.03 s |
| `cargo clippy --lib` x86_64 Windows and macOS, `-D warnings`   | 0, 0     |
| `cargo tree -e normal`, Linux, Windows and macOS: `spin`       | 0, 0, 0  |

## Review

- `query`: the message holds the header of twelve bytes (the identifier, the
  flags of a standard query with recursion desired, one question and zero
  other records), the labels of the name and the type and class of a host
  address. A trailing dot names the same name. An empty name, an empty
  label, a label beyond 63 bytes and a name beyond 255 bytes on the wire
  answer `InvalidInput` before any byte leaves; a name of exactly 255 bytes
  on the wire stands. A label holds its bytes as written, so a name of
  ASCII letters, digits and hyphens takes its form of RFC 1035 and an
  internationalized name takes its ASCII form from its caller. A reply
  answers only its own question: a reply shorter than its header and
  question, of another identifier, without the response bit, of another
  question count or of another question answers `InvalidData`; the echo of
  the question compares without ASCII case, since a server answers the case
  it reads. Response code 3 answers `NotFound`, every other code but 0
  `InvalidData`. Each record skips its owner name, labels up to the root or
  a pointer of two bytes, reads its fixed part and its data within the
  reply, and keeps the data of a record of type `A` and class `IN` with four
  bytes of data; a canonical name, an IPv6 record and every other record
  stay out, and a record past the end of the reply answers `InvalidData`. A
  reply with zero addresses answers `NotFound`. Every read stands within the
  reply through `get`, so a reply of any bytes answers its kind without a
  panic, and the walk ends after the answer count, at most 65,535 records.
  A truncated reply answers the addresses it holds. The precedents are
  wasm-direct-core `math/weights.rs:80-82` and `:96` (bytes of a slice read
  through `try_into` and `from_le_bytes` into a value), the network byte
  order of the port in `edma/windows/socket.rs:431` (`to_be`), the named
  places of `consts.rs:568-570` (`ZERO`, `ONE`) and `error.rs:934-950`
  (`bail`).
- `resolver` (open): `open` reads the servers once, and `resolve` asks them
  in their order; a reply that holds addresses ends the walk, and every
  other outcome moves to the next server, so a server that answers the name
  absent leaves the next one to answer it too, and the last fault stands;
  the servers split at their last one, so a resolve raises only the faults
  of the servers it asks and a reply writes zero lines to the log (an
  absent list takes the wordless `ErrorKind::NotFound` through the const
  `From` of wasm-direct-core, `error.rs:542-547`).
  Linux and macOS: an absent `/etc/resolv.conf` answers `NotFound` from the
  read; a line takes its first two words, so comments, `search`, `options`,
  a trailing comment, a carriage return and an IPv6 or scoped server stay
  out, and a line out of UTF-8 reads empty; zero IPv4 servers answer
  `NotFound`. Every OS: an absent hosts file holds no line, and any other
  fault of its read answers that fault; a line of the hosts file takes the
  bytes ahead of its first `#`, its first word as an IPv4 address and the
  rest as its names, so a comment, an IPv6 line, a carriage return and a
  line out of UTF-8 answer nothing, and a name that a line holds answers
  every address of those lines with zero name servers asked.
  Windows: the first call of `GetNetworkParams` names the length,
  the buffer of words keeps the pointers of the list aligned, the list ends
  at its null pointer, and an empty entry stays out. Each exchange connects
  one UDP socket, so the kernel takes datagrams of that server alone, the
  identifier of two random bytes and the echo of the question in `Query`
  answer one question alone, the receive reads one datagram of at most 512
  bytes, and the socket closes before the reply is read; a closed port of a
  server answers its fault and the next server answers. The receive and the
  sleep race through `select` of the `futures` re-export (`lib.rs:77`), and
  the future that loses drops, which aborts its eDMA work
  (`edma/result.rs:196-207`), so a resolve leaves zero works. Precedents:
  `fs.rs:833-839` (`read`), `builtins/socket.rs:103-113` (`connect_udp`),
  `builtins/clock.rs:9-17` (`fill_random`), `builtins/time.rs:8-12`
  (`sleep`), `builtins/socket.rs:155` (`to_usize_or_max`) and the os mod of
  wasm-direct-capacity. On macOS the mod runs on the async Darwin eDMA kind
  of wasm-direct-core.
