# wasm-direct-dbus

Messages of the D-Bus wire protocol and a connection to a message bus over a
unix socket of wasm-direct-core eDMA.

This crate is a pull request to the user and to the industries that
wasm-direct-core serves. Every desktop of Linux and every system service
there speaks D-Bus: the tray of a panel, notifications, the session manager,
NetworkManager, systemd and logind. A program on wasm-direct-core reaches
them with this crate through the eDMA socket works it already holds, with no
library of the desktop linked, no thread of its own and zero CPU while the
bus has nothing for it. It is written in the form and the style of
wasm-direct-core and asks for review toward wasm-direct-core on that ground.

## What it does

Each mod exposes one struct:

| Mod       | Struct    | Role                                                                                 |
| --------- | --------- | ------------------------------------------------------------------------------------ |
| `message` | `Message` | One message of the wire protocol in either byte order, written and read              |
| `bus`     | `Bus`     | One connection to a message bus over a unix socket, authenticated and named by the bus |

`Message::call(destination, path, interface, member, signature)` starts a
method call, `reply(signature)` and `error(name)` answer a call to the
sender of that call, and the body takes its values through one method per
type code: `byte`, `boolean`, `int32`, `uint32`, `string` (strings and
object paths), `signature` (signatures and the head of a variant),
`structure` (structures and dictionary entries) and `array`, whose closure
writes the elements while the method writes the length. `read_int32` and
`read_string` read the body from its start in order. `bytes(serial)` writes
the header fields and the body under a serial, and `parse(bytes)` reads the
first message of a buffer with the count of its bytes, `None` while the
buffer holds less than one message. A message holds one byte order, the
one its first byte names: `parse` reads a message in either order, and
each word written into it, its header under `bytes` included, takes that
same order, little-endian for each message `call`, `reply` and `error`
make.

`Bus::open(address)` takes the address of `DBUS_SESSION_BUS_ADDRESS`
(addresses apart by `;`, each `unix:path=<socket>` with its value escaped
by `%`), connects through `builtins::socket::connect_unix` to the first
one that answers, authenticates with the mechanism `EXTERNAL` and no initial response, so the
bus reads the credentials of the socket itself and the program needs no
user identifier, and takes its unique name through `Hello`. `send` sends a
message under the next serial of the connection, `call` sends a method call
and answers its reply while each other message read on the way waits for
`next` in its order, and `next` answers the next method call, signal or
reply the bus hands the connection. Each read is one eDMA read of the socket
on first progress, so a connection at rest spends zero CPU. The task that
holds a `Bus` owns it, and its methods take it mutably: zero locks.

## Why it stands as a crate

The wire protocol and the connection serve every program that speaks to a
desktop or a system service of Linux, apart from the purpose of any one of
them: the tray of the controller of Data Pond is its first user, and the
notifications, the session and the network services of a desktop take the
same two structs.

## Parts of wasm-direct-core it carries out

- `builtins::socket::connect_unix`, `send_exact` and `recv` on first
  progress for the connection, the eDMA socket works of every kind.
- `fd::OwnedFd` and its eDMA close.
- `path::PathBuf` for the path of the socket.
- `error::bail` and `result::Result` for every fault, each with its
  `ErrorKind`: `Unsupported` for an address with no `unix:path=` (the
  abstract namespace of Linux names a socket by a leading NUL byte, which a
  `PathBuf` of wasm-direct-core never holds, and the transports over TCP
  carry no credentials of a socket for `EXTERNAL`), the fault of the last
  socket when no address connects, `PermissionDenied` for a bus that turns
  the authentication down, `ConnectionReset` for a bus that ends the
  connection and `InvalidData` for an escape or a message out of form.

## Principles kept

- `#![no_std]` with `alloc`, zero `std` paths, zero locks, spin or atomics.
- One dependency, `wasm-direct-core`, through `{ workspace = true }`.
- The eDMA default runtime as wasm-direct-core ships it, for the cases too.
- One struct per mod, every literal in the `consts.rs` of its mod.
- Zero extern blocks: the protocol rides the socket works of
  wasm-direct-core alone.

## Cases and review

`message::cases::messages_read_back` writes a call with a dictionary of
variants and reads it back with every header field, reads the serial of its
call from a reply and an error, reads every cut of the message as `None`,
reads the same call written in big-endian order back with its body, and
answers `InvalidData` for a byte order other than `l` and `B` and for a
length past the 128 MiB of the specification.
`bus::cases::calls_reach_the_bus_and_its_peers` runs on the session bus of
Linux: an address over TCP or in the abstract namespace answers
`Unsupported`, an absent socket `NotFound` and a cut, signed or non-UTF-8
escape `InvalidData`, a list of an absent socket, an abstract address and
the escaped path of the session bus reaches that bus, a connection takes
its unique name, the bus answers its identifier of 32 hex digits and
`org.freedesktop.DBus.Error.UnknownMethod` for an absent method, and a call
of one connection reaches another, which answers it.

| Run                                                              | Result         |
| ---------------------------------------------------------------- | -------------- |
| cases of the crate on x86_64 Linux, eDMA io_uring, session bus   | 2 of 2 pass    |
| `cargo clippy` x86_64 Linux, every target, `-D warnings`         | 0              |
| `cargo clippy --lib` x86_64 macOS, `-D warnings`                 | 0              |
| `cargo tree -e normal`, x86_64 Linux: `spin`                     | 0              |
| `std::`, locks, atomics, extern blocks in `src`                  | 0              |
