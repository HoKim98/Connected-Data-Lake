# wasm-direct-tls

The TLS and WebSocket connections of Connected Data Lake, built on
wasm-direct-core eDMA.

This crate is a pull request to the user and to the industries that
wasm-direct-core serves. It offers the connections a guest or a host crate
holds with its peers, written in the form and the style of wasm-direct-core,
and it asks for review toward wasm-direct-core on that ground.

## What it does

Each mod exposes one struct:

| Mod         | Struct   | Role                                                                                                                                                 |
| ----------- | -------- | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| `certificate` | `Certificate` | The X.509 certificates (RFC 5280) of a TLS server and of its certificate authority: the keys ring checks (RSA of 2048 to 8192 bits, ECDSA on P-256 and P-384, Ed25519) under any signature algorithm, the signature kinds ring checks for each issuer key, issuer and subject names, DNS names, the certificate authority flag |
| `client`    | `Client`; its child mods `receiver` and `sender` expose `Receiver` and `Sender` | The client side of a TLS 1.3 connection (RFC 8446) over one eDMA TCP connection: the handshake against a certificate authority, then application data both ways and the closing alert, whole or split into a receiving half, which keeps the descriptor, and a sending half |
| `der`       | `Der`    | The elements of a DER encoding (ITU-T X.690) in their order, such as the fields of a certificate: each element of a named tag, whole or by its contents |
| `hello`     | `Hello`  | The ClientHello and the ServerHello of a TLS 1.3 connection (RFC 8446 clauses 4.1.2 and 4.1.3) with one x25519 key share: the handshake stage of the key schedule they agree on |
| `pem`       | `Pem`    | The DER blocks of a PEM text (RFC 7468) in text order, such as the certificates of a certificate authority bundle                                   |
| `record`    | `Record` | The record protection of one direction of a TLS 1.3 connection (RFC 8446 clauses 5.2 and 5.3) under AES_128_GCM: sealing and opening with the sequence number |
| `response`  | `Response` | The response of one HTTP/1.1 request (RFC 9112) over a TLS 1.3 connection of `Client`, framed both ways by the wire framing of wasm-direct-http |
| `schedule`  | `Schedule` | The TLS 1.3 key schedule (RFC 8446 clause 7.1) of TLS_AES_128_GCM_SHA256: the handshake and master stages, their traffic secrets, keys, IVs and Finished keys |
| `trust`     | `Trust`  | The certificate authorities the machine trusts for TLS servers: the first certificate authority bundle present on Linux and macOS, the `ROOT` system store on Windows, each certificate of them that `Certificate` reads |
| `websocket` | `Client`; its child mod `message` exposes `Message` | The WebSocket (RFC 6455) messages of a connection an HTTP server accepted and upgraded: text and binary messages up to a limit, each a `Message` with its payload `bytes` and its kind `text`, pongs, the closing frame |
| `wss`       | `Wss`; its child mods `receiver` and `sender` expose `Receiver` and `Sender` | The client side of a WebSocket (RFC 6455) connection over a TLS 1.3 connection of `Client`: the opening handshake, messages up to a limit, masked binary messages, pongs, the closing frame, whole or split into a receiving half, which hands each ping to its caller, and a sending half |

`Certificate::decode(der)` borrows a DER certificate whose key ring
checks; a key of another kind answers `InvalidData` with zero log lines.
`issued_by(issuer)` answers success when the certificate authority `issuer`
signed it under a signature kind ring checks for the key of `issuer`
(PKCS #1 v1.5 RSA with SHA-256, SHA-384 or SHA-512, ECDSA with SHA-256 or
SHA-384, Ed25519); another issuer answers `InvalidData` with zero log lines,
so a search through a trust store stays quiet. `named(host)` answers whether `host` stands among its DNS names, and
`signed(message, signature)` answers success for an RSA-PSS SHA-256 signature
under its key, the `rsa_pss_rsae_sha256` scheme of the TLS 1.3 handshake.
`Der::new(bytes)` borrows an encoding. `read(tag)` answers the contents of the
next element of that tag, `read_element(tag)` answers the whole element with
its tag and its count, `read_optional(tag)` reads the next element only when
it holds that tag, and `Deref<Target = [u8]>` reads the bytes left.
`Client::connect(address, host, authorities).await` opens a TCP connection
through eDMA and completes the TLS 1.3 handshake on `Hello`, `Schedule`,
`Record` and `Certificate`: the server chain names `host` and leads up to one
of the DER certificates `authorities`, the handshake signature of the server
covers the transcript, its Finished matches, and a CertificateRequest takes
an empty Certificate. `send(bytes)` seals application data records of up to
2^14 bytes, `recv()` answers the contents of the next application data record
and zero contents after the closing alert of the server, and `close()` sends
the closing alert of the client and closes the descriptor.
`Hello::new(host).await` fills the ClientHello random through eDMA and
answers the ClientHello toward `host`: TLS 1.3, TLS_AES_128_GCM_SHA256, the
signature schemes rsa_pss_rsae_sha256 and rsa_pkcs1_sha256, the server name
and one x25519 key share. `Deref<Target = [u8]>` reads its handshake message
for the record and for the transcript, and `accept(server_hello)` answers the
handshake stage of the `Schedule` that both key shares agree on.
`Pem::decode(text)` answers the decoded base64 lines between each BEGIN line
and its END line, and `Deref<Target = [Vec<u8>]>` reads the blocks.
`Record::new(secret)` takes the key and the IV of a traffic secret,
`seal(kind, contents)` answers one protected record with its header, and
`open(record)` answers the content type and the contents of a received
record, opened in place.
`Response::fetch(address, authorities, request).await` frames the
wasm-direct-http `wire::HttpRequest` `request` through `wire::encode`, opens a
`Client` toward `address` under the host of `request` against the DER
certificates `authorities`, sends the request as application data, takes the
application data into a wasm-direct-http `wire::ResponseDecoder` up to a whole
response or the closing alert of the server, and closes the connection.
`Response::fetch_into(address, authorities, request, decoder).await` does the
same into the `decoder` of its caller, so a caller names the body capacity
through `wire::ResponseDecoder::with_body_capacity`, as the update owner of the
controller does for a release past the 16 MiB of `ResponseDecoder::new`; a
body past that capacity answers invalid data.
`Deref<Target = wire::HttpResponse>` reads the status, the headers under
lowercase names and the body without its transfer framing.
`Schedule::new(shared)` opens the handshake stage of a key exchange that
shared `shared`, `next()` answers the master stage, `traffic(label,
transcript)` answers the traffic secret of a label over the SHA-256 of a transcript, and
`Schedule::expand(secret, label)` answers the key, the IV or the Finished key
of a traffic secret.
`Trust::open().await` reads the certificate authorities of the machine: on
Linux the first bundle present among those of Ubuntu and Arch Linux
(`/etc/ssl/certs/ca-certificates.crt`), of Fedora
(`/etc/pki/tls/certs/ca-bundle.crt`) and of openSUSE
(`/etc/ssl/ca-bundle.pem`), on macOS `/etc/ssl/cert.pem`, each read whole
through one eDMA read and decoded through `Pem`; on Windows the `ROOT`
system store through one enumeration of crypt32. It keeps the certificates
that `Certificate` reads, writes one tracing line with the kept and the
skipped counts, and `Deref<Target = [Vec<u8>]>` reads them as the
`authorities` of `Client::connect`, `Response::fetch` and `Wss::connect`.
`Client::accepted(fd)` takes the descriptor of an upgraded connection.
`recv_limit(limit)` answers the next text or binary message of at most `limit`
payload bytes, answers each ping with its pong on the way, and answers zero
messages once the client sends its closing frame. `send(text, bytes)` sends one
final unmasked frame, `split` answers the receiving and the sending half, and
`close` sends the closing frame of the server.
`Wss::connect(address, authorities, host, path, headers).await` opens a
`Client` toward `address` under `host` against the DER certificates
`authorities`, sends the opening handshake of `path` with the header lines
`headers` and a nonce of 16 random bytes drawn through eDMA, and answers once
the server switches the connection with a 101 answer. `recv_limit(limit)`
answers the payload of the next text or binary message of at most `limit`
bytes, answers each ping with its pong on the way, and answers zero messages
once the server sends its closing frame. `send(bytes)` sends one final masked
binary frame under four random masking bytes, and `close()` answers the closing
frame of the server with the closing frame of the client and the closing alert
of `Client`. `split()` answers the
receiving half, whose `recv_limit(limit, pong)` hands the payload of each ping
to `pong`, and the sending half, whose `pong(bytes)` answers it, whose `end()`
sends the closing frame of the client and whose `close()` sends its closing
alert once the closing frame of the server arrived (RFC 6455 clause 7.1.1), so one task
receives while another sends; `Client::split()` answers the same halves of a
TLS connection, and the receiving half closes the descriptor after the
sending half sends its closing alert.

## Why it stands as a crate

The connections of a node to its peers serve many crates at once: the frozen
`crates/wasm-direct-kv` carries every browser batch of its links over
`websocket::Client`, and the HTTPS requests of `crates/wasm-direct-shard`,
`contrib/polylogy-probe`, `contrib/modec` and `services/db/sql` reach the
Kubernetes API and their other peers over the TLS mods that follow. One crate
gives all of them one form.

## The wasm-direct-core parts it carries out

| wasm-direct-core part                                          | Where                                                                               |
| -------------------------------------------------------------- | ----------------------------------------------------------------------------------- |
| `builtins::socket::recv_buf_exact`: one eDMA read of a count    | each frame head, extended length, masking key and payload of `Client::recv_limit`    |
| `builtins::socket::send_exact`: one eDMA write of a buffer      | each frame of `Client::send`, the pong of a ping, the closing frame of `Client::close` |
| `primitive::{Primitive, U64Primitive}`                          | every length conversion                                                             |
| `RuntimeBuilder::try_default`, `build_local`, `block_on`        | the cases, on the eDMA default runtime as it ships                                  |
| `builtins::socket::{bind_tcp, listen, connect_tcp, accept}`     | the loopback connections of the cases                                               |
| `error::bail`, `result::Result`: one error kind per answer      | every answer of `Der::read`, `read_element`, `read_optional` and `Pem::decode`       |
| `digest::{SHA256, digest}`: the ring SHA-256 wasm-direct-core re-exports | the SHA-256 of the empty string under each derived secret of `Schedule` |
| `primitive::Primitive::{try_to_u8, try_to_u16}`                 | the lengths of each HkdfLabel of `Schedule`                                          |
| `builtins::clock::fill_random`: random bytes through eDMA       | the 32-byte random of each ClientHello of `Hello::new`                               |
| `builtins::socket::connect_tcp` and `fd::OwnedFd`: one eDMA connect, one owned descriptor | the TCP connection of `Client::connect`, closed by `OwnedFd::close` or its drop |
| `digest::Context`: the running SHA-256 wasm-direct-core re-exports | the transcript of each handshake of `Client::connect`                                |
| `error::Error`: one `ErrorKind` per answer, foreign errors turned into it at the `?` | every answer of `Response::fetch`, the wasm-direct-http framing answers among them |
| `fs::read` and `path::PathBuf::try_new`: one eDMA read of a whole file under a core path | the certificate authority bundle of `Trust::open` on Linux and macOS, `NotFound` passing to the next bundle |

`Der` and `Certificate` take the form of the `Weights` of wasm-direct-core
(`math/weights.rs:228-259`): a `Copy` struct over borrowed bytes with a
constructor and its readers, zero allocation. The signature checks of `Certificate`
come from `ring::signature`, the ring that the `ring` feature of
wasm-direct-core carries for its `digest` (`lib.rs:153-162`); wasm-direct-core
re-exports `ring::digest` alone, so this crate names ring itself.

Each message of the server's own in `websocket` leaves as
`WebSocketFrame::new(opcode, payload).send(fd)` of wasm-direct-http
(`src/server.rs:627-641`, `src/server.rs:667-731`): the frame writes its head
in front of the payload inside its own buffer and leaves through one eDMA
`send_exact`, the same path the pong of a received ping takes there. `Pem`
decodes each block and `Wss` encodes its nonce through the `base64` crate that
wasm-direct-http re-exports (`src/lib.rs:60`), in the
`general_purpose::STANDARD` form that wasm-direct-http itself writes the
`Sec-WebSocket-Accept` value with (`src/server.rs:18`, `src/server.rs:379-381`).
The masked frames of the client side in `wss` travel inside TLS records, so
they keep the sender of `wss`; `WebSocketFrame::send` writes an unmasked frame
straight to a descriptor.

The HTTP/1.1 framing of `Response` comes from wasm-direct-http as it stands:
`wire::encode` writes the request head and body for a caller-owned byte
stream, and `wire::ResponseDecoder` reads the response head, the length,
chunked and close-delimited bodies and the interim 1xx responses
(`src/wire.rs:19-271` of wasm-direct-http). `Response` carries those bytes
over the records of `Client` and holds zero HTTP framing of its own.

The opening handshake of `Wss` and its client frames stand in this crate with
their ground: the wire framing of wasm-direct-http writes `Connection: close`
into every request and reserves the `Connection` header (`src/wire.rs:48-66`),
which a WebSocket opening handshake names as `Upgrade`, and its
`ResponseDecoder` answers `Unsupported` for a 101 answer
(`src/wire.rs:166-168`); the WebSocket of wasm-direct-http serves the server
side of a connection it accepted (`src/server.rs:350-391`), and its
`HttpClient` writes to a plain TCP descriptor (`src/client.rs:45-53`).

The x25519 key of `Hello` comes from `ring::agreement`, whose
`EphemeralPrivateKey::generate` takes a ring `SecureRandom`; ring seals that
trait (`3rd/ring` `src/rand.rs:23,62`) to its `SystemRandom`, which draws
through the getrandom crate. On polyasm guests the workspace sets
`getrandom_backend="custom"` (`.cargo/config.toml:19-20`), and the
`__getrandom_v03_custom` entry wasm-direct-core defines
(`builtins/clock.rs:47-55`) answers it; the 32-byte random of the ClientHello
comes from `builtins::clock::fill_random` directly.

## Principles kept

- Idle CPU near zero: every receive awaits an eDMA socket read, and the
  scheduler gives the waiting work zero CPU while zero frames arrive.
- `#![no_std]` with `alloc` and `core` alone; zero locks, atomics and statics.
- Dependencies: `wasm-direct-core` with the features `alloc`,
  `builtins-clock`, `builtins-socket` and `ring`, and `ring` with `alloc`, the workspace path `3rd/ring`
  that wasm-direct-core itself names, and `wasm-direct-http` with its default
  features for the wire framing of HTTP/1.1. wasm-direct-http adds the
  wasm-direct-core features `builtins-fs`, `bytes` and `regex` and the crates
  `base64`, `bytes`, `futures-async-stream`, `httparse` and `regex`; the
  alloc-only `Pool` of `regex-automata` holds a spin-lock `Mutex`
  (`3rd/regex/regex-automata/src/util/pool.rs:1020-1069`), and `Response`
  calls zero regex items. The Kubernetes API and the relay,
  get, go and console ends present RSA 2048 chains under
  sha256WithRSAEncryption and sign their TLS 1.3 handshakes in RSA-PSS
  SHA-256, and ring holds those RSA operations. ring caches its CPU feature
  bits once in an atomic word, with zero locks and zero spins. The cases add `foreign-lang-items`, `runtime` and the eDMA
  kind of the target: `edma-io-uring` on Linux, `edma-windows` on Windows,
  and on macOS the async Darwin eDMA kind of wasm-direct-core; `Trust` adds `builtins-fs` on unix for its
  bundle. `cargo tree -e normal` lists zero `spin` on Linux, on Windows and
  on macOS.
- The os mod: `src/os/windows.rs` defines the three crypt32 calls of `Trust`
  and `CERT_CONTEXT` with their ground above them: Windows keeps its roots in
  the registry hive the kernel holds, zero bundle files stand on the machine,
  wasm-direct-core offers no registry or certificate store work, and a start
  of `certutil` costs 63.2 ms over an empty start through the same channel
  (85.2 ms timed inside PowerShell, `powershell` 779 ms) against a whole
  in-process read of the store within the 10 ms of the two reads of the
  Windows case. Zero extern items stand outside `src/os`.
- Each mod exposes one struct; every literal stands in the `consts.rs` of its
  mod; every implementation carries its 교시 comment with the order text.
- The style of wasm-direct-core: one use block in the order alloc, core,
  external crates, crate, super, self; rustfmt with the repository
  configuration; clippy with `-D warnings`.

## Case run

| Stage                                                     | Result   |
| --------------------------------------------------------- | -------- |
| `rustfmt --edition 2024 --check`                           | 0        |
| `cargo clippy -p wasm-direct-tls -- -D warnings`, Linux    | 0        |
| the lib cases of `wasm-direct-tls`, Linux io_uring        | 10 passed |
| `cargo clippy -p wasm-direct-tls -- -D warnings`, Windows  | 0        |
| `cargo tree -p wasm-direct-tls -e normal`, `spin` lines    | 0 and 0  |
| `cargo clippy -p wasm-direct-tls --all-targets -- -D warnings`, Linux, with `trust` | 0 |
| the lib cases of `wasm-direct-tls`, Linux io_uring, with `trust` | 11 passed |
| `cargo clippy -p wasm-direct-tls --lib -- -D warnings`, Windows and macOS, with `trust` | 0 and 0 |
| `cargo tree -p wasm-direct-tls -e normal`, `spin` lines, Linux, Windows, macOS | 0, 0 and 0 |
| `trust::cases`, Windows 11 VM DataPond-VM, edma-windows  | 1 passed in 0.01 s |
| `trust::cases`, macOS 15 VM                              | passed, 13 lib cases on edma-kqueue |
| the lib cases of `wasm-direct-tls`, Linux io_uring, with the halves of `client` and `wss` | 12 passed |
| `cargo clippy -p wasm-direct-tls -- -D warnings`, Linux all targets, Windows and macOS lib, with the halves | 0, 0 and 0 |
| `rustfmt --edition 2024 --check`, with the key kinds of `certificate` | 0 |
| `cargo clippy -p wasm-direct-tls -- -D warnings`, Linux all targets, Windows and macOS lib, with the key kinds | 0, 0 and 0 |
| the lib cases of `wasm-direct-tls`, Linux io_uring, with the key kinds | 13 passed |
| `certificate::` and `trust::` cases, Windows 11 VM DataPond-VM, edma-windows, with the key kinds | 3 passed in 0.01 s |
| `certificate::` and `trust::` cases, macOS 15 VM, with the key kinds | passed, 13 lib cases on edma-kqueue |
| `cargo tree -p wasm-direct-tls -e normal`, `spin` lines, Linux, Windows, macOS, with the key kinds | 0, 0 and 0 |
| the release controller of every subsystem on node 1: sign-in, `GET /v1/workspace` through the relay, stop | 200 in 0.8 ms, 200 in 18.2 ms, zero `another issuer` and zero `foreign kind` lines (318 before) |
| `cargo tree -p wasm-direct-tls -e normal`, `spin` lines, Linux, Windows, macOS, with the halves | 0, 0 and 0 |
| `client::` and `wss::` cases, Windows 11 VM DataPond-VM, edma-windows | 3 passed in 0.01 s |
| `client::` and `wss::` cases, macOS 15 VM | passed, 13 lib cases on edma-kqueue |
| the lib cases of `wasm-direct-tls`, Linux io_uring, with the closing frame apart from the closing alert (`Sender::end`, `Sender::close`) | 13 passed |
| `cargo clippy -p wasm-direct-tls -- -D warnings`, Linux all targets, Windows and macOS lib, with the closing frame apart | 0, 0 and 0 |
| `client::` and `wss::` cases, Windows 11 VM DataPond-VM, edma-windows, with the closing frame apart | 3 passed in 0.01 s |
| `client::` and `wss::` cases, macOS 15 VM, with the closing frame apart | passed, 13 lib cases on edma-kqueue |
| `rustfmt --edition 2024 --check`, with `pem`, `websocket` and `wss` on the `base64` and the `WebSocketFrame` of wasm-direct-http | 0 |
| `cargo clippy -p wasm-direct-tls -- -D warnings`, Linux all targets, Windows and macOS lib, on the items of wasm-direct-http | 0, 0 and 0 |
| the lib cases of `wasm-direct-tls`, Linux io_uring, on the items of wasm-direct-http | 13 passed |
| `pem::`, `websocket::` and `wss::` cases, Windows 11 VM DataPond-VM, edma-windows, on the items of wasm-direct-http | 4 passed in 0.02 s |
| `cargo tree -p wasm-direct-tls -e normal`, `spin` lines, Linux, Windows, macOS, on the items of wasm-direct-http | 0, 0 and 0 |
| `trust::` cases at the freeze of `trust`, x86_64 Linux io_uring and Windows 11 VM DataPond-VM, edma-windows | 1 passed in 0.05 s, 1 passed in 0.01 s |
| the lib cases of `wasm-direct-tls` on the case ports 17_301-17_305 with the server of `response` ending at its own closing alert: Linux io_uring, Windows 11 VM DataPond-VM edma-windows, macOS 15 VM edma-kqueue, each twice inside a fresh crate tree | 13 passed in each run |

## Review

`certificate`, case `certificates_of_a_chain`, on an RSA 2048 authority
`CN=a` and an RSA 2048 server certificate `CN=b` it signed:

- The server certificate under its authority and the self-signed authority
  under itself pass.
- The authority under the server certificate and the server certificate under
  itself answer `InvalidData`: the issuer lacks the certificate authority
  flag. A signature with one bit turned answers `InvalidData`.
- The RSA-PSS SHA-256 signature of the message passes; another message and the
  key of the authority answer `InvalidData`.
- `named` finds both DNS names across the IP address choice between them, in
  any letter case; the IP address text, a foreign name and a certificate
  without subject alternative names answer `false`.
- The outer signature algorithm turned to sha384WithRSAEncryption decodes and
  answers `InvalidData` under its authority (the signature fails under
  SHA-384); turned to sha1WithRSAEncryption it decodes and answers
  `InvalidData`, a signature kind outside those ring accepts. A SET in place of
  the certificate SEQUENCE answers `InvalidData`; a certificate cut by one
  byte and an empty one answer `UnexpectedEof`.
- Case `kinds_of_keys`, on self-signed authorities `CN=a` of an Ed25519 key,
  a P-256 key under ecdsa-with-SHA256 and a P-384 key under
  ecdsa-with-SHA384 beside the RSA 2048 pair: each one passes `issued_by`
  itself; the P-256 authority under the P-384 key, the P-384 authority
  under the RSA key, the RSA server certificate under the P-384 key and the
  Ed25519 authority under the P-256 key answer `InvalidData`, as does a
  handshake signature under the P-384 key; the P-384 authority with its
  curve turned to secp521r1 and an RSA 1024 authority decode to
  `InvalidData`.
- A key of another kind and another issuer answer `InvalidData` in its bare
  kind with zero log lines (wasm-direct-core `error.rs`, the wordless arm of
  `error!` over `Error::from_kind`), so `Trust::open` and the authority
  search of `Client::connect` write zero lines per certificate; a foreign
  signature kind and a signature that fails under the issuer key keep their
  words. Signatures under RSASSA-PSS (with their SHA function in the parameters)
  stay outside the signature kinds: zero roots of the three stores and zero
  chains of the console hosts carry them.
- A version 1 certificate passes without its `[0]` version, the unique
  identifiers and the extensions; a BIT STRING of unused bits answers
  `InvalidData` at the key and at the signature; an RSA modulus under 2048
  or over 8192 bits (its leading zero byte aside) answers `InvalidData` at
  `decode`.
- The mod reads the names, the key, the signature and the certificate
  authority flag; the validity window, the key usages and the criticality of
  the other extensions pass through unread, under the order to build the
  ordered branches alone ("내가 명시하지 않은 모든 기능, 분기와 예외 처리는
  항상 제거해야 한다"): the caller names the certificate authority bundle,
  and the servers present their current chain.
- The mod reads memory alone: zero I/O and zero allocation.

`der`, case `elements_of_encodings`:

- A SEQUENCE answers its fields in order; `read_element` answers the whole
  element, tag and count included, and leaves zero bytes behind.
- An OPTIONAL field of another tag and the end of the encoding answer `None`
  and keep every element; an OPTIONAL field of its tag cut short answers
  `UnexpectedEof`.
- The short count, the long counts of one and of two bytes (128 and 256
  contents bytes) and zero contents bytes pass.
- A foreign tag, an indefinite count (`0x80`), a long count under 128, a long
  count with a leading zero byte and a count of five bytes answer
  `InvalidData`, the DER rules of ITU-T X.690 clause 10.1.
- An empty encoding, a lone tag, count bytes cut short and contents cut short
  answer `UnexpectedEof`.
- At most four count bytes keep every count inside a 32-bit `usize`, the
  polyasm guests included; the element bytes come from the length of the bytes
  left, so zero arithmetic overflows.
- The mod reads memory alone: zero I/O and zero allocation.

`client`, case `connections_of_a_server` on loopback TCP and the eDMA default
runtime, against a server of the case built on `Record` and `Schedule` with
the RSA 2048 certificate `CN=b` for relay.example under the authority `CN=a`:

- The handshake passes with a change_cipher_spec record after the
  ServerHello, EncryptedExtensions, CertificateRequest and Certificate
  coalesced in one record, and the handshake signature and the Finished in
  records of their own; the client answers the CertificateRequest with an
  empty Certificate and its Finished, both matching the transcript of the
  server.
- `ping` reaches the server as application data; a NewSessionTicket ahead of
  `pong` passes, `pong` arrives, the closing alert of the server answers zero
  contents, and `close` delivers the closing alert of the client.
- The host `other.example` and the authority `CN=b`, which lacks the
  certificate authority flag, answer `InvalidData` ahead of the client
  Finished; the server then meets the closed connection.
- Each other answer of the review comes from the frozen mods it rests on and
  from one check each: a record of zero bytes or over 2^14 + 256 bytes, a
  handshake message over 64 KiB, a record other than handshake or
  change_cipher_spec inside the handshake, a message out of order, a chain of
  zero certificates, a scheme other than rsa_pss_rsae_sha256 and a Finished of
  another transcript answer `InvalidData`; a HelloRetryRequest answers
  `UnexpectedEof` from `Hello`; a cut connection answers `UnexpectedEof` from
  the eDMA read.
- After the handshake, handshake records pass and an alert other than
  close_notify answers `InvalidData`; a KeyUpdate of the server leaves the
  receiving key in place, so its next record answers `InvalidData`.
- Every wait is an eDMA socket read or write: zero CPU while the server
  sends nothing. Memory stays at one record and at most one handshake message
  of 64 KiB.

`hello`, case `hellos_of_a_handshake` on the eDMA default runtime, with a
ServerHello of a ring x25519 server key:

- The ClientHello toward `relay.mobilex.kr` holds 139 bytes: handshake type
  1, length 135, version `0x0303`, its random, an empty legacy session id,
  TLS_AES_128_GCM_SHA256 alone, the null compression method, and the
  server_name, supported_groups (x25519), signature_algorithms
  (`0x0804`, `0x0401`), supported_versions (`0x0304`) and key_share
  extensions in that order, the 32 key bytes last.
- The handshake stage `accept` answers equals the stage of the server side on
  the same agreement: both handshake traffic secrets match.
- A handshake type other than ServerHello, another cipher suite, a
  supported_versions extension under another type or naming `0x0303`, another
  group, a key share of 32 zero bytes (zero agreement), a session echo of one
  byte and a byte behind the message answer `InvalidData`; a message cut by
  one byte answers `UnexpectedEof`. A HelloRetryRequest, whose key share names
  its group alone, answers `UnexpectedEof` at the key bytes.
- A host of 65,460 bytes answers `InvalidInput`, the extensions vector over
  2^16 - 1 bytes; 65,459 bytes pass.
- Every vector length comes from at most three bytes, so every length fits a
  32-bit `usize`, the polyasm guests included.
- `Hello` holds its private key inside a ring `EphemeralPrivateKey`, which
  `accept` consumes: one agreement per key, zero `Copy` or `Clone`.
- One eDMA random fill per ClientHello; the rest computes in memory.

`record`, case `records_of_a_direction`, on a sender and a receiver of one
traffic secret:

- Records open in the order they were sealed, with their content type and
  their contents; a zero byte at the end of the contents stays, since the
  content type closes the TLSInnerPlaintext; empty contents pass.
- The header names application_data, version `0x0303` and the body length:
  contents, one content type byte and the 16 tag bytes.
- A TLSInnerPlaintext of zero content type, a body with one bit turned, a
  header with one bit turned and a record after a skipped sequence number
  answer `InvalidData`.
- A record under five bytes answers `UnexpectedEof` ahead of any sequence
  number; contents of 65,519 bytes answer `InvalidInput` ahead of any sequence
  number, and 65,518 bytes, the largest body a record length names, pass.
- Each nonce is the IV with the 64-bit sequence number in its last eight bytes
  by exclusive or, so every record of a key takes its own nonce, and the
  sequence number stops at its last value with `InvalidInput`.
- `Record` holds its key inside a ring `LessSafeKey` and takes zero `Copy` or
  `Clone`; one allocation per sealed record, zero allocation per opened one.

`schedule`, case `stages_of_a_handshake`, on the shared secret, the two
transcript SHA-256 values and the traffic secrets, keys and IVs OpenSSL derived for
one TLS_AES_128_GCM_SHA256 handshake:

- The client and server handshake traffic secrets, keys and IVs and the
  client and server application traffic secrets, keys and IVs equal the
  OpenSSL bytes, so the early secret, both derived secrets, both stages and
  every HkdfLabel follow RFC 8446 clause 7.1.
- The Finished key of a traffic secret takes its own 32 bytes.
- A label over 249 bytes, a context over 255 bytes and an output of 8,161
  bytes answer `InvalidInput`; an output of 8,160 bytes, 255 SHA-256 blocks,
  passes.
- `Schedule` holds each stage secret inside a ring `Prk` and takes zero
  `Copy` or `Clone`, so a secret stays with its one owner; the outputs live on
  the stack of the caller.
- The mod computes in memory alone: zero I/O and zero allocation.

`response`, case `responses_of_a_server` on loopback TCP and the eDMA default
runtime, against a server of the case built on `Record` and `Schedule` with
the RSA 2048 certificate `CN=b` for relay.example under the authority `CN=a`:

- The server receives the request exactly as `wire::encode` frames it: the
  request line, `Host`, `Connection: close`, `Content-Length`, the headers of
  the caller and the body.
- A length-framed response with its head and its body in two records, a
  chunked response and a close-delimited response split across two records
  answer their status and their whole body; the close-delimited body ends at
  the closing alert of the server.
- The server of the case ends at its own closing alert: a client that holds
  a whole response closes over that unread alert, and Windows discards the
  closing alert of the client at the reset of that close (RFC 8446 clause 6.1
  lets a party close without the alert of its peer); the `client` case reads
  the closing alert of the client.
- A body over its length answers `InvalidData` from the decoder; a body short
  of its length up to the closing alert answers `UnexpectedEof`.
- A header that wasm-direct-http reserves for its own framing answers
  `InvalidInput` ahead of any connection, as every request outside the
  framing of `wire::encode` does.
- Each other answer comes from the frozen `client` mod and from
  wasm-direct-http: a handshake against another name or authority answers
  `InvalidData`, a connection cut without the closing alert answers
  `UnexpectedEof` from the eDMA read, a protocol upgrade answers
  `Unsupported`, and a body over 16 MiB answers `InvalidData`.
- Every wait is an eDMA socket read or write: zero CPU while the server sends
  nothing. Memory holds the request bytes and the response up to its whole
  body.

`wss`, case `messages_of_a_connection` on loopback TCP and the eDMA default
runtime, against a server of the case built on `Record` and `Schedule` with
the RSA 2048 certificate `CN=b` for relay.example under the authority `CN=a`:

- The opening handshake of `/local/a` reaches the server as its request line,
  `Host`, `Upgrade: websocket`, `Connection: Upgrade`,
  `Sec-WebSocket-Version: 13`, the nonce and the `Authorization` line of the
  caller; the nonce reads the standard base64 text of 16 random bytes, 22
  symbols and `==`, its last symbol one of `A`, `Q`, `g` and `w`.
- A text frame in the record of the 101 answer, a ping, and a binary frame of
  the 16-bit length form split across two records arrive as `abc`, a pong and
  300 bytes; the closing frame of the server answers zero messages.
- The pong, the binary message `up` and the closing frame of the client reach
  the server masked under four random bytes each, and the closing alert
  follows.
- A 401 answer to the opening handshake, a frame over the limit (ahead of any
  payload buffer) and a continuation frame answer `InvalidData`; the closing
  alert of the server inside the opening handshake or inside a frame answers
  `UnexpectedEof`.
- The frames of the server arrive unmasked and final, as RFC 6455 clause 5.1
  orders and the frozen relay sends them; the 101 status line opens the
  connection, under the order to build the ordered branches alone ("내가
  명시하지 않은 모든 기능, 분기와 예외 처리는 항상 제거해야 한다").
- Every wait is an eDMA socket read or write, and each nonce and masking key
  takes one eDMA random fill: zero CPU while the server sends nothing. Memory
  holds one frame of at most the limit and at most one record beyond it.

`client` and `wss` halves, case `halves_of_a_connection` on loopback TCP and
the eDMA default runtime against the same server of the case, the receiving
half in one task and the sending half in another (precedent: the pair of ends
of one channel, `Pipe2 { rx, tx }` of wasm-direct-core `src/pipe.rs:12-22`,
and its owned or raw descriptor, `DefaultFd` of `src/pipe.rs:7-10`):

- The sending half sends `up` while the receiving half waits; the receiving
  half answers `abc`, hands the payload `p` of the ping to its `pong`, which
  takes the pipe of the case, and answers zero messages on the closing frame;
  the sending half answers the ping with the pong of `p`, then the closing
  frame, the closing alert leaves once the receiving half met the closing
  frame of the server, and the server reads `up`, the pong of `p` and
  the closing frame in that order.
- `Client::split` and `Wss::split` move both record protections out whole:
  the receiving half keeps the `OwnedFd` and the protection of the server,
  the sending half the `RawFd` and the protection of the client, so each
  direction keeps its own sequence numbers and the two tasks share zero
  state. `Client` and `Wss` stand on the same halves, so `recv`, `send`,
  `recv_limit` and `close` keep their answers, and `messages_of_a_connection`
  and `connections_of_a_server` pass unchanged.
- The descriptor closes once: `Receiver::close` of `client`, the last step,
  after the sending half sends its closing alert; a sending half used after
  that step meets a closed descriptor, so the session closes the sending half
  first.
- A ping reaches the caller through `pong`, an `AsyncFnMut` of the caller, and
  a failed `pong` answers its error; a frame over the limit answers invalid
  data before its payload is read, and the other cases of `recv_limit` stand
  as in `Wss`.
- Every wait is an eDMA socket read or write or an eDMA pipe recv: zero CPU
  while the server sends nothing.

`pem`, case `blocks_of_texts`:

- A bundle of several blocks answers each block in text order, the blocks of
  any label alike.
- CRLF and LF line ends both pass; text outside the blocks passes.
- The padding of one and of two symbols closes the last group; the symbols
  `+` and `/` take the values 62 and 63.
- An empty text and an END line without its BEGIN line answer zero blocks.
- A symbol outside base64, a last group of a single symbol and a last group
  without its padding answer `InvalidData`.
- A text cut short inside a block answers `UnexpectedEof`.
- The mod reads memory alone: zero I/O, zero allocation beyond the symbols and
  the blocks.

`trust`, case `authorities_of_this_machine` on the store of each machine:

- The stores by signature and key kind (openssl and certutil over each
  store): the Ubuntu bundle of the Linux host holds 121 certificates, 120 of
  them with a key ring checks (RSA 2048 and 4096, P-256, P-384) and one on
  secp521r1; the macOS bundle holds 128, every one with a key ring checks;
  the `ROOT` store of DataPond-VM holds 12, nine with a key ring checks and
  three of RSA 1024. Each certificate the trust store keeps reads as a
  `Certificate`, a trust anchor taken by its name and its key (RFC 5280
  clause 6.1.1 (d)), whatever its self-signature (SHA-1 and MD5 among them),
  and at least one of them passes `issued_by` itself, so the bytes of the
  encodings stand as the store holds them; `Trust::open` writes one tracing
  line with the kept and the skipped counts. DataPond-VM keeps ISRG Root X1, the anchor
  of the chains of go.mobilex.kr, console.mobilex.kr, get.mobilex.kr and
  relay.mobilex.kr (leaf, Let's Encrypt YR1 or YR2, ISRG Root YR under ISRG
  Root X1, every one RSA under sha256WithRSAEncryption).
- A second read answers the same authorities in the same order.
- A bundle absent answers `NotFound` from the eDMA read and passes to the
  next bundle; a machine without any bundle answers `NotFound`; a bundle out
  of PEM form answers the faults of `Pem`; another fault of the read answers
  itself.
- A certificate with a key of another kind (secp521r1, RSA 1024) stays out
  of the authorities with zero log lines, so `Client::connect` decodes every
  authority it receives.
- On Windows a closed store answers `NotFound`; each context of the
  enumeration passes back to the next call, which frees it, and the store
  closes once the enumeration ends, so zero contexts stay open.
- The mod reads once at `open` and holds the encodings in memory: zero CPU
  afterwards, zero locks, zero statics.

`websocket`, case `messages_of_a_connection` on loopback TCP:

- Payload lengths of the 7-bit, the 16-bit and the 64-bit forms, both ways:
  3, 300 and 65,536 bytes.
- A length over the limit answers `InvalidData` ahead of any payload read and
  any payload buffer.
- A frame of zero payload bytes takes zero payload reads.
- An unmasked client frame keeps its bytes under a zero masking key.
- A ping takes its pong with the ping payload; a pong passes.
- A closing frame ends the messages.
- A continuation frame and each opcode outside text, binary, closing, ping and
  pong answer `InvalidData`, as the frames of wasm-direct-http read them.
- A frame cut short answers `UnexpectedEof` from the eDMA read.

## Callers

The frozen `crates/wasm-direct-kv` (`src/links/websocket.rs`) meets its whole
interface here. An HTTPS request to the Kubernetes API with the certificate
authority of a service account reads
`Response::fetch(address, &Pem::decode(&ca)?, request)`, and an HTTPS request
to a public host under the certificate authorities of the machine reads
`Response::fetch(address, &Trust::open().await?, request)`. These callers name
items at the crate root (`request_with_credentials`, `Request`, `Credentials`,
`Response`, `Halt`, `resolve` and `x25519`) and meet a compile error at these
lines:
`crates/wasm-direct-shard/src/gateway.rs:13,86`,
`contrib/polylogy-probe/src/kube.rs:43,459`,
`contrib/modec/src/network.rs:17`, `contrib/modec/src/email/wire.rs:18`,
`contrib/modec/src/discord.rs:23`, `contrib/wasm-direct-vpn/src/macos.rs:22`
and `services/db/sql/src/execution.rs:27`.
