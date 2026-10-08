# wasm-direct-tls

An https client for wasm-direct guests. The guest's network surface is the
plaintext TCP socket of `wasm-direct-core`; this crate puts TLS 1.2 and 1.3 on
that socket, resolves names over TCP DNS and frames HTTP/1.1 with the
`wire` codec of `wasm-direct-http`. The crate is a `no_std` + `alloc` library;
the same source builds for PolyASM targets and, with `std`, for the host.

## Protocol

| Part         | Module                  | Content                                                                                                                                                                                                |
| ------------ | ----------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Handshake    | `handshake`             | TLS 1.3 (`TLS_AES_128_GCM_SHA256`, `TLS_CHACHA20_POLY1305_SHA256`; X25519, P-256 after a HelloRetryRequest) and TLS 1.2 (`ECDHE_ECDSA` / `ECDHE_RSA` with AES-128-GCM), KeyUpdate, client certificates |
| Records      | `record`                | AEAD record protection in both directions, 16 KiB plaintext records                                                                                                                                    |
| Key schedule | `schedule`              | HKDF over SHA-256 and the TLS 1.3 labels                                                                                                                                                               |
| Certificates | `x509`                  | DER parsing, the path walk to a trust anchor, name and validity checks, RSA PKCS#1 v1.5 / PSS and ECDSA P-256 / P-384 signatures                                                                       |
| Identity     | `identity`              | a PEM client certificate chain with its RSA (PKCS#1, PKCS#8) or EC P-256 / P-384 (SEC1, PKCS#8) key                                                                                                    |
| Names        | `dns`, `client::lookup` | one A question over TCP (RFC 7766) to the first IPv4 `nameserver` of `/etc/resolv.conf`                                                                                                                |
| Host reads   | `host`                  | whole reads of `/etc/resolv.conf` and the trust bundle `/etc/ssl/certs/ca-certificates.crt`                                                                                                            |

## API

| Function                                                                     | Use                                                                                            |
| ---------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------- |
| `request(Request)`                                                           | one request anchored in the system trust bundle                                                |
| `request_public(Request)`                                                    | `request` whose destination lies in public IPv4 space                                          |
| `request_with_credentials(Request, Credentials)`                             | one request with its own PEM authorities (`ca_pem`) and an optional client certificate and key |
| `websocket_with_credentials(url, headers, protocol, Credentials, max_bytes)` | the server frames of one WebSocket stream                                                      |
| `Request::halting(halt)`, `Request::bounded(halt, limit)`                    | a request a `Halt` ends early, optionally bounded in body bytes                                |
| `resolve(host)`                                                              | the first IPv4 address of a name                                                               |

`Request` holds the method, the `https://host[:port]/path` target, extra
headers and the body; the answer is `wasm_direct_http::wire::HttpResponse`
(`status`, `headers`, `body`).

## Works

The `works` feature adds the work `request` of namespace `wasm-direct-tls`. It
reads one JSON request from standard input (a pipe) and prints
`{"ok": {status, headers, size, text | base64}}` or `{"error": {"kind": …}}`.

| Field                           | Content                                       |
| ------------------------------- | --------------------------------------------- |
| `url`                           | the `https://` target                         |
| `method`                        | `GET` by default                              |
| `headers`                       | `[[name, value], …]` or `{name: value, …}`    |
| `text`                          | the request body                              |
| `ca`, `cert`, `key`             | PEM text                                      |
| `caData`, `certData`, `keyData` | base64 of PEM text, the kubeconfig field form |

A request with `ca` or `cert` runs `request_with_credentials`; the system
trust bundle anchors every other request.

## Build and run

```sh
cargo check -p wasm-direct-tls --features std,works

# PolyASM guest
CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS=-Zcodegen-backend=cranelift \
cargo +polyasm-stage1-current rustc --release --lib -p wasm-direct-tls \
    --features works --target polyasm32-unknown-unknown \
    -Zbuild-std=core,alloc --crate-type cdylib

# a Kubernetes API server, credentials from one kubeconfig context
kubectl config view --raw --minify --context "$CONTEXT" -o json | jq -c '{
    url: (.clusters[0].cluster.server + "/version"),
    caData: .clusters[0].cluster."certificate-authority-data",
    certData: .users[0].user."client-certificate-data",
    keyData: .users[0].user."client-key-data"}' |
    wasm-direct run --edma-kind io-uring --namespace wasm-direct-tls \
    --name request wasm_direct_tls.poly | cat
```
