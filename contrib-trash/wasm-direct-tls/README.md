# wasm-direct-tls

An https client for wasm-direct guests. The guest's network surface is the
plaintext TCP socket of `wasm-direct-core`; this crate puts TLS 1.2 and 1.3 on
that socket, resolves names over TCP DNS, frames HTTP/1.1 requests and reads
their answers with the `wire` decoder of `wasm-direct-http`. The crate is a
`no_std` + `alloc` library; the same source builds for PolyASM targets and,
with `std`, for the host.

## Protocol

| Part         | Module                  | Content                                                                                                                                                                                                |
| ------------ | ----------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Handshake    | `handshake`             | TLS 1.3 (`TLS_AES_128_GCM_SHA256`, `TLS_CHACHA20_POLY1305_SHA256`; X25519, P-256 after a HelloRetryRequest) and TLS 1.2 (`ECDHE_ECDSA` / `ECDHE_RSA` with AES-128-GCM), KeyUpdate, client certificates |
| Records      | `record`                | AEAD record protection in both directions, 16 KiB plaintext records                                                                                                                                    |
| Key schedule | `schedule`              | HKDF over SHA-256 and the TLS 1.3 labels                                                                                                                                                               |
| Certificates | `x509`                  | DER parsing, the path walk to a trust anchor, name and validity checks, RSA PKCS#1 v1.5 / PSS and ECDSA P-256 / P-384 signatures                                                                       |
| Identity     | `identity`              | a PEM client certificate chain with its RSA (PKCS#1, PKCS#8) or EC P-256 / P-384 (SEC1, PKCS#8) key                                                                                                    |
| Names        | `dns`, `client::lookup` | one A question over TCP (RFC 7766) to the first IPv4 `nameserver` of `/etc/resolv.conf`                                                                                                                |
| Body limit   | `client::meter`         | the decoded body count of a bounded request, chunked framing included, beside the framing decoder                                                                                                      |
| Host reads   | `host`                  | whole reads of `/etc/resolv.conf` and the trust bundle `/etc/ssl/certs/ca-certificates.crt`                                                                                                            |

## API

| Function                                                                         | Use                                                                                                             |
| -------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------- |
| `request(Request)`                                                               | one `https` (or plaintext `http`) request anchored in the system trust bundle                                   |
| `request_with_credentials(Request, Credentials)`                                 | one request with its own PEM authorities (`ca_pem`) and an optional client certificate and key                  |
| `request_bounded(Request, Credentials, limit)`                                   | a request whose read ends once the decoded body grows past `limit` bytes, answering the head with an empty body |
| `Request::halting(halt)`, `Request::halting_with_credentials(credentials, halt)` | a request a `Halt` ends early                                                                                   |
| `resolve(host)`                                                                  | the first IPv4 address of a name                                                                                |

`Request` holds the method, the `https://host[:port]/path` (or `http://`)
target, extra headers and the body; `wasm_direct_http::wire::encode` frames
it (`DELETE`, `GET`, `HEAD`, `OPTIONS`, `PATCH`, `POST` or `PUT`, a body up
to 16 MiB), and the answer is `wasm_direct_http::wire::HttpResponse`
(`status`, `headers`, `body`).

## Works

The `works` feature adds the work `request` of namespace `wasm-direct-tls`. It
reads one JSON request from standard input (a pipe) and prints
`{"ok": {status, headers, size, text | base64}}` or `{"error": {"kind": …}}`.

| Field                           | Content                                       |
| ------------------------------- | --------------------------------------------- |
| `url`                           | the `https://` (or `http://`) target          |
| `method`                        | `GET` by default                              |
| `headers`                       | `[[name, value], …]` or `{name: value, …}`    |
| `text`                          | the request body                              |
| `ca`, `cert`, `key`             | PEM text                                      |
| `caData`, `certData`, `keyData` | base64 of PEM text, the kubeconfig field form |
| `limit`                         | the most body bytes the answer carries        |

Every request runs `request_with_credentials`, or `request_bounded` with
`limit`: `ca` anchors the server when present and the system trust bundle
otherwise, `cert` with `key` presents the client identity, and a body past
`limit` answers the head with `size` 0.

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
