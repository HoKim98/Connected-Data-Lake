# Console relay

`wasm-direct-console-relay` runs as its own Deployment. The console Ingress
routes `/relay` to this service and routes the console application separately.

`GET /relay/session` upgrades to the controller WebSocket. Registration binds
an account subject to the controller's machine UUID. The relay stores these
entries in memory; closing the owning WebSocket removes its entry. The local
controller stores the account binding and signed reconnect ticket.

`GET /relay` accepts a bearer token and returns a `ControllerInfo` array. Each
candidate controller receives that token at `/v1/relay` and authorizes its own
account binding. The browser selects its local controller first, then a live
entry from this array, and presents installation when the array is empty.

`/relay/<machine-uuid>/v1` carries the controller's HTTP API and WebSocket byte
streams. File transfers, desktop connections, and `/v1/vpn` negotiation use
the same transport. The controller checks the original token or stream
credentials. `relay_owner` supplies the account routing hint for browser
requests that carry their credentials outside an Authorization header.

Each stream has independent flow control through eDMA queues. Replacing a
registration preserves the established streams on its prior WebSocket and
selects the replacement for new requests. Closing the replacement exposes
any surviving registration for the same machine.

Build the service with `cargo build --release --target-dir target
-p wasm-direct-console-relay --features server`. Supply `--config` with the
console authentication configuration and `--key` with the private ticket key.
The Helm chart reads that key from `relay.existingSecret`.
