# wasm-direct-webui

PolyASM32 HTTP **Guest**, registered and served by `wasm-direct gateway`.
There is no standalone web server in this crate. The `std` feature exists
for native development checks; deployment uses the `.poly` artifact built
for `polyasm32-unknown-unknown`.

The dashboard includes user login/logout, profile settings, category/group/
machine views, a Polylogy topology graph, filesystem registration/edit/
removal, mounts, driver updates, Kubernetes namespace selection and local
file requests. A signed-in desktop user with no controller or registered
resources sees the controller introduction in the main area.

The response system imports the original modec `config.yaml`, `.yml` and
JSON configurations. The existing YAML parser checks duplicate keys and typed
fields; the same structural validation runs on both the Host and Guest.
The right panel previews the three models and counts of rules, contacts,
tools and folders before the user imports them. Preview does not save settings,
resolve device paths, contact a model or run a tool. The explicit import uses
the existing per-account `wasm-direct-fs` settings and preserves the submitted
rules, verification flags, permissions and model deadlines. Native execution
still compiles the full policy and resolves its directory grants separately.

User data is stored through `wasm-direct-fs` as one `polylogy.yaml` per
verified Keycloak subject. JSON is used as the YAML 1.2 flow form. Updates
use the captured object key and reject concurrent writes. Each controller has its own scoped resource IDs, reports, topology revisions,
credential binding, commands and outcomes in the same filesystem. The API
assembles one logical user document from these rows. Disconnected or revoked
controllers remain browsable; mutation controls require a live connection.
No private controller credential is included in a browser response. Large
inventory snapshots and command outcomes are kept as validated JSON data in
filesystem rows. The Guest checks identities and control metadata, then copies
the encoded data through eDMA for workspace, history and result responses;
it does not expand every hardware label into a new Guest object on each read.
Large document completions refer to the immutable snapshot already published
by the controller, avoiding a second copy of the inventory in the report.
The snapshot is durable before its completion becomes visible.

Resources and filesystems open directly from their cards or topology nodes;
their owning device determines the command route. Details open in the right
panel, and notices appear at the upper right with persistent notification
history. Grouping, search and historical revision survive browser refresh
and navigation. Menu navigation uses paths, including `/storage`, `/topology`
and `/filesystems`. Dashboard presets use `/dashboards/{id}`; `/dashboards`
opens the preset library, and `/` opens the user's default layout. Users can
add, rename, move, resize and remove widgets, create layouts from templates,
duplicate layouts and drag presets into the sidebar or reorder them there.
Move and resize handles also accept arrow keys. Editing retains a draft until
Save; a concurrent change preserves that draft and can be resolved by saving
it under another name. Layouts and menu order are stored in each user's
`dashboards.yaml` through the same filesystem conditional writes. The default
layout fits a desktop viewport; larger custom layouts and smaller screens
scroll as needed. File locations use
`/filesystems/{device}/{filesystem}/{directory...}` with each component
encoded independently. Browser back/forward, reload, direct links and login
restore the same directory. Refreshing a listing does not add a history entry;
responses for a previous directory cannot replace the current one. The Guest
keeps desktop file tables beside the right inspector, with their sortable
headers accessible while a preview is open. Sorting retains that inspector
and requests an ordered page from the owning controller. Directory caches
include both the selected column and direction, so navigation and prefetching
cannot reuse a page from another order. The Guest
serves the dashboard and authenticated workspace on these paths while API and
asset requests retain their own routing. Background updates retain the displayed report while a newer
one arrives. Existing OAuth2 Proxy sessions can bootstrap the authenticated
workspace in the initial HTML response; relayed JWTs still undergo signature
verification. Public JWKS keys can be supplied to avoid a cold TLS lookup,
and unknown signing-key IDs trigger normal JWKS refresh.

Startup retains the browser session when configuration, workspace or session
renewal requests fail because a server is unavailable. The user can reconnect
from the page without repeating a successful login. An actual HTTP 401 still
requires login. The token proxy preserves this distinction: an identity
provider's server error is reported as a connection failure, not a rejected
authorization grant. Reconnection is explicit and does not change polling or
merge policies.

Desktop and filesystem session responses identify their owner-scoped start
command. Until the data connection opens, the browser reads that command's
outcome through the existing command path. A rejected start closes its sockets
and presents one persistent notice; explicit reconnect starts a new session.
Closing or replacing a session stops observation of its old command. Desktop
input and audio controls remain disabled until the connection is established,
and resource refresh preserves the displayed desktop connection state.

Current-PC enrollment starts as soon as the authenticated workspace is ready.
Device, desktop, resource, filesystem and account pages can open while the
saved dashboard menu is read; that response updates the menu without replacing
an unrelated page or its unsaved input. Dashboard pages retain their saved
layout and wait for that layout's read before displaying it. The Guest embeds
dashboard settings only in dashboard pages, and channel settings only in channel
and response-system pages, so unrelated settings reads do not delay a device
page response. These reads do not introduce retries or change update policies.

The remote desktop viewer synchronizes clipboard text automatically. Files and
folders can be dropped onto its screen and uploaded through the filesystem's
binary queues.
Pasting files sends them through those queues to a private staging location,
sets the remote native file clipboard, and pastes into the focused application.
Text synchronization waits until the file transfer finishes. Cancellation or
a changed desktop session removes the staged upload without pasting it.
Files copied on the remote host are automatically transferred to the local
controller's native clipboard when it is connected. A concurrent local clipboard
change prevents the transfer from replacing it. The same reference supports
Ctrl/Cmd+V in a writable dashboard directory, even after leaving the desktop.
Offers expire after ten minutes without refresh; file contents and empty
directories are transferred through bounded filesystem queues, without file
contents in desktop control messages.
File downloads use the file browser. The viewer has no clipboard,
file-transfer or download button. Audio playout cancels stale scheduled buffers
after a delayed burst and starts again near the live clock. Muting clears queued
sound, so resuming does not replay audio from before the mute.
During a desktop session, background polling reads only that device's heartbeat
and access state. It does not download and parse the entire resource inventory
on the rendering thread. Disconnecting or leaving the viewer refreshes the
workspace before opening another resource or filesystem. Status reads retain
the controller's recorded timestamp; a failed read cannot prolong its connection.

Authentication supports authorization code + S256 PKCE with an existing
Keycloak client. Confidential client credentials remain in a mounted
Secret. The optional existing OAuth2 Proxy integration reuses its
registered callback and checks the relayed access token independently
against Keycloak JWKS. Neither mode creates application accounts.
The PKCE callback restores the validated local path and query before exchanging
the authorization code. Cancellation and exchange failures retain that address;
an explicit login starts a fresh PKCE request. Unverified callback destinations
remain at the console root, and an unsolicited callback cannot erase a stored
session. An independently rejected workspace session still requires login.

```sh
hack/console/toolchain.sh --llvm-config /absolute/path/llvm-23/bin/llvm-config
RUSTFLAGS="-Zcodegen-backend=llvm" cargo +polyasm-stage1-llvm build --release -p wasm-direct-webui \
  --target polyasm32-unknown-unknown
cargo build --release -p wasm-direct --no-default-features \
  --features dylib-polytime,runtime-interpreter
wasm-direct gateway --polytime-mode aot --watcher-dir /absolute/path/modules \
  --fs-root /absolute/path/data --addr 0.0.0.0:9000
```

Mount the operator configuration at
`/etc/wasm-direct-console/config.json`. Addresses and release URLs are
runtime values. [`hack/console/package.sh`](../../hack/console/package.sh)
prepares a production image directory and native downloads. The chart uses
Polytime AOT: the gateway reads the `.poly` Guest, emits its guest execution
image and serves that image through the same Guest ABI. The packaged host
linker supports this on the minimal base image. Interpreter mode remains a
diagnostic option; large inventory writes require the AOT lane for normal
interactive latency.

Stream peers entered as separate Guest works rendezvous over core eDMA Unix
sockets on Unix hosts. The listener path is removed after authentication;
Windows gateway hosts use the existing loopback TCP operations. Credentials
and session lifetimes are identical for both transports.
The optional `desktop-trace` build feature keeps bounded timing points for
video access units on both sides of this relay. It publishes them through
`wasm-direct-fs` at `desktop/sessions/{session}-{role}.timings.json` after the
peer closes. The normal Guest build does not collect them. Timing records
contain only timestamps, stage identifiers and lengths, without media data.

For progressive H.264 picture-order-count type 2 sequences, the browser adds
an absent VUI reordering restriction before hardware decoding. These pictures
already have decoding and output in the same order (H.264 8.2.1.3 and Annex E).
Explicit encoder restrictions and compressed picture data are preserved.
GStreamer's parser and native D3D11 decoder verify the parameter sets and
decoded pixels independently. End-to-end latency still requires measurement
on the actual capture, browser, display and network.

Deploy [`deploy/helm/wasm-direct-console`](../../deploy/helm/wasm-direct-console)
with a private values file outside the repository:

```sh
helm upgrade --install wasm-direct-console deploy/helm/wasm-direct-console \
  --namespace vine --values /private/path/console-values.yaml --wait
```

Supply `image.repository/tag`, `console.origin`, `keycloak.issuer/realm` and
`ingress.host/className/tls`. For an existing proxy also supply
`keycloak.authProxy.authUrl/loginUrl/logoutUrl`. Its exact-path session
Ingress forwards `Authorization` and `X-Auth-Request-Access-Token`; the
ordinary application API still verifies its own bearer tokens. Supply
native release manifests through `console.drivers`. Keep credentials in
an existing Kubernetes Secret, referenced by name and key.

Build and push two images from the package directory, using
`Containerfile.gateway` and `Containerfile.bytecode`. Supply their distinct
repositories and immutable tags through `image.repository/tag` and
`bytecode.image.repository/tag`. The gateway image contains the native
runtime, linker, certificates and filesystem release catalog. The bytecode
image contains only `wasm_direct_webui.poly` and has no entrypoint.

The chart requires Kubernetes 1.35 or later and a runtime supporting image
volumes. Kubelet mounts the bytecode image read-only at
`/opt/wasm-direct/modules`; the gateway reads and compiles that mounted Guest.
No initialization container or artifact-copy PVC is used for execution.
Private repositories use the Pod's `imagePullSecrets` for both images.

User data and filesystem statistics require separate persistent claims with
`persistence.storageClassName: ceph-filesystem` and
`statistics.storageClassName: ceph-filesystem`. The matching `existingClaim`
values support pre-provisioned claims. Statistics are mounted under both
filesystem roots. Before upgrading an old combined claim, stop the gateway,
back up and copy its `stats` directory into the statistics claim.

A legacy artifact claim can be retained with `artifacts.enabled` while
migrating an old release. It is preserved as a backup and is never mounted
into the gateway. Select nodes matching the gateway image's native
architecture through `nodeSelector`.

The desktop viewer uses the local controller's HTTP API and WebSocket stream.
WebCodecs decodes GStreamer video and audio; the viewer draws video on its
canvas and plays decoded audio through Web Audio. Remote desktop data follows
the controller's direct connection or VPN path. Input, clipboard and file
messages use the same local controller. Reported stream statistics do not
establish a physical display latency bound.
