# Source Evidence for the Connectable-to-Connected Gap

Date: 2026-07-22 UTC

## Scope and constraints

- The Connectable source basis is the user-supplied `master` working tree.
- No Git command, branch operation, staging action, or `.git` access was used.
- The inspection was read-only. No source, experiment, or `contrib/` file was changed.
- This report records only fields that are produced and consumed by the supplied public interfaces. An absent field means “not observed at these inspected boundaries,” not “not implemented in every deployment.”

## Boundary 1 — Data-operation discovery and registration

The module-discovery boundary produces a module file path and a module type inferred from its extension. The gateway consumes the path as a registration key and resolves the HTTP data-operation entry. The operation manifest declares execution architecture, method, protocol, and route; the current gateway routing record retains route and method.

Exact locators:

- `crates/wasm-direct/src/watcher.rs:22–41, 74–77, 101–127`
- `crates/wasm-direct/src/gateway.rs:23–26, 62–77, 97–103, 114–132, 158–164, 193–220`
- `crates/wasm-direct-http-bindgen/src/rpc.rs:7–68, 100–155`
- `crates/wasm-direct-http/src/server.rs:1335–1344, 1400–1407, 1435–1476, 2227–2267`
- `scenarios/log-filter-http-server/src/lib.rs:30–47`

No `Model`, `ModelStorage`, `ModelStorageBinding`, Data Pond, Kubernetes resource identity, dataset version, or storage-node identity is carried by this registration record.

## Boundary 2 — Invocation

The HTTP boundary retains request method, path, query, headers, host, and body stream. Route selection invokes the selected native or WebAssembly handler through the request handle. The registered module file path is used to maintain the route but is not part of the request handle passed to the data operation.

Exact locators:

- `crates/wasm-direct-http/src/h1.rs:10–28`
- `crates/wasm-direct-http/src/lib.rs:983–1005, 1064–1155`
- `crates/wasm-direct-http/src/server.rs:81–159, 186–215, 288–337, 1458–1470, 1612–1620, 1684–1691`
- `crates/wasm-direct/src/gateway.rs:82–94, 136–155`

No Connectable resource identity is added at this boundary.

## Boundary 3 — Log-filter data access

The log-filter request carries a local file path or an HTTP body, a pattern, and an optional result-digest flag. A local-path invocation opens that path through the existing file source. This record identifies the gateway-local input used by the operation.

Exact locators:

- `scenarios/log-filter-http-server/src/lib.rs:18–28, 48–86`
- `crates/wasm-direct-core/src/epipe/builtins/filesrc.rs:25–35, 69–100`

The record does not carry a ModelStorageBinding, Data Pond identity, object or bucket version, Ceph object storage daemon, replica, storage node, or storage device.

## Boundary 4 — S3-compatible data access

The S3-compatible boundary retains an access key, external bucket name, and object path. The implementation resolves them to an internal bucket identifier and a gateway-local filesystem path. The list response intentionally returns the external bucket name. The inspected versioning response carries no version status or multi-factor-delete state.

Exact locators:

- `crates/cdl/src/lib.rs:91–99, 136–177, 183–234, 273–304, 340–375`
- `crates/wasm-direct-s3v4/src/lib.rs:15–52, 98–106, 183–195`
- `models/s3/src/api/list_buckets.rs:9–15`
- `services/s3/object-get/src/lib.rs:6–29`
- `services/s3/bucket-get/src/get_bucket_versioning.rs:13–21`
- `models/s3/src/api/get_bucket_versioning.rs:17–31`

The external bucket/object identity is not joined to a Connectable ModelStorageBinding or to the set of Ceph nodes, replicas, daemons, or devices supplying an invocation's ranges.

## Boundary 5 — Data Pond deployment

The Data Pond deployment record retains the release-derived Kubernetes name and namespace, chart and application version, service endpoints, storage class, standalone deployment mode, and persistent-volume request. The inspected HTTP routes connect the external gateway relation to the MinIO application and console services. A Connected endpoint value is declared in the values record but is not consumed by the inspected templates.

Exact locators:

- `charts/data-pond/Chart.yaml:2–4, 14–30`
- `charts/data-pond/templates/_helpers.tpl:4–24, 29–51`
- `charts/data-pond/templates/httproute.yaml:2–48`
- `charts/data-pond/values.yaml:5–9, 29–37, 105–128`

No Model, ModelStorage, ModelStorageBinding, programmable data-operation route, or storage-node relation is present in the inspected deployment record.

## Cross-boundary result

The supplied source preserves the following Connected identities:

1. module path and module type through registration;
2. route and method through gateway selection;
3. HTTP request identity through invocation;
4. local path or request body through the log-filter data operation;
5. access key, bucket name, and object path through the S3-compatible data operation; and
6. release, service, and storage-class identity through Data Pond deployment.

The inspected boundaries do not retain one common identity that joins a Connectable `ModelStorageBinding`, selected dataset state, Connected invocation, and the set of storage nodes, replicas, daemons, or devices supplying its input ranges. This result is a statement about the supplied public-interface record.

## File digests

| File | SHA-256 |
|---|---|
| `crates/wasm-direct/src/watcher.rs` | `d60e51b1c20bada7a777780509d57a1855b4a67c2a376b2f288988ad4a9f4ee8` |
| `crates/wasm-direct/src/gateway.rs` | `ebe896793bd2ce85c98e418f72ebfe57d2872a43cdf4d2c0adbc298adab53373` |
| `crates/wasm-direct-http-bindgen/src/rpc.rs` | `399aea316d3bed284f42d7caa654836d67dac9b7801b4e408d9b90aa1fd147e8` |
| `crates/wasm-direct-http/src/server.rs` | `1e28f54afa44e6f328769e81fcdb1acc80bee3ed1ff455232260ee9fa6b09503` |
| `crates/wasm-direct-http/src/h1.rs` | `d23126795b368485a782ba2c394edc51c488f0180a1dfb68af4ad71e90c14ea7` |
| `crates/wasm-direct-http/src/lib.rs` | `86b51f6636ecb7b72145af632ff845006138d99ffbb53b037cd647bf6d9d535b` |
| `scenarios/log-filter-http-server/src/lib.rs` | `aeda96205468c541e7b219fc092b8a4ebacc32215415e27e471a2c423b929492` |
| `crates/wasm-direct-core/src/epipe/builtins/filesrc.rs` | `667fb58ed840efcd46f38a8df271bd6a46c0dc4587313eacea44f22a3ffbfb66` |
| `crates/cdl/src/lib.rs` | `58c21014c6ca36a7fefd53c12491558a7a78f088e49573db7ed93832e3d15b9f` |
| `crates/wasm-direct-s3v4/src/lib.rs` | `d204e207b78cb19d69f97eb63e3bc9aef40aad43476ae0a94e21b8616c0843ac` |
| `models/s3/src/api/list_buckets.rs` | `e004c431671df5e34d6dca8d94bb47422da8efb6df9a0e0c6ef4486428cac069` |
| `services/s3/object-get/src/lib.rs` | `8ee2b4078a51bc9fd955c5f40ec34a5969b1566a6a830fd7698250e3d3e66e00` |
| `services/s3/bucket-get/src/get_bucket_versioning.rs` | `7b427d41df9deb8678451e90e0b450d10888dfd83086fa16075b8b2890e0d7ff` |
| `models/s3/src/api/get_bucket_versioning.rs` | `83d48c43a38d45599da7ca286ac363e4afbe8aede8fa3bf96e92478b2af4db11` |
| `charts/data-pond/Chart.yaml` | `ad84dd793a65208f514caa8269a065dd6f74460491533f419b85a092944043dc` |
| `charts/data-pond/values.yaml` | `79548ca2e091d94fc38fff81c2a8d1676b741217c804d458fd68120f755a0b01` |
| `charts/data-pond/templates/httproute.yaml` | `984ecb01f2a9883dc271f3078cadb6bff5b8665fc2b92fee0681ed764841a43d` |
| `charts/data-pond/templates/_helpers.tpl` | `79e09244a72fc273f4cebf44e097e4f8b92a6fa39e5a50720a9881c153385f6d` |
