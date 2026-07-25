# Connectable-to-Connected placement crossover

This standalone, standard-library-only Rust harness evaluates the gap between
the two predecessor systems.  Connectable Data Lake provisions and synchronizes
datasets across Data Ponds; Connected Data Lake executes a data operation in a
storage node and returns the processed result.  The experiment crosses data
placement relative to a fixed gateway (`co-located` or `remote`) with operation
placement (`client-execution` or `gateway-execution`).

The four conditions and their primary payload ledgers are fixed below.  `I` is
the input size, `O` is the independently frozen result size, `V_HG` is the
holder-to-gateway stream, and `V_GC` is the gateway-to-client stream.

| Condition | `V_HG` | `V_GC` | `in_storage_node_predicate` with verified physical IDs |
|---|---:|---:|---|
| `client-execution--co-located` | 0 | I | `false` |
| `client-execution--remote` | I | I | `false` |
| `gateway-execution--co-located` | 0 | O | `true` |
| `gateway-execution--remote` | I | O | `false` |

`gateway-execution--remote` is only a gateway-execution condition.  It is not
called storage-side execution, data operation offloading, or execution in a
storage node.  The Connected predicate is `true` only when the holder and
execution fingerprints agree and `additional_storage_hop=false`.  It is
`indeterminate` when identity, ledger, or placement evidence is insufficient.
All diagnostic-only rows are deliberately `indeterminate`, including their
co-located cells.

The operation returns complete records containing the exact literal `ERROR`,
without parsing or rewriting them.  The streaming implementation preserves a
record and the literal across arbitrary chunk boundaries.  Every accepted
trial checks input size and SHA-256, an independent result size and SHA-256
oracle, role/node handshakes, configured/dialed/actual endpoints, the placement
record, both sender and receiver copies of each primary ledger, framing-wire
conservation, and elapsed nanoseconds.  Failed trials also publish a structured
counterexample row before the client exits nonzero.

## Build and protocol test

```text
cargo test --manifest-path contrib/connectable-connected-experiment/Cargo.toml
cargo build --release --manifest-path contrib/connectable-connected-experiment/Cargo.toml
```

The resulting `target/release/connectable-connected-experiment` is one binary
with `holder`, `gateway`, and `client` roles.  It has no external package,
shell, Python, C, or C++ dependency.  The per-I/O socket timeout is 1,800
seconds, connect timeout is 60 seconds, and listener accept deadline is 300
seconds.  The physical orchestrator must additionally enforce a 2,400-second
whole-trial deadline and retain all three role logs and exit codes.

The local `campaign` command is a protocol diagnostic only.  Its logical
remote cells necessarily have identical physical fingerprints, so they are
recorded as `pass-diagnostic-with-placement-unverified`, with predicate
`indeterminate`, no physical-manifest digest, and `paper_grade=false`.  The
ordinary physical `client` path hard-fails the same mismatch.

## Frozen Thunderbird manifests

The paper run uses these frozen values:

```text
I_bytes=31788301041
I_sha256=3e8659d6efdf048bca6d682d376c74cf742a43cac66cb2a514241a103284f289
O_bytes=6966888
O_sha256=256358e3c3faf140412d17fac0ec40981c97301a9a5c54c8a9bc4e238c114aac
literal=ERROR
```

`O` is the independently frozen GNU grep oracle.  The Rust `result-manifest`
command is a diagnostic cross-check, not a replacement for that oracle.
`manifest` computes the full input hash in Rust and must be run on the holder
and gateway copies before and after the campaign, outside timed trials.

No physical trial performs a hidden full-file pre-read.  The roles receive the
frozen manifest in arguments and protocol headers, read the dataset once while
incrementally hashing it, compare the stream with the manifest, and final-stat
the same open file.  Only the holder opens the remote input; only the gateway
opens the co-located input.

## Fixed physical placement

The allocated roles are:

| Role | Host | Dataset |
|---|---|---|
| holder `H` | `datax-u2-1-b` / `10.38.36.88` | `/opt/datasets/Thunderbird.log` |
| gateway `G` | `benchmark_client` / `10.32.249.135` | identical co-located copy at the same path |
| client `C` | `benchmark_server` / `10.32.180.167` | Quanta physical host, host-network container |

Freeze an external manifest that establishes these physical mappings, exact
endpoints, session, deployed artifact digest, and the two identical input
hashes.  Its SHA-256 is a required argument on all three roles and is bound into
both protocol handshakes, CSV rows, and placement-record IDs.  A free boolean
assertion is not accepted.

For a remote trial, start these one-shot roles in order.

On `H`:

```text
./connectable-connected-experiment holder \
  --listen 10.38.36.88:7301 --dataset /opt/datasets/Thunderbird.log \
  --expected-bytes 31788301041 \
  --expected-sha256 3e8659d6efdf048bca6d682d376c74cf742a43cac66cb2a514241a103284f289 \
  --physical-manifest-sha256 PHYSICAL_MANIFEST_SHA256 \
  --session indis26-crossover-01 \
  --node-label datax-u2-1-b --chunk-bytes 1048576
```

On `G`, substitute either operation name:

```text
./connectable-connected-experiment gateway \
  --listen 10.32.249.135:7302 --placement remote \
  --operation gateway-execution --holder 10.38.36.88:7301 \
  --expected-bytes 31788301041 \
  --expected-sha256 3e8659d6efdf048bca6d682d376c74cf742a43cac66cb2a514241a103284f289 \
  --physical-manifest-sha256 PHYSICAL_MANIFEST_SHA256 \
  --session indis26-crossover-01 \
  --node-label benchmark_client --chunk-bytes 1048576
```

On `C`:

```text
./connectable-connected-experiment client \
  --gateway 10.32.249.135:7302 --placement remote \
  --operation gateway-execution \
  --expected-bytes 31788301041 \
  --expected-sha256 3e8659d6efdf048bca6d682d376c74cf742a43cac66cb2a514241a103284f289 \
  --expected-result-bytes 6966888 \
  --expected-result-sha256 256358e3c3faf140412d17fac0ec40981c97301a9a5c54c8a9bc4e238c114aac \
  --physical-manifest-sha256 PHYSICAL_MANIFEST_SHA256 \
  --node-label benchmark_server-quanta --chunk-bytes 1048576 \
  --session indis26-crossover-01 --block 0 --trial 0 \
  --randomized-position 0 \
  --output-dir /opt/results/indis26-crossover-01/b00-p00
```

For a co-located trial, do not start `H`; give `G`
`--placement co-located --dataset /opt/datasets/Thunderbird.log` and omit
`--holder`.  Give `C` the same placement.  `client-execution` makes `G` forward
the exact input and makes `C` execute the operation; `gateway-execution` makes
`G` execute it and return the exact oracle result.

Each role accepts one trial and exits.  Wildcard listen addresses are rejected.
Use a unique client output directory for every scheduled row, and preserve its
`trials.csv`, `placements.csv`, `environment.txt`, and `complete.marker`.  The
marker is published only after temporary files are synchronized and renamed;
its `all_accepted=false` value identifies a preserved failure row.  A 10-block
deterministic permutation is generated only
after the release binary is frozen; `artifact-sha256` is the SHA-256 of that
exact deployed release binary:

```text
./connectable-connected-experiment schedule --blocks 10 \
  --input-sha256 3e8659d6efdf048bca6d682d376c74cf742a43cac66cb2a514241a103284f289 \
  --artifact-sha256 RELEASE_BINARY_SHA256 \
  --output /opt/results/indis26-crossover-01/schedule.csv
```

The schedule schema is
`schema,seed_sha256,block,randomized_position,condition`; every block contains
each of the four condition names exactly once.  Start fresh one-shot roles for
each row and pass its block, global trial number, and randomized position to
the client.  The seed digest is SHA-256 over the exact byte concatenation
`INDIS26 placement crossover || input_sha256 || artifact_sha256 || ERROR`.

`wire_bytes` is the directional application framing: four bytes per frame
length, payload bytes, and the final zero-length marker.  Requests, identity
headers, terminal records, acknowledgements, and TCP/IP headers are excluded.
`V_HG` and `V_GC` remain separate and are never summed.  CSV persists
`holder_gateway_sender_*`, `holder_gateway_receiver_*`,
`gateway_client_sender_*`, and `gateway_client_receiver_*`; acceptance requires
each sender/receiver pair and its endpoint evidence to agree.
