# Capture finalization inputs

## Measurement invocation-round publication

`publish-invocation-round` runs inside the frozen analytical-client Pod after
the round ledger has been opened and before the experiment runner is invoked.
It validates `NODE_NAME`, `HOSTNAME`, and `POD_UID` against the frozen config,
requires the direct campaign `evidence/final/rounds` directory, and requires an
active `round-<integer>` ledger whose exact basename is
`TIME-LEDGER-ROUND-<integer>.md`. The ledger must contain the registered
kubeconfig, context, client node, and storage node.

```text
indis26-lakehouse-q6-evidence publish-invocation-round \
  --config evidence/final/FROZEN-CONFIG.json \
  --evidence-dir evidence/final \
  --ledger-root . \
  --round-id round-23 \
  --ledger-path TIME-LEDGER-ROUND-23.md
```

After all gates and the nonblocking runner lock succeed, that same process
samples `CLOCK_MONOTONIC` once. It sets `round_start_monotonic_seconds` from
that sample, `stop_new_work_monotonic_seconds` to start plus exactly 3480 s,
and `hard_stop_monotonic_seconds` to start plus exactly 3600 s. It validates the
closed `indis26.invocation-round.v1` object and publishes only
`evidence/final/rounds/<round-id>.json` through a same-directory synchronized
partial and `renameat2(RENAME_NOREPLACE)`, followed by exact read-back and
directory synchronization. The command does not launch or inspect an
experiment and never replaces an existing final or partial name.

## Controller observations

`observe-controller` first runs on the controller. It always invokes `kubectl`
with `--kubeconfig /home/h/.kube/config --context mobilex`, binds the exact last
raw-record bytes, and directly observes the frozen Namespace, PVC, PV,
StorageClass, Pods, nodes, Kubernetes server, Rook operator, and Ceph cluster.
It derives both closed observation schemas and publishes them outside the
immutable evidence root without replacement.

```text
indis26-lakehouse-q6-evidence observe-controller \
  --run-sheet RUN-SHEET.csv \
  --config evidence/final/FROZEN-CONFIG.json \
  --evidence-dir evidence/final \
  --resource-output resource-observation.json \
  --environment-output environment-observation.json
```

The observer requires the exact frozen UIDs, node assignments, Pod IPs,
zero restart counts, Ready state, PVC/PV binding, read-only storage mounts,
absence of every rejected PVC, exact environment versions, and the storage Pod
as the PVC's sole mounting Pod. Creating the bound resource observation records
the cleanup request; it does not delete any resource. A retry accepts an
existing observation only when its complete canonical bytes are identical.

`finalize-capture` then runs inside the frozen analytical-client Pod. It reads
the controller-produced JSON inputs outside the immutable evidence root,
validates the complete thirty-record capture, stamps the two final observations
with that Pod's `CLOCK_MONOTONIC`, and publishes `resource-final.json`,
`environment-final.json`, and finally `CAPTURE-ADMISSION.json`.

```text
indis26-lakehouse-q6-evidence finalize-capture \
  --run-sheet RUN-SHEET.csv \
  --config evidence/final/FROZEN-CONFIG.json \
  --evidence-dir evidence/final \
  --ledger-root . \
  --rounds-template capture-rounds.json \
  --resource-template resource-observation.json \
  --environment-template environment-observation.json
```

The process requires `NODE_NAME`, `HOSTNAME`, and `POD_UID` to equal the frozen
analytical-client node, Pod name, and Pod UID. The run sheet and evidence
directory must resolve to `RUN-SHEET.csv` and `evidence/final` under the
supplied ledger root.

## Round template

Schema `indis26.capture-rounds-template.v1` contains one `capture_rounds` array.
Each entry contains only `round_id`, `phase`, and `ledger_path`. The finalizer
derives all UTC, monotonic, coding-charge, experiment-runtime, and handoff
fields from the named closed ledger. Registered paths are normal
campaign-root-relative paths. Measurement round IDs and paths must exactly
equal those referenced by the thirty raw records. At least one
`final-capture-closure` entry follows all non-closure entries and is last.

Every required ledger label occurs exactly once. Exactly one registered coding
charge label is allowed, status is explicitly `closed` (or the exact
`Round <integer> closed[;...]` form), numeric fields are `<number> s`, yes/no
fields are exact, and both UTC and monotonic intervals are ordered within and
across rounds.

## Resource observation

Schema `indis26.resource-final-observation.v1` contains:

- `controller_observation_complete=true`;
- `observed_after_record_id` and `observed_after_raw_sha256`, bound to the exact
  final run-sheet record and exact immutable raw bytes;
- the frozen client/storage nodes and Pod UIDs;
- namespace, namespace UID, PVC, PVC UID, PV name and UID, storage class,
  access mode, capacity, and the exact rejected-resource list;
- both restart counts, the exact PVC-mounted Pod UID array, and the six final
  storage/restart/migration/remount/mount booleans; and
- `cleanup_request_recorded=true`.

## Environment observation

Schema `indis26.environment-final-observation.v1` contains
`controller_observation_complete=true`, the same final record ID and raw
SHA-256 binding, the exact frozen identity map, and `remained_fixed=true`.

All three inputs use closed typed schemas with unknown fields rejected. Every
input and output is validated before the first final publication target is
created. Publication uses Linux `renameat2(RENAME_NOREPLACE)` after file and
directory synchronization. On a retry, an existing or complete partial support
object is reconstructed from the current inputs and accepted only when its
canonical bytes are identical; it is never overwritten. Every read-back must
equal the complete in-memory object. `CAPTURE-ADMISSION.json` is always a new
publication and is always published last. The process lock is a nonblocking
kernel `flock`, so process termination releases ownership and a retry can use
the persistent lock inode without an unlink/create race.
