# Capture finalization inputs

`finalize-capture` runs inside the frozen analytical-client Pod. It reads three
controller-produced JSON inputs outside the immutable evidence root, validates
the complete thirty-record capture, stamps the two final observations with that
Pod's `CLOCK_MONOTONIC`, and publishes `resource-final.json`,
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
created. Publication refuses an existing final or partial name. The capture
admission file is always published last.
