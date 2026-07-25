# Pre-result Lakehouse Gates

## Scope

This record supersedes the active scientific direction in the native-S3 gate
reports. Those reports remain historical evidence only. The active campaign is
`indis26-lakehouse-q6-edma-01`.

## Source gate

- The complete 63-line guideline was reread before this revision.
- The supplied Connectable and Connected papers were reread.
- The research question is grounded in Connected Section IX-A's explicit
  input/output-versus-computing follow-up.
- Connectable's exact contribution remains provisioning and synchronization of
  Data Ponds and dataset-space allocation, reference, synchronization, and
  movement.
- Connected later positions Connectable as the Ops-centric base and
  infrastructure-provisioning layer and introduces the Dev-centric
  programmable layer.
- Result Return and eDMA retain the meanings used by Connected.
- Q6 pushdown itself is not claimed as new.

## Related-work gate

The practical Iceberg/Parquet operation is evaluated against the established
boundaries of Fusion, Skyhook, FlexPushdownDB, and Universal Predicate
Pushdown. Those works already cover Parquet or analytical pushdown,
filtering/projection/aggregation, network reduction, and elapsed-time
improvement.

The bounded present contribution contains two registered results:

1. the joint practical traffic-and-elapsed-time effect of batch-eDMA
   storage-node execution relative to compute-pulls-data while the
   Ops-provisioned physical storage space remains fixed; and
2. the scheduling effect measured by the identical Wasm operation and ordered
   input ranges under serial and batch asynchronous eDMA schedules.

## Practical-stack gate

The candidate design uses:

- one Apache Iceberg version-2 snapshot backed by Parquet;
- an Apache DataFusion reference client through the official Iceberg
  integration;
- LINEITEM at TPC-H scale factor 100;
- the fixed filtering, projection, and scalar aggregation structure of Query 6;
- all applicable conventional Iceberg planning and Parquet projection,
  file-pruning, and row-group-pruning optimizations.

No stack component has been installed or executed for this campaign. The exact
compatible versions are frozen in the campaign pre-registration before source
work.

## Guideline-item-46 disposition

Guideline item 46 is excluded for this paper by the user's explicit
2026-07-24 directive. It is not an opening gate. Every implementation artifact
must nevertheless remain under `contrib/`.

## Kubernetes gate

The former remote-host kubeconfig check is superseded. Read-only authorization
through `/home/h/.kube/config`, with `mobilex` selected explicitly, returned
`yes` for namespace, PersistentVolumeClaim, pod, job, and ConfigMap creation.
The inventory found Ready A100, A10, storage, and Control Plane nodes. The
client is frozen to Control Plane hostname
`0047f9a3-5a05-e511-906e-0012795d96dd`; the storage application is
frozen to A100 hostname `2faafb35-ff5c-03d8-1000-cb99fc9dfac0`. Required
scheduling has no preferred rule or fallback, so every desktop and every
unlisted node is ineligible. No credential value was printed or copied.

No namespace, volume, secret, pod, dataset, or workload has been created.
Coding and scientific experiment time are both `0 s`.

## Manuscript gate

- The native-S3 object-size experiment is absent from the active manuscript.
- The active source uses one Iceberg/Parquet operation in a disjoint two-path
  core schedule and three-path practical schedule.
- The main visual is a client-link bandwidth timeline derived only from the
  eighteen practical records.
- Traffic and end-to-end elapsed time are joint primary responses.
- `experiment-results.tex` contains no measurement and does not define
  `MeasuredResultBindings`.
- No measured improvement is available.

The result figure and table remain empty by construction. The current PDF is a
pre-result rendering, not a submission candidate.

## Open gates

1. Freeze exact compatible stack versions and the complete measurement path.
2. Complete 12 core records and 18 practical records in their disjoint
   schedules while keeping every active round's coding, modification, and
   debugging below 3,600 seconds; record experiment runtime separately as
   exempt.
3. If background execution is used, defer collection, reporting, analysis, and
   binding until the next round.
4. Independently reproduce and bind all results.
5. Compile and read the exact eight-page PDF.
6. Freeze one PDF identity and complete eight qualifying PDF-only adversarial
   review rounds without changing a byte.
