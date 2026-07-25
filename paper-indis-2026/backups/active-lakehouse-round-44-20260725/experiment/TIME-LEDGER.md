# Combined Coding and Experiment Ledger

- Campaign: `indis26-lakehouse-q6-edma-01`
- Status: Round 01 closed
- Combined budget: `3600 s`
- Coding charged: `2751.42 s`
- Experiment charged: `0 s`
- Total charged: `2751.42 s`
- Start UTC: `2026-07-24T07:19:00Z`
- Start monotonic time: `961116.64 s`
- End UTC: `2026-07-24T08:04:51Z`
- End monotonic time: `963868.06 s`
- Stop-buffer threshold: `3480 s`
- Hard stop: `3600 s`
- Namespace created: no
- PersistentVolumeClaim created: no
- Dataset materialized: no
- Warm-up executed: no
- Recorded query executed: no
- Result binding produced: no

This file is the active Round 01 ledger. Each later round receives a separate
ledger and an independent `3600 s` ceiling. The timer starts before the
earliest charged action in that round. Read-only source review and read-only
Kubernetes authorization or node-label checks do not open a ledger.

An already launched background workload may continue after active work stops.
Its passive runtime is not charged. The launching round may not poll, collect,
report, interpret, analyze, or bind its result. Those actions begin only in the
next round and are charged or recorded there as applicable.

## Opening gates

- Guideline item 46: explicitly excluded for this paper.
- Implementation location: `contrib/` only.
- Kubeconfig: `/home/h/.kube/config` only; read-only verified.
- Kubernetes context: `mobilex` only; read-only verified.
- User-authorized namespace creation: allowed by read-only authorization.
- User-authorized PersistentVolumeClaim creation: allowed by read-only authorization.
- Client placement: Control Plane node
  `0047f9a3-5a05-e511-906e-0012795d96dd`; superseded before measurement in
  Round 02 after its routed interface was found to report 1 gigabit per
  second.
- Storage-application placement: A100 node
  `2faafb35-ff5c-03d8-1000-cb99fc9dfac0`; frozen.
- PersistentVolumeClaim: `ceph-filesystem`, 256 gibibytes, ReadWriteMany,
  mounted only by the frozen A100 storage-application pod; the frozen Control
  Plane client accesses only the S3 and Result Return endpoints on that pod;
  frozen.
- Desktop-node exclusion: exact-hostname required scheduling without fallback;
  frozen.
- Exact stack versions frozen: satisfied before source work.
- Complete source and analysis freeze: unsatisfied; deployment manifests,
  materialized dataset, measured interface and route, release client artifact,
  and analysis inputs remain open.
- Round 01 coding and local validation: opened at `2026-07-24T07:19:00Z`.
- Performance measurement: not executed.
