# Mobilex Opening Gate

## Status

Revision `r09` is registered and its new namespace, claim, exact-A100
materialization, read-only runtime, and volume-free exact-Control-Plane client
are admitted. The preceding r08 attempt is rejected in full by its registered
packet-capture guard; its endpoints, records, and freeze are ineligible. The
complete thirty-record schedule and strict version-four packet-classification
contract were fixed before the r09 resources existed. The new direct PodIP
endpoints and client interface are resolved below. A new opening oracle and
immutable freeze remain mandatory before the first warm-up.

## Authorized access

- Kubeconfig: `/home/h/.kube/config` only.
- Context: `mobilex` only, selected explicitly on every Kubernetes call.
- Create authorization: namespace, PersistentVolumeClaim, pod, job, ConfigMap,
  and Service are allowed.
- Credential material was neither printed nor copied.

## Fail-closed placement

Every experiment workload uses an exact hostname without a preferred rule or
fallback. The permitted inventory is:

- A10: `05e576df-7d12-1000-a4cc-d8c497a2b87d`;
- A100: `2faafb35-ff5c-03d8-1000-cb99fc9dfac0`;
- storage: `d15f2200-936a-11e9-8000-3cecef55f0e8`;
- storage: `380f9000-97f0-11e9-8000-3cecef55f086`;
- storage: `d0663000-9770-11e9-8000-3cecef55ef5c`;
- storage: `5fb61800-975e-11e9-8000-3cecef55ef72`.

- Control Plane: `00000000-0000-0000-0000-ac1f6bc7c404`, Ready, 12 logical
  processors;
- Control Plane: `00000000-0000-0000-0000-ac1f6bc7c432`, Ready, 12 logical
  processors;
- Control Plane: `0047f9a3-5a05-e511-906e-0012795d96dd`, Ready, 32 logical
  processors.

The cluster labels all three exact hosts as `ControlPlane`. The user records
them as connected to the A100 through the same-rack
100-gigabit-per-second top-of-rack fabric. Direct host inspection before any
performance value became visible found that
`00000000-0000-0000-0000-ac1f6bc7c432` routes to the A100 through its active
100-gigabit-per-second interface. The campaign therefore freezes that host as
the analytical client and the A100 node as storage-application host. The
earlier 32-logical-processor candidate is not eligible for this campaign
because its routed interface reports 1 gigabit per second. Desktop nodes and
every unlisted hostname are ineligible. Admission to any other node rejects
the campaign.

## Isolated storage

Revision `r09` created `iceberg-q6-sf100-r09` as a new `ceph-filesystem`
PersistentVolumeClaim with ReadWriteMany access in namespace
`indis26-lakehouse-q6-20260724-r09`. The namespace UID is
`cca12136-fd44-4d1f-8dc4-fb7215f9eda2`; the PVC UID is
`b9e1994c-7d88-49b2-986e-9eb3a229bc8c`; the bound PV is
`pvc-b9e1994c-7d88-49b2-986e-9eb3a229bc8c` with UID
`3038e728-4214-4625-a31c-14bebfda6268`. The one-shot A100 materializer
finished with every stage at exit code zero before the A100 runtime mounted the
claim read-only. The exact Control Plane client has no volume and accesses only
the new runtime's direct S3 and Result Return endpoints. Existing storage
classes, pools, unrelated datasets, and cluster-wide configuration remain
unchanged.

## Resolved r09 route

- Runtime pod UID: `478c9663-da97-4d73-baf2-ce30c2c6b900`.
- Runtime PodIP: `10.48.87.40`.
- Client pod UID: `ca47d009-97ec-421f-8008-a6a632c55a79`.
- Client PodIP: `10.48.27.118`.
- S3 endpoint: `http://10.48.87.40:7070`.
- Result Return endpoint: `http://10.48.87.40:9000`.
- Client counter interface and ifindex: `eth0`, `320`.
- Client route: `10.48.87.40` through `eth0`, source `10.48.27.118`, effective
  path MTU 1450.
- Control Plane host route-output and master interface: `master`.
- Master link: up, 100,000,000,000 bits per second, MTU 1500.
- Kubernetes Service on the measured route: none.
- Continuous S3 network readiness probe: none; readiness uses the local socket.
- Peer observer endpoint: `10.48.87.40:7072` with IPv4-mapped peers
  canonicalized before exact comparison.
- Warm-up or timed record: none.
