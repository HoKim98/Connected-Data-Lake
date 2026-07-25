# Mobilex Opening Gate

## Status

Passed and re-observed in Round 06. The isolated namespace, active r05 claim,
runtime Secret, materialized Iceberg snapshot, exact-A100 read-only runtime,
and exact-Control-Plane volume-free client are admitted. The frozen direct
endpoints are `10.48.87.115:7070` and `10.48.87.115:9000`; the client is
`10.48.27.223` on `eth0` ifindex 292. No warm-up or timed query was created.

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

The campaign created the new `iceberg-q6-sf100-r05` `ceph-filesystem`
PersistentVolumeClaim with ReadWriteMany access in its isolated namespace.
Only the frozen A100 storage-application pod mounts it, read-only during
measurement. The Control Plane client has no volume and accesses only the A100
PodIP endpoints. Existing storage classes, pools, unrelated datasets, and
cluster-wide configuration remain unchanged.
