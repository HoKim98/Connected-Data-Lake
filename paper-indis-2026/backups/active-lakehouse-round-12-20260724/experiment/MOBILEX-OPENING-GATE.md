# Mobilex Opening Gate

## Status

Revision `r09` is registered but unresolved before its namespace, claim, or
materialization exists. The preceding r08 attempt is rejected in full by its
registered packet-capture guard; its endpoints, records, and freeze are
ineligible. The new isolated namespace, r09 claim, complete thirty-record
schedule, and strict version-three packet-classification contract are fixed
before the new exact-A100 materialization. A later round must admit that
materialization, create the read-only runtime and volume-free client, resolve
both direct PodIP endpoints and the client interface, and publish a new oracle
and immutable freeze before the first warm-up.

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

Revision `r09` will create `iceberg-q6-sf100-r09` as a new
`ceph-filesystem` PersistentVolumeClaim with ReadWriteMany access in namespace
`indis26-lakehouse-q6-20260724-r09`. The one-shot A100 materializer must finish
before the A100 runtime mounts the claim read-only. The exact Control Plane
client must have no volume and access only the new runtime's direct S3 and
Result Return endpoints. Pod UIDs, PodIPs, and the client `eth0` ifindex are
unresolved until those new pods exist. Existing storage classes, pools,
unrelated datasets, and cluster-wide configuration remain unchanged.
