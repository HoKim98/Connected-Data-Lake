# Mobilex Opening Gate

## Status

Revision `r08` is open and unresolved. The preceding r05 attempt is rejected
in full by its registered packet-capture guard and its endpoints, records, and
freeze are ineligible. The new isolated namespace, new r08 claim, and complete
thirty-record schedule were registered before the new exact-A100
materialization was launched. Its result, runtime, direct PodIP endpoints,
client interface, oracle, and freeze remain pending and must be observed in a
later charged round before any warm-up.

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

Revision `r08` created the new `iceberg-q6-sf100-r08` `ceph-filesystem`
PersistentVolumeClaim with ReadWriteMany access in its isolated namespace.
Only the exact-A100 materializer currently mounts it. If materialization is
admitted, only the later frozen A100 storage-application pod may mount it,
read-only during measurement. The later Control Plane client must have no
volume and access only the new A100 PodIP endpoints. Existing storage classes,
pools, unrelated datasets, and cluster-wide configuration remain unchanged.
