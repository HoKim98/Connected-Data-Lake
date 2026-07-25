# Active Lakehouse Round 27

Round 27 created its mandatory backup before every cluster observation and
source modification. It added the missing fail-closed opening publisher only
under `contrib/`. The command validates the exact analytical-client identity,
strict frozen template, current `eth0` ifindex before and after direct endpoint
probes, exact host route/master/link observations, absence of Service/SNAT/DNAT,
fresh client monotonic time, confined output, synchronized no-replacement
publication, and exact typed readback. An independent design audit identified
and the implementation closed the legacy equal-timestamp bypass. All 53
evidence tests passed. The deployed release SHA-256 is
`c867a63776a6bd4c5967dde68a75e595e620dd72e8dbe6faaf4a0a496269a84d`.

Fresh observations retained the exact namespace, bound experiment PVC/PV,
client and storage Pod UIDs, PodIPs, permitted nodes, readiness, zero restart
counts, read-only storage mount, and volume-free client. The client route used
`eth0` ifindex 310 and the Control Plane host retained its `master`
100-gigabit-per-second route. The namespace contained no Kubernetes Service.
The client connected directly to both registered storage endpoints before
publishing the opening object.

The admitted object records analytical-client monotonic time
`21748969253792025`. Its byte-identical local and remote SHA-256 is
`450a2b896960c68a484d9cae458cf7d976e222fa6e511e037cbe5ffb4615f43e`.
It remains in staging, and Round 27 created no active frozen configuration or
performance result.

Round 27 closed at `2026-07-24T22:18:55Z`, local monotonic
`1015111.89 s`, with `867.03 s` charged, below its independent `3600 s`
ceiling. Every TODO and milestone remains unchecked, the paper remains
incomplete, and final completed-PDF review remains `0/8`.
