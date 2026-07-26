# r11 Link-Rate-Sensitivity Campaign Ledger

- Round: 55
- Status: Round 55 active; r11 fabric-class cell re-attempt after the flow-guard capture-starvation fix
- Start UTC: `2026-07-26T07:41:53Z`
- Start monotonic time: `1135289.84 s`
- Kubeconfig: `/home/h/.kube/config`
- Kube context: `mobilex`
- Client node: `00000000-0000-0000-0000-ac1f6bc7c432`
- Storage node: `2faafb35-ff5c-03d8-1000-cb99fc9dfac0`
- Coding interval 1 (flow-guard capture diagnosis and instrumentation-only hardening: receive buffer 1 GiB, capture-thread SCHED_FIFO under cap_sys_nice, observation preallocation, drain deadline 15 s; client rebuild and 14 tests green): `2026-07-26T07:19:00Z` to `2026-07-26T07:41:53Z`, charged `900 s` (evidence inspection and image/pod operations exempt)
- Coding interval 2 (fabric client manifest: SYS_NICE added to the container bounding set after the execve failure): `2026-07-26T07:42:30Z` to `2026-07-26T07:43:30Z`, charged `60 s`
- Total coding charged so far: `960 s` of the `3600 s` ceiling
- Exempt experiment runtime: accruing (image import, pod redeploy, staging, oracle, measurement)
- Ledger opened before any round-55 warm-up or record: yes
