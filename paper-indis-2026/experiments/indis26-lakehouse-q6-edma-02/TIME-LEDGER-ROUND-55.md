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
- Coding interval 3 (loaded-tier run-sheet validator with regression test, 67 tests green; loaded branches in both launchers; observer BEGIN-refusal diagnosis in server source): `2026-07-26T07:46:30Z` to `2026-07-26T07:51:04Z`, charged `274 s`
- Coding interval 4 (loaded cell assets: twelve-row loaded run sheet, loaded client pod manifest on image r11d-net-bb5eed37-97cad1c9, c404 load-generator and A100 pain-sampler scripts, both syntax-checked): `2026-07-26T07:51:04Z` to `2026-07-26T07:53:36Z`, charged `160 s`
- Total coding charged so far: `1394 s` of the `3600 s` ceiling
- Exempt experiment runtime: accruing (image import, pod redeploy, staging, oracle, measurement)
- Ledger opened before any round-55 warm-up or record: yes
