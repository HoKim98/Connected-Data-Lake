# r11 Link-Rate-Sensitivity Campaign Ledger

- Round: 58
- Status: Round 58 active; r11 100 Mbit/s shaped tier execution
- Start UTC: `2026-07-26T11:08:31Z`
- Start monotonic time: `1147687.53 s`
- Kubeconfig: `/home/h/.kube/config`
- Kube context: `mobilex`
- Client node: `00000000-0000-0000-0000-ac1f6bc7c432`
- Storage node: `2faafb35-ff5c-03d8-1000-cb99fc9dfac0`
- Coding interval 1 (vendored storage-layer io-timeout patch for the registered 100-megabit rate; client rebuild, 14 tests green): `2026-07-26T11:28:00Z` to `2026-07-26T11:40:00Z`, charged `720 s`
- Coding interval 2 (r12 core-scenario tooling: client-host sampler, dual-analysis extension for the three responses, H verdict, and line-rate gates in both implementations): `2026-07-26T13:44:00Z` to `2026-07-26T13:50:29Z`, charged `389 s`
- Total coding charged so far: `1109 s` of the `3600 s` ceiling
- Exempt experiment runtime: accruing (pod deploy, staging, oracle, freeze, measurement)
- Ledger opened before any round-58 warm-up or record: yes
