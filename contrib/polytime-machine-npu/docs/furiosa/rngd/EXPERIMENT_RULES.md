# 실험 입력과 결과 규칙

노드 측정은 모두 `examples/furiosa-npu-driver-rngd` runner의 `experiment`다(`--goal`, `--npus`, `--available`). 실험 디렉터리 `<repository>/benchmarks/<kind>-<datetime>`은 runner 명령줄을 담은 단일 shell script와 결과 JSON을 보관한다.

| 목표 | 비교 구성                                                            | 충족 조건                                   |
| ---- | -------------------------------------------------------------------- | ------------------------------------------- |
| 1    | 공식 serve·공식 artifact 위의 vendor 모듈 ↔ 자체 모듈                | 응답 비트 일치, 블록 신뢰구간 동등·우위     |
| 2    | 공식 EDF task(자체 모듈 `pe_trace`) ↔ polytime device stage(gateway) | stage PE 시간이 같은 shape의 공식 task 이하 |
| 3    | 공식 serve ↔ `wasm-direct gateway`의 PolyASM guest                   | 응답 일치, 블록 신뢰구간 동등·우위          |

한 lease의 VM이 두 arm을 함께 실행하고, 블록마다 카드 reset·모듈 적재·서버 기동을 반복한다. 블록의 shape별 기하평균이 한 표본이고, 지표비 신뢰구간은 블록 로그값의 Welch t 95%다. warm-up 블록은 대상 arm부터 두 arm을 번갈아 실행하고 비교에서 빠진다. 측정 블록은 ABBA 순서다. `parity`는 concurrency 1의 e2e 구간과 모든 throughput 구간이 동등 또는 우위일 때 참이다. 구간이 1을 포함하면 동등, 시간 상한이 1보다 작으면 우위다.

VM 메모리는 모델 디렉터리와 guest image 바이트에 32 GiB를 더하고, 부팅 시 가용 메모리에서 host 몫(`VM_HOST_RESERVE_GIB`, 6 GiB)을 뺀 값이 상한이다(노드의 VM 몫 약 112 GiB). 네 카드는 NUMA node 1(64 GB)에 있다. polylogy는 부팅 시 node 1의 free·page cache가 VM 크기 이상이면 VM 메모리를 node 1에 묶고(bind), 그보다 작으면 node 1 우선(preferred)으로 둔다. 50 GiB 넘는 VM 둘이 함께 부팅하면 둘 다 node 1에 묶여 OOM killer가 그중 하나를 끝낸다. `--vm-numa 0`은 VM의 processor와 메모리를 node 0에 두어, node 1의 VM 하나 곁에 node 0의 VM 하나를 세운다.

자체 모듈 블록은 shape마다 `io_metrics` 차이(H2D·D2H·PE 횟수, 바이트, ns)를 `shapes[].io`에 싣는다. H2D·D2H 횟수와 ns는 channel chain 단위다: 여러 channel로 나뉜 전송은 channel마다 한 번 세고, 각 chain의 START부터 STOP까지를 더한다. 목표 2는 shape마다 `pe_trace` opcode별 시간과 `pe_profile` slot을 싣고, gateway log의 slot 이름과 command schedule 수를 함께 둔다. 목표 2의 gateway는 stage마다 pair 하나(layout `profile` "stages")로 시간을 잰다. `--gateway-argument=--polytime-profile-kinds`는 cluster 0의 step마다 queue를 비우는 mark로 program 종류별 pair를 더한다(Llama-3.1-8B decode 호출당 약 70 µs). `--block-probe`는 블록 측정 동안 VM 안에서 shell probe(`SERVER_PID`)를 실행하고 출력은 `control/<block>-probe.txt`에 남는다.

이전 VM이 관리 명령 103 없이 끝나면 PE owner가 PCI reset 뒤에도 남고 vendor 모듈은 PE ATU 명령에 -16을 받는다. 대상 arm의 자체 모듈이 첫 블록에서 103으로 owner를 회수한다([MANAGEMENT_ATU](MANAGEMENT_ATU.md)).

Qwen3-Reranker-0.6B p512 c1은 두 arm 모두 두 상태를 오간다(요청당 약 61 ms와 약 72–74 ms, 한 상태가 25–60 요청씩 이어짐). 블록 중앙값은 느린 상태의 비율을 따른다. 빠른 상태의 자체 모듈은 60.8–61.0 ms로 vendor(61.0–61.5 ms)와 같거나 빠르고, 느린 상태의 자체 모듈은 73.6–74.4 ms로 vendor(72.0–72.4 ms)보다 1.5–2 ms 길다.
