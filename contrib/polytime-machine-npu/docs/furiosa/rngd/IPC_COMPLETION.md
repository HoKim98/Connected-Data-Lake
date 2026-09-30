# RNGD PE IPC 완료와 긴 모델 실행

2026-09-28 UTC 관측. 대상 SSH 별칭은 `furiosa-npu-sandbox`이며 서버는 추가 KVM 안에서 실행한다.
VM 형상은 Linux 6.8.0-136-generic, q35/KVM, irqchip=split, 16 GiB, 16 vCPU, e3 카드다.
서버는 Furiosa-LLM 2026.4.0b7, 자체 Qwen FXB, host TCP 18127 → guest TCP 8000을 사용한다.

## 소스와 모듈

아래 원형 경로를 `B`, 현재 프로필 경로를 `R`로 표기한다.

- `B=/mnt/build/polytime-npu-work/driver-latency-host-6.8/module-rust175-v4a-cdev`
- `R=examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/qwen-host68-v4a-cdev-resched/module`
- 현재 실행 모듈: 원격 `/mnt/build/polytime-stage2-own-qwen-fxb-vm/stage/furiosa_rngd.ko`.
- B의 모듈과 현재 실행 모듈 SHA256: `bb119814ec8cfc365a3a5e5bca91aff72c3ab6693ee47a7935a6d820e498f98e`.
- modinfo 메타데이터: author `Connected Data Lake`, description `RNGD driver built on wasm-direct-core`, GPL.
- 원격 resched: `/mnt/build/polytime-qwen-resched-module/furiosa_rngd.ko`, SHA256 `988c8362d0678b55cdeed59fdc65148f132075b29786c587c159ddbdea4d8a33`.
- 원격 resched+host timeout: `/mnt/build/polytime-qwen-resched-timeout-module/furiosa_rngd.ko`, SHA256 `df4bf1de9822e43aff0998305dc1358ca2f69636423e0f77f3c9acccf2e41cb1`.
- R의 모듈과 원격 resched+init timeout: `/mnt/build/polytime-qwen-resched-init-timeout-module/furiosa_rngd.ko`, SHA256 `6b2be1ad362b4a472982ba65c8f88f9db8f7be8bff219f3792213d9c1cb38262`.

## userspace 진입 경로

`B/node.rs:479 node_open`이 PE 사용 비트를 확보하고 order-0 status page를 할당한다.
`B/pe.rs:311 start`가 PE firmware 주소, coherent CQ, BAR2 매핑, admin 초기화를 준비한다.
`B/node.rs:1342 node_ioctl`의 ROLE_ELEMENT/number=0 응답은 `1 << 1`이다.
이 capabilities 비트가 userspace의 io_uring 명령 경로 선택에 쓰인다.

`B/node.rs:1268 node_mmap → :1806 map_status`는 PE allocation-status page를
`vm_insert_page`로 userspace에 매핑한다. 게스트 코드 `guest/src/node.rs:96`의
offset=0, length=4096 규약을 따른다. 이 status page와 firmware IPC coherent CQ는 별도 할당이다.
현재 완료 통지는 `B/pe.rs:570 uring_done_in_task`가 Linux io_uring CQE로 전달한다.

`B/node.rs:875 node_uring_cmd`의 구조체 배치는 Linux 6.8 기준이다.

| 영역 | 필드 및 위치 | 용도 |
|---|---|---|
| UringCmdView | file +0, sqe +8, task_work_cb +16, cmd_op +24, flags +28, pdu +32 | 64비트 커널 명령 프레임 |
| PE 진입 | ROLE_ELEMENT, cmd_op=0 | PE IPC 요청 |
| SQE +48 | PeIpcDesc: buf u64 +0, buf_len u16 +8, in_len u16 +10, reserved u32 +12 | 16바이트 userspace 버퍼 설명 |
| 요청 길이 | in_len=1..1000, buf_len≥in_len, reserved=0 | 요청 복사 및 응답 수용량 |
| 응답 상한 | MAX_REPLY_BYTES=(255−1)×8=2032 | 드라이버 Pending.output 용량 |
| pdu +32 | Pending 포인터 | task-context 완료 콜백 연결 |

명령은 `B/pe.rs:774 send_uring_async → :718 enqueue → :654 submit`으로 이어진다.
send_uring_async는 firmware IPC opcode=1을 사용하며 `-529`로 Linux에 queued 상태를 전달한다.
enqueue는 `next_ipc_id`, `pending[id % 256]`, `outstanding`을 갱신한다.
현재 B의 각 Pending.deadline은 제출 시각 +60초다. expire_pending은 매 1 ms 간격으로 이를 읽는다.

## firmware SQ/CQ 필드

`B/pe.rs:266 Running`은 CQ CPU 주소, CQ DMA bus 주소, BAR2 주소, chip/mask/pe/queue,
SQ head/tail 캐시, next_ipc_id, outstanding, Pending 포인터 배열과 worker를 소유한다.
`start`는 CQ_BYTES=4096의 coherent DMA 할당을 0으로 초기화하고 admin ID 1로
`[pe, bus_low32, bus_high32, fn_id]`를 firmware에 전달한다.
이어 `rngd-pe-pdma` kthread를 깨운 뒤 admin ID 102로 `[mask, vid, size, addr_low32, addr_high32]`를 전송한다.
admin ID 103은 PE group 종료를 수행한다.

| 항목 | 배치와 의미 |
|---|---|
| PE BAR2 범위 | pe×512 MiB에서 0x801000바이트 매핑 |
| SQ | PE BAR2 +0x400000 +queue×1024, 127개의 8바이트 entry |
| SQ tail register | +0x800800 +queue×4 |
| SQ head register | +0x800900 +queue×4 |
| IPC header u64 | bits0..31=id, bits48..55=payload entry count, bits56..63=opcode |
| SQ payload | header 다음 count개의 little-endian u64; count=ceil(request_bytes/8) |
| CQ +0 | tail u32: firmware 생산 위치 |
| CQ +4 | head u32: 드라이버 소비 위치 |
| CQ +8 | 255개의 u64 entry; head가 가리키는 header부터 소비 |
| CQ available | `(tail +255 −head) %255`; count+1 entry가 모이면 전체 응답 소비 |
| opcode 0/1 | Pending id/opcode에 연결된 응답 |
| opcode 0x80 | payload 3개 u64의 PE 요청 DMA; peer::transfer 후 같은 id로 SQ 응답 |

`B/pe.rs:480 poll_one`은 tail/head를 volatile load한 뒤 Acquire fence를 실행한다.
opcode 0/1 응답은 Pending.output으로 복사하고 CQ head를 전진시킨다.
이어 pending slot을 해제하고 outstanding을 줄여 `:558 finish_pending`으로 전달한다.
finish_pending은 done=true를 Release로 공개하고 `__io_uring_cmd_do_in_task`를 등록한다.
uring_done_in_task는 userspace 버퍼로 응답을 복사한 뒤 `io_uring_cmd_done`을 호출한다.
opcode 0의 첫 payload i64가 음수이면 그 값을 커널 반환 코드로 전달한다.
expired Pending은 `:586 expire_pending`에서 TIMEOUT=-110과 group uncertain 비트를 설정한다.

## soft lockup의 직접 원인

`B/pe.rs:603 poll_pe_tasks`는 매 반복에서 poll_one과 시간 조회를 실행한다.
`:621`의 `Ok(false) && outstanding !=0` 분기는 `core::hint::spin_loop()`를 수행한다.
Pending 요청이 실행 중인 동안 이 분기는 CPU를 반복 점유한다.
완료를 읽은 `Ok(true)` 분기도 즉시 다음 반복으로 이동한다.
따라서 연속 NPU 작업 중 rngd-pe-pdma가 watchdog의 스케줄링 기회를 장시간 차지한다.

R의 `pe.rs:665 poll_pe_tasks`, `:683`은 같은 대기 분기에서
`usleep_range_state(1,5,2)`를 호출해 TASK_UNINTERRUPTIBLE 수면으로 CPU를 양보한다.
R의 `:46 set_ipc_timeout`과 `:837 enqueue`는 loader 인자 `ipc_timeout_ms`를 host deadline에 반영한다.
R의 `:710 init_timeout_field → :785 submit`은 명시한 timeout 값을
kind-0 init statement의 마지막 `u64 seconds +u8 instruction-cache` 중 seconds 필드에 반영한다.
따라서 resched, host deadline, firmware init timeout은 각각의 변경 축이다.

## 2026-09-28 실행 관측과 해석

원격 `/mnt/build/polytime-stage2-own-qwen-fxb-vm/serve.log`에서 첫 HTTP 요청 중
guest uptime 88.133928, 116.133928, 144.133928초에 CPU14 soft lockup 23/49/75초를 기록했다.
스택은 poll_pe_tasks +0x60f/+0x111과 `ktime_get_mono_fast_ns`였다.
다음 요청은 uptime 300.133928, 328.133928, 356.133928초에 CPU15에서 22/48/74초를 기록했다.
이 스택과 B의 대기 분기가 host completion 대기 루프의 CPU 점유를 직접 연결한다.

trace/goal2-first-response.json과 trace/goal2-warm-response.json은 각각 HTTP 200으로
48 prompt tokens, 1 completion token, `Here`, token id8420을 반환했다.
첫 요청 host 측 total time은 81.209초로 기록됐다. warm 요청도 HTTP 200을 완료했다.
이 결과는 두 요청의 전체 IPC 체인 완료를 보여준다.
같은 bb119814 모듈이 공식 Qwen을 약19 ms에 처리한 기존 VM 결과와 함께 보면,
긴 NPU 작업과 드라이버 CPU 대기 경보를 각각 다룰 근거가 생긴다.
모델 계산의 수치 의미와 kernel별 시간은 동일 요청의 공식 응답 및 실행 구간별 계측으로 이어간다.
한 HTTP 요청은 여러 Pending을 거치므로 HTTP 81초와 각 IPC deadline60초는 별도 시간이다.
현재 로그의 IPC deadline/late IPC 출력 건수는 0이다.

## DMA allocation warning order11

guest uptime146.545678초의 스택은 `__alloc_pages → __dma_direct_alloc_pages →
dma_direct_alloc → dma_alloc_attrs → transfer::Bridge::copy_user`였다.
R12=0xb는 order11, R15=0x401000은 페이지 정렬한 요청 크기를 가리킨다.
`B/transfer.rs:67`은 USER_BOUNCE_CHUNK=4 MiB를 설정한다.
`:645 copy_user`는 count=min(남은 길이,4 MiB), descriptor_offset=align32(count),
required=descriptor_offset+32로 coherent allocation을 요청한다.
count=0x400000이면 required=0x400020이며 페이지 정렬 크기는 0x401000이다.
4 MiB보다 32바이트 큰 연속 할당이 다음 buddy order로 올라가 8 MiB/order11을 요청한다.
커널 스택의 `__alloc_pages` 경고와 이 크기 계산이 일치한다.
`:88 Coherent::allocate`는 dma_alloc_attrs 결과가 null이면 -12를 반환한다.
`:660`의 fallback은 -12일 때 count를 절반으로 줄여 64 KiB까지 이어간다.
이 경고는 첫 HTTP 완료 직전 전송 경로의 연속 DMA 할당 시도다.
앞선 23/49/75초 대기 경보는 poll_pe_tasks 경로에서 발생했다.
두 경로의 스택·시각·메모리 크기를 구분해 원인을 기록한다.

## 읽기 재현 명령

```sh
ssh furiosa-npu-sandbox 'grep -n -E "soft lockup|IPC deadline|late IPC|POST /v1" /mnt/build/polytime-stage2-own-qwen-fxb-vm/serve.log'
ssh furiosa-npu-sandbox 'cat /mnt/build/polytime-stage2-own-qwen-fxb-vm/trace/goal2-first-response.json /mnt/build/polytime-stage2-own-qwen-fxb-vm/trace/goal2-warm-response.json'
ssh furiosa-npu-sandbox 'sha256sum /mnt/build/polytime-stage2-own-qwen-fxb-vm/stage/furiosa_rngd.ko /mnt/build/polytime-qwen-resched-init-timeout-module/furiosa_rngd.ko'
sed -n '478,628p' /mnt/build/polytime-npu-work/driver-latency-host-6.8/module-rust175-v4a-cdev/pe.rs
sed -n '665,690p' examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/qwen-host68-v4a-cdev-resched/module/pe.rs
sed -n '630,670p' /mnt/build/polytime-npu-work/driver-latency-host-6.8/module-rust175-v4a-cdev/transfer.rs
```

## PE 단계 시간의 서버 내부 수집

`/mnt/build/polytime-goal2-qwen/batched-request.log`의 확정값은 HTTP 200, total=79.472089초다.
각 PE 단계의 실제 시간은 아래 설정으로 생성되는 서버 trace에서 읽는다.
기존 `serve.log`의 IPC enqueue는 B/pe.rs:751 조건 `id<=8`로 초기 요청만 기록하며,
Pending.deadline은 timeout 판정용이다. task_id/query_entry별 경과시간은 서버 task span에서 얻는다.
`runtime/review/*/run.json`과 `root-trace/emu_pe.py:211`의 clock은
`(명령 순서, TUC 명령 수, clock-control 인자)`의 Unicorn 실행 기록이다.

[Furiosa 서버 계측 안내](https://forums.furiosa.ai/t/furiosa-llm/364)의 환경 변수를
`hack/polytime/furiosa-npu/run-stage2-own-qwen-fxb-vm.sh:104`의 guest chroot env에 넣는다.
현재 runner는 다음 설정을 사용하며, trace 9p mount를 host 디렉터리에 연결한다.

```sh
RUST_LOG=span=info TUC_PROFILE_LEVEL=info
FURIOSA_TELEMETRY_TARGET=telemetry_core,telemetry_sprinter
FURIOSA_PROFILER_OUTPUT_PATH=/mnt/build/polytime-stage2-own-qwen-fxb-vm/trace/mac-rows-profile.json
```

동일 `furiosa-llm serve --fxb ...` 실행 안에서 host scheduling과 device task 자료를 수집한다.
host span은 generator/npu_executor의 작업 제출·대기·sampling 구간을 포함한다.
device track은 `npuXpeY-Z`로 chip과 fused PE 범위를 표시한다.
b7 원형 ELF의 next-gen flow metadata는 target=`span::tuc`와
`device_name,cycle_begin,cycle_end,cycle_actual,span_start_sec/nsec,span_end_sec/nsec,stage_range`를 담는다.
host span의 wall time과 device cycle 필드로 CPU 대기와 NPU 실행을 각각 읽는다.
전체 요청 시간은 서로 겹치는 span의 시각과 의존 순서를 따라 해석한다.
기존 안내의 device label은 `Phase [batch,attention] layer:sequence`이며,
layer 0/1/2는 first/middle/last block, sequence는 분리 EDF 순서다. 현재 label은 실제 trace에서 읽는다.
EDF CSV를 선택한 별도 실행은 `TUC_PROFILE_LEVEL=info EDF_PROFILER_OUTPUT_PATH=.../trace/edf-profile.csv`를 쓴다.
Chrome JSON과 EDF CSV는 각각의 출력 모드로 실행한다. CSV의 `device,name,cycle`이 단계별 원자료다.
cycle→시간 변환은 해당 실행의 timestamp frequency와 연결한다.

## 자체 EDF의 device marker와 종료 출력

`contrib/polytime-fxb-compiler/src/edf.rs:22 ClusterTask::into_program`은 backtraces=None을 설정한다.
`contrib/polytime-machine-npu/src/model_binary/mod.rs:930 empty_backtraces`는 inner=[]와
max_profile_count의 Trace/Warn/Debug/Error/Info 각각 0을 직렬화한다.
현재 device emitter의 profile 검색 결과는 `isa.rs:979`의 DMA operand 비트 선언이다.
따라서 세부 kernel cycle 수집은 TUC marker와 UID 설명을 자체 EDF에 함께 공급하는 축으로 이어간다.
b7 원형 embedded C(file 7902600..7904600)의 do_profile은 조건 flag가 켜지면
`0x32000000+uid`를 queue에 쓰고 tail을 1 늘린다. uid=1은 일반 profile_count 상한과 별도로 처리한다.
set_profile_id의 queue word는 `0x38000000+uid|(context<<16)`이다.
file 8010693의 span_handle_t는 name 포인터, profile_uid, begin_cycle의 24바이트다.

SIGTERM은 `b7/furiosa_llm/server/app.py:408`의 Uvicorn graceful shutdown과
`:531 lifespan finally → :553 llm.shutdown → api.py:202 engine.shutdown`으로 이어진다.
계측 exporter는 정상 서버 종료에서 파일 출력을 마친다. 현재 runner는 TERM 뒤 5초에 KILL을 보낸다.
완료한 JSON 파일과 `Application shutdown complete`를 읽어 종료 출력 상태를 기록한다.

```sh
cat /mnt/build/polytime-goal2-qwen/batched-request.log
sed -n '930,942p' contrib/polytime-machine-npu/src/model_binary/mod.rs
rg -a -b -o 'TUC_PROFILE_LEVEL|EDF_PROFILER_OUTPUT_PATH|FURIOSA_PROFILER_OUTPUT_PATH|cycle_actual' /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
dd if=/mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so bs=1 skip=7902600 count=2000 status=none | strings -n 3
ssh furiosa-npu-sandbox 'ls -l /mnt/build/polytime-stage2-own-qwen-fxb-vm/trace/mac-rows-profile.json; tail -c 160 /mnt/build/polytime-stage2-own-qwen-fxb-vm/trace/mac-rows-profile.json; grep -n -E "shutdown complete|IPC enqueue|POST /v1" /mnt/build/polytime-stage2-own-qwen-fxb-vm/serve.log'
```
