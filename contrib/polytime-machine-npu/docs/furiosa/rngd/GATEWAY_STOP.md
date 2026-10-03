# Gateway 종료와 장치 반환

`wasm-direct gateway`의 NPU 배치는 `OffloadModule`의 `Arc<Execution>`이 소유한다. 마지막 소유자가 내려가면 `Execution` → `Deployed` → `ResidentProgram` → `RngdSession` → `DeviceClaim::drop` 순서로 해제되고, `DeviceClaim::release`가 모듈 refcnt 0을 확인한 뒤 `delete_module`로 자체 모듈을 내린다([DEVICE_CLAIM.md](DEVICE_CLAIM.md)).

## 처리기 해제

watcher 디렉터리에서 `.poly`가 빠지면 `HttpServerPool::unregister`가 worker router의 handler를 지운다. handler와 그 work가 `Arc<OffloadModule>`의 마지막 소유자다.

`crates/wasm-direct/src/watcher.rs`의 watcher thread가 channel 쓰기 끝(`OwnedFd`)을 종료까지 소유하고, notify thread의 `EventHandler`는 그 descriptor 사본으로 event마다 `wasm_direct_core::try_block_on` 한 번에 보낸다. notify thread에는 자기 eDMA runtime이 0개다. VM에서 서빙 뒤 `.poly`를 지우면 모듈이 10.0 s 안에 내려간다(gateway block 3개 모두, `benchmarks/rngd-qwen-gateway-20261002T183159`).

## SIGTERM

`gateway.rs`는 main thread의 io_uring에서 `wasm_direct_core::signal::SignalFd::next`로 SIGINT·SIGQUIT·SIGTERM을 읽는다. 모든 thread가 세 signal을 막는다.

- page 보호의 SIGSEGV·SIGTRAP은 `signalfd_notify`로 signalfd 대기열을 깨운다. io_uring은 poll이 깨어난 READ를 다시 내고, 대기 signal 집합이 비어 있으면 READ가 -EAGAIN(-11)으로 끝난다.
- `crates/wasm-direct-core/src/edma/io_uring/io.rs::AsyncPipe::poll`의 -11 갈래는 새 `State`를 `self.task`에 두고 깨움 등록 0회로 `Poll::Pending`을 돌려준다. `State`는 자기 poll에서 SQE를 낸다. 그 뒤 이 READ의 SQE 제출은 0회다.
- 그 뒤 SIGTERM은 `ShdPnd`에 남고 main thread는 `io_cqring_wait`에 머문다. main ring fdinfo의 PollList는 accept 하나다.

| 관측 | 값 |
|---|---|
| core `SignalFd` 탐침, tgkill SIGUSR1 0·10회 | 300 ms 뒤 SIGTERM READ 완료 |
| 같은 탐침, 1000·100000회 | READ SQE 1회, CQE -11 1회, 이후 READ 제출 0회; 1 s timer가 매번 future를 깨운다 |
| VM gateway, 요청 뒤 SIGTERM | 30 s 뒤에도 실행, SIGTERM `ShdPnd`, accept 뒤 TCP 연결 1회도 같은 상태 |

변경 1 (`io.rs`): -11 갈래가 `self.submit()` 뒤 `cx.waker().wake_by_ref()`로 task를 깨워 다음 poll이 새 READ를 낸다. 변경 2 (`mod.rs::submit_abort`): 종료 때 AsyncCancel2 SQE가 `user_data(u64::MAX)`를 달아 `complete()`가 건너뛴다(user_data 0이면 slab task 0으로 읽혀 `num_running`이 3 → −2로 넘고 `submit_and_wait(cx, 1)`이 끝없이 기다린다). 둘 다 성역 crate의 사용자 허가 변경이다. NPU VM: 변경 1만이면 SIGTERM을 읽고 종료 0/2, 두 변경이면 9.96·10.62 s에 return code 0으로 종료 2/2, 모듈 내림(`benchmarks/gateway-sigterm-cancel-20261003T073536`).

측정: `benchmarks/rngd-qwen-gateway-20261002T155800`(SIGTERM 상태), `-20261002T164455`(fdinfo·TCP 연결), `-20261002T183159`·`-20261002T185327`·`-20261002T194410`·`-20261002T201522`(`.poly` 제거 뒤 9.8–10.7 s에 모듈 해제, SIGTERM 뒤 30 s에 kill).
