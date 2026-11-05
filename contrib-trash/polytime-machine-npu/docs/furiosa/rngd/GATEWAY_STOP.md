# Gateway 종료와 장치 반환

`wasm-direct gateway`의 NPU 배치는 `OffloadModule`의 `Arc<Execution>`이 소유한다. 마지막 소유자가 내려가면 `Execution`, `Deployed`, `ResidentProgram`, `RngdSession`, held group의 `polylogy::Claim::drop` 순서로 해제되고, 그 release가 모듈 refcnt 0에서 `delete_module`로 자체 모듈을 내린다([DEVICE_CLAIM.md](DEVICE_CLAIM.md)).

## 처리기 해제

watcher 디렉터리에서 `.poly`를 지우면 `HttpServerPool::unregister`가 worker router의 handler를 지운다. handler와 그 work가 `Arc<OffloadModule>`의 마지막 소유자다. `.poly` 제거에서 모듈 내림까지 9.8–10.7 s다(gateway block 3개).

`crates/wasm-direct/src/watcher.rs`의 watcher thread가 channel 쓰기 끝(`OwnedFd`)을 자기 수명 전체에 소유하고, notify thread의 `EventHandler`는 그 descriptor 사본으로 event마다 `wasm_direct_core::try_block_on` 한 번에 보낸다. notify thread의 eDMA runtime 수는 0이다.

## SIGTERM

`gateway.rs`는 main thread의 io_uring에서 `wasm_direct_core::signal::SignalFd::next`로 SIGINT·SIGQUIT·SIGTERM을 읽는다. 모든 thread가 세 signal을 막는다.

- page 보호의 SIGSEGV·SIGTRAP은 `signalfd_notify`로 signalfd 대기열을 깨운다. 대기 signal 집합이 빈 상태에서 깨어난 READ는 -EAGAIN(-11)으로 끝난다. core `SignalFd`에 tgkill SIGUSR1 1000회 이상을 보내면 이 CQE가 나온다.
- `crates/wasm-direct-core/src/edma/io_uring/io.rs::AsyncPipe::poll`의 -11 갈래는 `self.submit()`으로 READ를 다시 내고 `cx.waker().wake_by_ref()`로 task를 깨운다. 이 깨움이 SIGTERM READ의 진행 조건이다: 깨움 0회 갈래는 SIGTERM을 `ShdPnd`에 남기고 main thread를 `io_cqring_wait`에 머물게 한다(main ring fdinfo PollList는 accept 하나).
- `edma/io_uring/mod.rs::submit_abort`의 AsyncCancel2 SQE는 `user_data(u64::MAX)`를 달고 `complete()`가 그 CQE를 건너뛴다. user_data 0은 slab task 0으로 읽혀 `num_running`을 음수로 넘기고 `submit_and_wait(cx, 1)`을 무한 대기에 둔다.

NPU VM gateway는 SIGTERM에서 종료까지 9.96–10.62 s이고 return code 0으로 끝나며 자체 모듈을 내린다(`benchmarks/gateway-sigterm-cancel-*`).
