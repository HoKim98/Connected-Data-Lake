# ResidentProgram의 chip worker와 private argv

`ResidentProgram::load`는 chip 수의 Rayon worker를 만든다. 각 worker는 자기 `RngdSession`과 ring을 사용한다. `execute_inner`의 chip별 의존 관계는 HBM 영 값 copy·HtoD, 모든 chip의 입력 barrier, 그 chip의 PE group task, 모든 chip의 task barrier, DtoH다. 공동 atomic flag는 입력·task 오류를 모든 worker에 연결한다. DMA descriptor가 참조하는 host 입력·출력은 실행 범위 전체에 살아 있다. chip 하나의 schedule은 호출 thread에서 실행한다([GATEWAY_HOST_VISIBILITY.md](GATEWAY_HOST_VISIBILITY.md)).

각 chip의 private task argv는 아래 배열이다.

```text
[constant_offset_or_0, 0, stack_offsets..., task_input_offsets..., task_output_offsets...]
```

Task tensor 주소는 `buffer.task_offset()+binding.offset`이다. Public 포트 배열과 private task 배열은 EDF `TaskTensorBinding`을 통해 연결된다. `stage.active_blocks`는 task의 물리 I/O 주소를, `stage.active_inputs`는 guest identity를 보관한다.

`submit_transfers`는 canonical io_uring 채널을 사용하고 묶음 크기를 1 GiB로 제한한다. `collect_downloads`는 public output과 mutable input의 대상 범위, chip 소유권, indexed 행 구간을 합친다. `download_result_spans`는 지정 byte 구간을, `download_output_range`는 출력 한 구간을 guest에 전달한다. `execute`는 장치 결과를 HBM에 보유하고 `invoke`는 public output을 guest에 전달한다. `download_mutables`는 같은 DtoH 경로에 mutable target을 지정한다. Copy byte 구간은 [RESIDENT_TRANSFERS.md](RESIDENT_TRANSFERS.md)에 있다.

```sh
rg -n 'fn execute_inner|fn collect_downloads|fn submit_transfers|fn download_result_spans|fn download_output_range|fn download_mutables' contrib/polytime-machine-npu/src/runtime/resident.rs
```
