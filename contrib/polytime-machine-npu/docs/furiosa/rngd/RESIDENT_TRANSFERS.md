# ResidentProgram의 Copy·task 실행

`contrib/polytime-machine-npu/src/runtime/resident.rs`는 EDF `CopyFragment`와 공개 tensor byte를 chip별 DMA descriptor, private task argv, guest 결과 byte에 연결한다.

## Strided Copy의 byte 구간

`regions(CopySlice {base,axes})`는 크기 0인 축을 빈 집합으로, 안쪽 stride가 누적 byte 길이와 같은 축을 연속 구간으로 만든다. 나머지 축의 주소는 `base+Σ(index_i×stride_i)`다. `pairs`는 source·destination의 같은 논리 byte 수를 짝짓고 인접 구간을 합친다. Host `(0,4),(4,4)`와 device `(16,8)`은 `(0,16,8)` 하나가 된다.

`host_transfers`는 HtoD에서 `host_pointer+host_offset`을 `dma_address(buffer.address+binding.offset+device_offset)`으로, DtoH에서는 반대 방향으로 연결한다. `mutable_prefix`는 공개 host 길이에서 Copy를 자른다. DMA descriptor 하나의 최대 크기는 1 GiB다.

`download_owners`는 높은 chip 번호의 host byte 구간에 우선권을 주고 낮은 번호 구간에서 겹침을 뺀다. Chip0 `(host0,device100,len8)`, chip1 `(host4,device200,len8)`은 chip0 `(0,100,4)`와 chip1 `(4,200,8)`이 된다. `disjoint_host_spans`은 chip worker가 독립적으로 쓸 수 있는 범위를 구한다. 겹치는 범위는 chip 순서로 guest에 기록한다.

## Mutable 행과 guest byte

Deployment `mutable_indexed_rows`는 갱신 input ordinal을 I32 index input ordinal에 연결한다. Adapter는 guest의 논리 index로 변경 byte 구간을 만든다.

```text
row_bytes = element_bytes × product(actual_dimensions[1..])
start = leading_bytes + row × row_bytes
```

Index −1은 빈 쓰기 집합이다. 다른 index는 활성 cache 행 범위에 속한다. 정렬·병합한 행 구간과 chip별 `downloads`의 교집합을 `clip_host_spans`이 계산한다. Copy `(host0,device256,len64)`와 변경 `(host16,len8)`은 `(host16,device272,len8)`이 된다. Mutable scratch의 나머지 guest byte는 보존하며 선택 행 DMA만 덮는다.

## Chip worker와 private argv

`ResidentProgram::load`는 chip 수의 Rayon worker를 만든다. 각 worker는 자기 `RngdSession`과 ring을 사용한다. `execute_inner`의 chip별 의존 관계는 HBM 영 값 copy·HtoD, 모든 chip의 입력 barrier, 해당 chip의 PE group task, 모든 chip의 task barrier, DtoH다. 공동 atomic flag는 입력·task 오류를 모든 worker에 연결한다. DMA descriptor가 참조하는 host 입력·출력은 실행 범위 전체에 살아 있다.

각 chip의 private task argv는 아래 배열이다.

```text
[constant_offset_or_0, 0, stack_offsets..., task_input_offsets..., task_output_offsets...]
```

Task tensor 주소는 `buffer.task_offset()+binding.offset`이다. Public 포트 배열과 private task 배열은 EDF `TaskTensorBinding`을 통해 연결된다. `stage.active_blocks`는 task의 물리 I/O 주소를, `stage.active_inputs`는 guest identity를 보관한다.

`submit_transfers`는 canonical io_uring 채널을 사용하고 묶음 크기를 1 GiB로 제한한다. `collect_downloads`는 public output과 mutable input의 대상 범위, chip 소유권, indexed 행 구간을 합친다. `download_result_spans`는 지정 byte 구간만, `download_output_range`는 출력 한 구간만 guest에 전달한다. `execute`는 장치 결과를 HBM에 보유하고 `invoke`는 public output을 guest에 전달한다. `download_mutables`는 같은 DtoH 경로에 mutable target을 지정한다.

```sh
rg -n 'fn regions|fn pairs|fn download_owners|fn clip_host_spans|fn execute_inner|fn collect_downloads|fn submit_transfers' contrib/polytime-machine-npu/src/runtime/resident.rs
```

할당과 generation은 [RESIDENT_MEMORY.md](RESIDENT_MEMORY.md), PLDA descriptor는 [PDMA_DESCRIPTOR.md](PDMA_DESCRIPTOR.md)를 따른다.
