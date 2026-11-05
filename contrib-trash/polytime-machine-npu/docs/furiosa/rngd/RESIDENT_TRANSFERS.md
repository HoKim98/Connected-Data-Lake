# ResidentProgram의 Copy byte 구간

`contrib/polytime-machine-npu/src/runtime/resident.rs`는 EDF `CopyFragment`와 공개 tensor byte를 chip별 DMA descriptor, private task argv, guest 결과 byte에 연결한다. chip worker와 argv는 [RESIDENT_WORKERS.md](RESIDENT_WORKERS.md)에 있다.

## Strided Copy의 byte 구간

`regions(CopySlice {base,axes})`는 크기 0인 축을 빈 집합으로, 안쪽 stride가 누적 byte 길이와 같은 축을 연속 구간으로 만든다. 나머지 축의 주소는 `base+Σ(index_i×stride_i)`다. `pairs`는 source·destination의 같은 논리 byte 수를 짝짓고 인접 구간을 합친다. Host `(0,4),(4,4)`와 device `(16,8)`은 `(0,16,8)` 하나가 된다.

`host_transfers`는 HtoD에서 `host_pointer+host_offset`을 `dma_address(buffer.address+binding.offset+device_offset)`으로, DtoH에서는 반대 방향으로 연결한다. `mutable_prefix`는 공개 host 길이에서 Copy를 자른다. DMA descriptor 하나의 최대 크기는 1 GiB다.

`download_owners`는 높은 chip 번호의 host byte 구간에 우선권을 주고 낮은 번호 구간에서 겹침을 뺀다. Chip0 `(host0,device100,len8)`, chip1 `(host4,device200,len8)`은 chip0 `(0,100,4)`와 chip1 `(4,200,8)`이 된다. `disjoint_host_spans`는 chip worker의 독립 쓰기 범위를 구한다. 겹치는 범위는 chip 순서로 guest에 기록한다.

## Mutable 행과 guest byte

Deployment `mutable_indexed_rows`는 갱신 input ordinal을 I32 index input ordinal에 연결한다. Adapter는 guest의 논리 index로 갱신 byte 구간을 만든다.

```text
row_bytes = element_bytes × product(actual_dimensions[1..])
start = leading_bytes + row × row_bytes
```

Index −1은 빈 쓰기 집합이다. 다른 index는 활성 cache 행 범위에 속한다. 정렬·병합한 행 구간과 chip별 `downloads`의 교집합을 `clip_host_spans`이 계산한다. Copy `(host0,device256,len64)`와 갱신 `(host16,len8)`은 `(host16,device272,len8)`이 된다. Mutable scratch의 나머지 guest byte는 보존하며 선택 행 DMA만 덮는다. 정확한 bucket의 갱신 구간은 trace가 쓴 byte의 run이다: `Shadow::written_runs`가 buffer의 byte별 쓰기 bit에서 run을 모으고(`WRITTEN_RUNS` 개까지), `PortPlan::runs`가 port 순서로 합친 run을 `offload.rs`의 `changed`로 넘긴다. 그 run만 돌아오고, 같은 길이의 host 기록은 그 run만 받는다(`record_host_contents`). 할당과 generation은 [RESIDENT_MEMORY.md](RESIDENT_MEMORY.md), PLDA descriptor는 [PDMA_DESCRIPTOR.md](PDMA_DESCRIPTOR.md)를 따른다.

```sh
rg -n 'fn regions|fn pairs|fn host_transfers|fn download_owners|fn disjoint_host_spans|fn clip_host_spans' contrib/polytime-machine-npu/src/runtime/resident.rs
```
