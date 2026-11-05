# Loop pass

continuation이 매 iteration 같은 row-written 정수 하나를 읽는 가장 바깥 loop(MoE의 hit expert 순회)는 그 trip을 capacity copy 또는 pass 하나로 compile한다.

- trace: deriving walk가 iteration마다 첫 event·allocation을 기록한다(`Captured`). trip decision과 pin(크기·count·저장 값)은 guard를, 제어 decision만 제어 범위(`controls`)를 좁힌다.
- 확장(`Walker::expanded`): iteration들의 event·allocation 수, 종류, base가 같다. 자기 allocation의 pin된 guard 정수 하나(extent c)가 iteration마다 다르고, 다른 field는 c 또는 iteration index k의 `ExtentLaw`를 따른다(주소 offset은 k 먼저, descriptor word·allocation byte는 c 먼저).
- capacity C: template operand가 모두 iteration·loop 앞 allocation 안에 놓이는 가장 큰 c(`LIVE_LIMIT`까지). copy 수 K: 제어 범위에 continuation을 차례로 적용해 빈 집합이 될 때까지의 iteration 수(`TRIP_COPIES`까지).
- copy: prefix, copy k마다 `Skip`(k ≥ 1: iteration k − 1의 continuation 밖이면 `Land`로)·`Live {source, capacity, events, fields}`·c = C의 template, `Land`, suffix. trip guard는 제어 범위, extent guard는 제어 범위 ∩ `..=C`.
- pass: k의 field가 모두 k의 일차식(`ExtentLaw::affine`)이고 descriptor word는 extent c만 따르며 continuation이 한 step씩 움직이는 trip 정수 구간 하나면 prefix, `Repeat {id, copies: K, slopes}`, `Live`·template(k = 0), `Again {trip, low, high, except, step}`, suffix다. slope는 (`Repeat` 뒤 event, relocation word·index word·place·pointer, step)이다.
- 형식: fixed-shape row가 extent row 앞에 선다. extent row는 원소별 row(축 하나), `Gemm`(A·Y 행 축), `Gather`·`Scatter`(index·data 축)다. 한 shape의 iteration(decode의 expert마다 1행)은 traced trip과 guard를 유지한다.

`Planned::passes`가 pass를 다시 도는 row로 만든다: loop 앞 pass word P(I32) = 0, trip word T = trip 정수 하위 word(`Convert`); relocation·store slope는 index P × step, 자리가 움직이는 정수(index·guard·`Live`)는 pass 위 `Convert`(source index P × step)로 고유 자리에 복사해 읽는다; pass 끝 P += 1, T −= step(`MapBinary`), `Again`은 T가 한 step 옮긴 continuation 범위 안이면 `Repeat`의 `Land`로 돌아간다(`rows::Step::Again`). pass가 닿는 place의 arena 구간은 loop 전체다.

pass 하나의 queue 대기는 셋이다: head 복사 뒤 slot을 읽는 gate 하나(slot 정수 모두가 첫 reader 앞 gate 하나를 나눈다), extent를 쓰는 row 뒤 첫 block `Skip`, `Again`. 그 뒤 block의 `Skip`은 앞 block의 `Skip` 뒤 step이 모두 extent를 그대로 두므로 `SETTLED`로 바로 읽는다([LOWER_RNGD](LOWER_RNGD.md) settled reads). landing gate는 `Again`이 비운 queue에서 돈다.

`Planned::live`가 `Live` 영역을 block으로 compile한다.

- allocation·guard·store·fixed row 뒤 block(`LIVE_BLOCK` 16행 둘, block encoding factor의 `Gemm`이 있으면 `LIVE_FUSED_BLOCKS` 8개, 그 뒤 두 배씩)마다 `Skip`(extent ≤ block 시작이면 영역 끝 `Land`로), mask(I32 iota < extent, `MapBinary` Lt), block으로 좁힌 extent row(축 extent, relocation offset)가 온다.
- mask 밖 위치: gather index는 `Select`로 0(table 첫 행), scatter source 행은 0이다.
- `onehot_adds`: BF16 행렬 table의 행을 따라 더하는 `Scatter`(목록 2개 이상)는 table 행 번호와 목록 하위 word의 `MapBinary` Eq, 1·0 `Select`, one-hot × source `Gemm`(BF16), table에 `MapBinary` Add다. 깊이는 `ONEHOT_DEPTH` 배수까지 0 one-hot 열과 0 source 행(`Fill`, source `Convert`)으로 채운다. 한 번 불린 행은 scatter와 같은 반올림 한 번, 여러 번 불린 행은 FP32 합을 받는다.
- arena: allocation은 첫 event부터 마지막 event까지 자기 byte를 갖고, 구간이 떨어진 allocation끼리 byte를 나눈다(`Planned::uses`).

```sh
rg -n 'fn expanded|fn expand_trips|fn affine' contrib/polytime-machine-npu/src/compiler/trace.rs
rg -n 'fn passes|fn live|fn onehot_adds|fn uses' contrib/polytime-machine-npu/src/compiler/lower/rngd/replay.rs
```
