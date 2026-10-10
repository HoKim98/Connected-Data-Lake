# Replay 공유 rewrite

`Planned`(`lower/rngd/replay.rs`)는 같은 바이트를 여러 번 옮기는 명령을 하나로 모으는 rewrite 세 가지를 모든 plan에 둔다.

- guard 원본(`forwarded_guards`): guard·skip이 읽는 arena temporary의 정수를 마지막에 쓴 row가 같은 encoding의 단순 복사 `Convert`(operand 둘, 단위 stride, 고정 offset 주소)이고 복사부터 guard까지 두 place가 그대로이면, guard는 복사가 읽은 원본 place·offset을 읽는다. `dead_stores`가 그 temporary의 store를, `dead_rows`가 복사를 뺀다.
- dense 사본(`dense_broadcasts`): elementwise 입력의 broadcast 축은 stride 0 축과 출력 축보다 짧은 길이 1 축이다. broadcast 축이 있고 가장 안쪽 걷는 축 stride가 1 밖인 입력은 distinct 원소의 dense `Convert` 사본을 읽고, 그 place가 다시 쓰이기 전까지 같은 view를 읽는 row는 사본 하나를 나눈다. 사본이 앞에 들어선 뒤 entry index의 copy(`entry_indices`)는 descriptor word와 relocation으로 제 row를 다시 찾는다.
- 공유 row(`shared_rows`): 같은 opcode·descriptor word·scale·입력 place의 row가 앞에 있고, 그 사이 입력이 그대로이며, 두 출력 모두 제 row만 쓰는 temporary이면 뒤 row는 빠지고 그 독자는 앞 row의 출력을 읽는다.

Qwen2.5-0.5B-Instruct의 rotary 사슬은 head 축 길이 1, stride 4인 cos·sin 표 view를 읽는다: view마다 사본 하나가 사슬 앞에 서고, stage PE profile에서 vector chain은 prefill 시간의 31%, decode 시간의 12%다(card 9e, p128 d16, `benchmarks/rngd-qwen-gateway-*`).

```sh
rg -n 'fn forwarded_guards|fn copied_integer|fn dense_broadcasts|fn shared_rows' contrib/polytime-machine-npu/src/compiler/lower/rngd/replay.rs
```
