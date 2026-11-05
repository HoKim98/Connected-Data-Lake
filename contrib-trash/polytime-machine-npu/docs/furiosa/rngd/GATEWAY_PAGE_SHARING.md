# Gateway page 공유

guest allocator는 장치가 기록하는 buffer와 host가 읽고 쓰는 buffer를 한 4 KiB page에 함께 놓는다. 보호 단위가 page이므로 그 page의 host 접근은 단일 단계나 D2H로 간다([GATEWAY_HOST_VISIBILITY.md](GATEWAY_HOST_VISIBILITY.md)). D2H는 대기열의 PE 실행 완료를 기다려 시작한다(`RngdSession::scatter`).

## 추적

`POLYTIME_HOST_VISIBILITY_TRACE=1`이면 단계마다 `Polytime host visibility step N: answer A call C page P guest G instruction OBJECT+OFFSET SYMBOL records [...]`가, work 응답마다 `Polytime hot pages after answer A: ...; pieces, bytes; by (page, stage, port, input)`가 나온다. `dladdr`가 AOT 객체와 offset을 주고, gateway 벤치마크 스크립트가 `nm`으로 symbol을 붙인다.

## Qwen guest의 공유 page와 배치 규칙

| 공유 위치                | 장치 기록          | host 접근                 | 배치 규칙                                                                                                       |
| ------------------------ | ------------------ | ------------------------- | --------------------------------------------------------------------------------------------------------------- |
| 층별 KV cache 할당 경계  | 이웃 cache 머리 행 | 해제 시 dlmalloc 경계 tag | `StageState::caches`가 24층 key, 이어서 24층 value를 `Vec<u16>` 한 할당에 둔다                                  |
| cache 꼬리와 logits 머리 | decode 제자리 행   | 선택·보고 순회            | `StageState::new`가 logits와 보고 상태(`Bf16Table::allocated`: heap, 목록, 표시, 지수 순)를 cache 앞에 할당한다 |
| prefill step buffer 사이 | prefill 출력       | 행 수가 바뀌면 해제       | `rows`가 step buffer의 행 수를 보관하고 다른 행 수에서 buffer를 교체한다                                        |

## 정책과 속성

- hot page 목록 범위는 work 하나다(`answered`가 비운다).
- 위 배치에서 answer 하나는 단일 단계 110회, 보호 변경 521회, fault 처리 1.36 ms를 쓴다(`benchmarks/rngd-qwen-gateway-*`).
- 보고 순회(`rank`)는 logits와 보고 상태 buffer만 쓰고, 응답 조각(`take`)은 logits를 가져온 상태에서 만든다.
- guest `infer`는 다음 단계(`Decode::begin`)를 낸 상태에서 보고 순회를 돌고 `Decode::finish`로 logits를 가져온다. logits page를 장치 기록 cache 행과 분리하는 배치가 이 겹침을 유지한다: page를 공유하는 배치에서는 logits 머리 page의 D2H가 다음 단계 전체를 기다린다(answer당 14회, 대기 86 ms).
