# Gateway page 공유

guest allocator는 장치 기록이 걸친 buffer와 host가 읽고 쓰는 buffer를 한 4 KiB page에 놓는다. 보호 단위가 page이므로 그 page의 host 접근은 단일 단계나 D2H로 간다([GATEWAY_HOST_VISIBILITY.md](GATEWAY_HOST_VISIBILITY.md)). D2H는 대기열의 PE 실행이 모두 끝난 뒤 시작한다(`RngdSession::scatter`).

## 추적

`POLYTIME_HOST_VISIBILITY_TRACE=1`이면 단계마다 `Polytime host visibility step N: answer A call C page P guest G instruction OBJECT+OFFSET SYMBOL records [...]`가, work 응답마다 `Polytime hot pages after answer A: ...; pieces, bytes; by (page, stage, port, input)`가 나온다. `dladdr`가 AOT 객체와 offset을 주고, gateway 벤치마크 스크립트가 `nm`으로 symbol을 붙인다.

## Qwen guest의 공유 page (48 → 16 answer 하나)

| 공유 | 장치 기록 | host 접근 | 비용 |
|---|---|---|---|
| 층별 KV cache 경계 | 다음 cache 머리 행 | 해제 때 dlmalloc 경계 tag | 경계마다 3단계, 195단계 |
| `caches` Vec 머리 + 0층 cache 머리 | prefill 행 | 층마다 포인터 읽기 | 46–49단계 |
| 마지막 cache 꼬리 + `StageState::logits` 머리 | decode 제자리 행 | 선택·보고 순회 | 8단계 뒤 D2H |
| prefill step buffer 사이 | prefill 출력 | 행 수가 바뀔 때 해제 | 58단계 |

## 정책과 배치

- hot page 목록은 work 하나의 것이다(`answered`가 비운다). 프로세스 범위 목록에서는 67 page 중 47이 해제 때 달궈진 KV 경계이고 answer당 694조각 516 KB가 실린다. work 범위에서는 103조각 118 KB, 보호 변경 1422 → 878이다(`benchmarks/rngd-qwen-gateway-20261002T201522`).
- `StageState::caches`는 24층의 key, 그 뒤 value를 한 할당에 둔다: 단계 274 → 110, 보호 변경 878 → 521, fault 처리 2.30 → 1.36 ms(`-204016`).
- `StageState::new`는 host가 읽는 logits와 보고 상태(`Bf16Table::allocated`: heap, 목록, 표시, 지수 순)를 cache보다 먼저 할당한다. 보고 순회(`rank`)는 이 buffer만 쓰고, 응답 조각(`take`)은 logits를 가져온 뒤 만든다.
- guest `infer`는 다음 단계(`Decode::begin`)를 낸 상태에서 보고 순회를 돌고 `Decode::finish`로 logits를 가져온다. logits·보고 상태가 cache 다음에 놓인 구성(`-194410`)에서는 logits 머리 page의 8단계 뒤 D2H가 다음 단계 전체를 기다린다(answer당 14회, 대기 86 ms).
