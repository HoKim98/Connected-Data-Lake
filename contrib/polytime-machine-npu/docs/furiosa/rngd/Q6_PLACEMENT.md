# Q6 호출 배치

`examples/lakehouse-q6` `/q6-fs`의 `q6_scan`(`marker::<Accelerator, arch::Npu, _>`)을 한 gateway build가 배치 정책마다 답한다(`benchmarks/q6-placement-*`, 카드 1장은 polylogy claim). 파일 50개, 6.0M 행(열 168 MB)과 60M 행(1.68 GB).

| 호출 1회                 | 6.0M               | 60M                |
| ------------------------ | ------------------ | ------------------ |
| operand                  | 3.36 MB            | 33.6 MB            |
| host kernel              | 0.084 ms           | 0.81 ms            |
| PE 코어 본문             | 2.2 ms (1.5 GB/s)  | 20.6 ms (1.6 GB/s) |
| launch                   | 0.025 ms           | 0.025 ms           |
| 열 upload (8.9–9.3 GB/s) | 0.37 ms            | 3.6 ms             |
| efficiency의 E           | 0.025–0.061        | 0.032–0.076        |
| 상주 열의 E = 1.1 경계   | 0.051 ms (66 GB/s) | 0.71 ms (47 GB/s)  |

- efficiency 배치는 블록마다 첫 실행 2회를 카드에서, 나머지 1298회를 host kernel에서 답하고, 질의 pass는 host 배치와 같은 구간에 든다(warm 0.99 [0.95, 1.03], 1.006 [0.999, 1.014]).
- 카드가 모든 호출을 답하면 warm 질의는 host의 17.4배·23.4배, cold 질의는 6.5배·8.7배다. cold 질의는 열 전체(168.4 MB, 1680.4 MB)를 올리고, warm 질의는 호출마다 bounds page 1개(질의당 0.21 MB)를 올리고 total 17 B를 내린다.
- 카드가 가진 page는 쓰기 보호되어, evict 뒤 다시 읽는 열이 page마다 쓰기 fault를 낸다(read 67 ms, 316 ms; host 배치 21 ms, 87 ms).
- upload 1회가 host kernel 호출보다 길어서, 카드에 없는 열의 E는 카드 본문 속도가 얼마든 0.23 이하다. 상주 열의 E가 1.1을 넘으려면 카드 본문이 operand를 47–66 GB/s로 읽어야 한다: PE 코어 본문의 29–43배, PE DMA(약 102 GB/s)의 범위 안이다.
- transfer 항은 카드에 없는 열을 호출마다 센다(질의당 169 MB, 1681 MB). host가 답한 열은 host 메모리에 머물므로, 빠른 카드 본문에서 결정이 카드로 옮겨 가려면 객체 key의 재사용 횟수로 upload를 나누는 항이 필요하다.
- 배치는 polylogy의 `E > 1` 승인을 따르고, 2의 거듭제곱 호출과 256 호출마다 측별 호출 수와 직전 E 한 줄을 낸다.
