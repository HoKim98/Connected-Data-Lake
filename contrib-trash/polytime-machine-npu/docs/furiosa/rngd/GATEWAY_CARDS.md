# Gateway 카드 배치

한 칩 stage의 파일 상수가 카드 한 장의 HBM을 넘는 배치는 `wasm-direct-dylib-polytime/src/offload/groups.rs::Groups`가 plan group 여러 개에 펼친다. group 수와 상수 배치는 warm-up 관측과 polylogy plan([DEVICE_CLAIM](DEVICE_CLAIM.md))에서 나온다.

| 단계      | 규칙                                                                                                                                      |
| --------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| 상수 순서 | `offload.rs::note_constants`: warm-up 힌트 호출마다 처음 이름 붙는 파일 상수(host 주소, byte, 호출 순번)                                  |
| task      | `offload/deploy.rs::tasks`: 새 상수를 부르는 호출 하나가 task 하나, 그 상수가 task 상수                                                   |
| plan      | `Namespace::plan`: 구간 DP가 task 순서를 구간으로 자르고 구간마다 group 하나, 구간 상수 ≤ class `device_bytes`                            |
| 적재      | group마다 `Backend::open`이 `ResidentProgram` 하나(모든 EDF stage), group별 thread                                                        |
| 상수 집   | plan assignment: 상수는 그 상수를 부르는 task의 group                                                                                     |
| 호출 카드 | `ResidentExecution::place`: 상수 byte가 가장 많은 카드, 상수 없는 호출은 장치가 쓴 입력을 가진 카드, 그 밖은 직전 카드                    |
| 쓰기 소유 | 호출이 쓴 출력·mutable 입력은 그 카드가 보유(`held`); 다른 카드 사본은 `invalidate`로 세대가 오른다, host가 바꾼 host-updated 입력도 같다 |
| 회수      | `download_*`·`download_pieces`는 보유 카드에서 D2H, 다른 카드의 호출은 host 사본을 올린다                                                 |
| 적재 비교 | `admission::live_constants`: replica 호출의 파일 상수 identity는 live guest 주소, 비교와 서빙이 같은 장치 사본을 쓴다                     |
| 첫 업로드 | `resident.rs`: 처음 보는 read-only 입력은 host 사본 없이 통째로 올라간다                                                                  |

GPT-OSS-120B의 plan은 warm-up 순서의 첫 구간(layer 0부터의 DecoderLayer)을 group 1에, 뒤 구간을 group 0에 둔다: decode bucket의 포착 호출과 서빙의 첫 prefill 호출이 group 1에서 돈다. runner는 `--available` 카드를 BDF 순서로 VM에 넘기므로 group 0은 VM의 첫 카드(`0000:01:00.0`), group 1은 둘째 카드다.

연속한 layer가 같은 카드에 있고, 카드 경계를 넘는 호출만 활성 행·KV 행을 host로 옮긴다. 각 EDF는 칩 하나에서 돌고, 카드 사이의 값은 host를 거친다.

각 카드의 PE bring-up은 [PE_CLOCK_RELEASE](PE_CLOCK_RELEASE.md)의 500 MHz clock·reset 해제 순서를 따른다.
