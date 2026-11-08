# Gateway 적재 조건·상주·FXB 캐시

Gateway는 정적 이식성 조건을 충족하는 힌트 콜리를 binding으로 연결하고, warm-up에서 관측한 bucket 중 장치 재실행이 완료되는 bucket을 NPU에서 실행한다. 나머지 bucket은 CPU 본문을 실행한다. 장치가 계산한 bit는 공식 serve의 출력과 대조한다(`examples/furiosa-npu-driver-rngd/runner` `experiment`).

## 정적 이식성 조건

`contrib/polytime-machine-npu/src/compiler/source.rs::SourcePlan::admissions`가 콜리 폐포의 `ClosureIssue`를 기록하고 issue 0개 콜리가 binding된다. `discover_for(image, Architecture)`가 힌트 대상 장치를 고른다.

| 항목                                                          | 기록 사유                           |
| ------------------------------------------------------------- | ----------------------------------- |
| `CallIndirect`, `FunctionAddress`                             | 장치 코드 공간 밖의 호출 대상       |
| `CallIndirectHost`, `EpipeRunHost`, `RuntimeWork*`, `Packet*` | host 서비스                         |
| `Atomic*`                                                     | host 스레드와의 일관성              |
| `DataAddress`                                                 | read-only 구간 밖의 relocation 주소 |
| 폐포 안의 아키텍처 요청                                       | 중첩 offload                        |

## 관측과 포착 (`offload.rs::observe`)

관측 단계의 binding은 CPU 본문을 실행하고, bucket마다 첫 호출을 trace하며 port 단위로 host 입력 byte를 포착한다. 힌트 호출 진입 지점은 바로 앞 힌트 호출의 관측 port(callee가 전체를 덮어쓰는 `Output`, `Mutable`)를 CPU 결과로 포착한다. 힌트 호출을 거친 guest의 첫 work 응답 지점(`lane.rs::answered`)이 warm-up 경계이며, `OffloadModule::answered`가 입력만 있는 포착을 버리고 배치 thread를 시작한다.

## 장치 재실행 (`offload/admission.rs::admit`)

1 MiB 이상의 입력 포착은 같은 host 범위에서 같은 byte를 담은 이전 포착과 사본 하나를 나눈다(`offload.rs::captured`): prefill과 decode stage가 함께 읽는 weight는 사본 하나다(Llama-3.1-8B의 16 GB weight가 bucket마다 한 벌씩 쌓이면 104 GB VM의 gateway가 적재 중에 OOM으로 끝난다). 입력·결과 포착을 모두 가진 bucket마다 별도 guest memory에 포착 입력과 그 memory 주소로 재배치한 인자 word를 놓고 서빙 경로 `execute`로 장치에서 두 번 실행한다. 파일 영역 입력은 live guest memory의 byte를 그 주소에서 그대로 읽는다(`execute_with`가 상수 port의 host 주소를 live identity로 두고, `classes::replica`가 그 영역을 비워 둔다): weight는 live guest memory의 한 벌로 남고, write watch가 첫 재실행부터 live 범위를 관측하므로 서빙의 첫 호출도 장치 사본을 그대로 쓴다. 두 번째 실행은 첫 실행이 남긴 상주 read-only 입력을 서빙과 같이 만난다. 두 실행이 완료된 bucket·class plan이 장치에서 서빙하고, 장치 오류·`Declined` 상태의 plan은 지워져 그 호출이 CPU 본문을 실행한다.

## Command schedule 조건

관측 단계의 `observe`는 bucket을 추적한 직후 그 plan에 `replay::schedulable`을 부른다. command schedule이 되는 plan의 호출은 그 안의 bound 호출을 덮는다. 나머지 callee는 모든 호출에서 CPU 본문을 실행하고, 그 안의 bound 호출은 각자 추적된다: 전체 decode step(`qwen2_model_0`)의 plan이 unit program 밖의 row를 담으면 layer callee(`qwen2_decoder_layer_0`)가 추적·배치된다. log는 그 plan이 남긴 form을 form마다 한 번, 첫 step 번호와 함께 적는다(`rows::compile`).

compile 전에 `offload.rs`가 stage plan마다 `replay::schedulable`을 부른다: 재생 plan의 모든 row를 unit program이 받아 static TUC command schedule 하나가 되는 plan만 compile되고, operator row 없이 store만 담은 plan(guest의 자료 구조 관리)과 나머지 plan은 같은 variant의 다른 plan과 함께 CPU 본문을 실행한다. 일치한 stage는 장치 호출 시간과 profile된 CPU 호출 시간을 log에 남기고 NPU에서 서빙한다. 서빙 단계의 call-site 진입은 서빙 stage가 없는 callee의 호출을 집합 조회 한 번으로 바로 CPU 본문에 넘긴다(`Deployed::served`, 적재 조건 뒤에 갱신).

| Qwen2.5-0.5B-Instruct, prompt 1024, decode 16, 한 card(npu:0:0-3)                 | 결과                                                                                                                                                                   |
| --------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| decode forward(24 layer와 LM head, replay 1805행, 16630 command의 segmented text) | 적재 비교 relative L2 1.86e-2(한도 `sqrt(1805/128)/64` = 5.9e-2), 장치 호출 13.2 ms                                                                                    |
| 1024-token prefill forward(replay 1829행, 230188 command)                         | 적재 비교 relative L2 3.44e-2, 장치 호출 353 ms; attention 곱(head마다 곱 하나, 128행 block마다 10 command 남짓)이 command의 71%                                       |
| 서빙(두 forward 모두 장치)                                                        | 요청 하나에 장치 호출 16번(prefill 1, decode 15), PE task 471 ms; 같은 guest의 CPU 본문 e2e 3120-3270 ms                                                               |
| gateway / official                                                                | e2e 696 / 192 ms(3.62배, 95% CI 3.57-3.67), TTFT 382 / 22 ms(17.3배), ITL 20.9 / 11.3 ms(1.84배, 95% CI 1.81-1.88); token id official과 3/4 일치, logprob 차 최대 0.73 |
| decode 호출 하나의 host 쪽                                                        | 입력 4.4 ms(fresh 상주 없이 KV cache 19.8 MB 업로드), 출력 2.3 ms                                                                                                      |

| Llama-3.1-8B-Instruct BF16, prompt 128, decode 16, 한 card(gateway npu:0:0-3, official npu:0:0-7) | 결과                                                                                                               |
| ------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| decode forward(32 layer와 LM head)와 128-token prefill forward                                    | 둘 다 TUC command schedule, prefill 적재 비교 relative L2 2.76e-2, 장치 호출 150 ms                                |
| 서빙                                                                                              | 요청 하나에 장치 호출 16번, PE task 939 ms(decode 52 ms 남짓); token id official과 4/4 일치, logprob 차 최대 0.080 |
| gateway / official                                                                                | e2e 2104 / 258 ms(8.16배, 95% CI 8.11-8.20), TTFT 219 / 24 ms, ITL 125.5 / 15.6 ms                                 |

official arm은 SDK 2026.3.0이 읽는 `Llama-3.1-8B-Instruct-v2026.3` artifact를 `--reference-model`로 받는다.

| Qwen2.5-0.5B-Instruct, prompt 128, decode 16, 한 card(gateway npu:0:0-7 기본 배치, official npu:0:0-3) | 결과                                                                                                                      |
| ------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------- |
| 적재                                                                                                   | 38 stage 모두 적재: Qwen2Model::forward 전체 stage가 decode 5.9 ms, 128-token prefill 14.8 ms, LM head 0.5 ms의 장치 호출 |
| 서빙                                                                                                   | 요청 하나에 장치 호출 32번(prefill 1, decode 15, LM head 16); token id official과 4/4 일치                                |
| gateway / official(중앙값)                                                                             | e2e 143.5 / 132.5 ms(같음, 95% CI 0.99-1.12), ITL 7.40 / 7.59 ms(0.973배, 우위), TTFT 33.6 / 18.6 ms(1.55배)              |
| 같은 stage를 한 cluster(npu:0:0-3)에 둔 배치                                                           | decode 10.2 ms, prefill 58.9 ms의 장치 호출; e2e 243.5 ms, TTFT 77.2 ms, ITL 10.96 ms                                     |

`benchmarks/rngd-qwen-gateway-*`, `benchmarks/rngd-qwen-profile-*`.

`benchmarks/rngd-schedule-gateway-*`, `benchmarks/rngd-integrate-gateway-*`.

## 상주와 FXB 캐시

`runtime/resident.rs::ResidentProgram::load`가 EDF 프로그램·상수·stack을 한 번 적재한다. `runtime/write_watch.rs::WriteWatch`가 ReadOnly 입력의 host 쓰기를 관측한다.

`offload/cache.rs::prepare_stages`의 wasm-direct-fs 디렉터리 `artifacts/stages/<.poly 객체 열쇠>/<stage 목록 sha256>/`는 장치 stage 집합 `device.json`, stage 결선 `stages.json`, `record.json`(실행 파일 기록)을 담는다. 뿌리는 gateway의 `--fs-root`, 그 밖에는 `$XDG_CACHE_HOME/wasm-direct-fs`(또는 `$HOME/.cache/wasm-direct-fs`)다. 같은 기록의 배치는 `compile::restore_offloads`로 표를 복원하고 loader는 FXB 객체 경로를 연다.
