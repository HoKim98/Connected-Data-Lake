# 모델 서빙 측정 규칙

노드의 모든 측정은 `examples/furiosa-npu-driver-rngd/runner`의 `experiment`다(`--goal`, `--npus`, `--available`, `--model`, `--guest`). 목표 arm과 공식 arm이 같은 lease 카드에서 차례로 같은 streamed `/v1/completions` 요청(prompt token id)을 받고, 요청의 답(token id와 step마다 log probability의 IEEE-754 bit)을 bit 단위로 비교한다.

| arm          | 서빙                                                                         |
| ------------ | ---------------------------------------------------------------------------- |
| `official`   | 공식 모듈, 공식 serve, 공식 artifact                                         |
| `own-driver` | 목표 1: 자체 모듈 위 공식 serve와 공식 artifact                              |
| `gateway`    | 목표 3: `wasm-direct gateway`가 `--guest` PolyASM guest를 서빙, 자체 모듈 옆 |

카드 번호는 polylogy가 노드에서 조사한 PCI 순서다. `--available`은 run이 고를 카드 번호, `--npus`는 lease할 카드 수다(기본 모두). runner role은 `local`(build·전송), `node`(hardware lock, polylogy VFIO lease, VM 기동), `guest`(VM 안의 arm 실행)이다.

## 실행 환경

NPU host는 polylogy lease로 칩 수만큼 VFIO 카드를 받아 q35 VM에 넘기고, VM 안의 `furiosa-llm serve`가 일반 process로 돈다. block마다 PCI function reset, 모듈 load, server 기동, 측정, 종료, unload 순서다. block 순서는 ABBA다.

## c=1 결정성

같은 artifact와 같은 모듈에서도 c=1 greedy 출력은 block 사이에 일부 요청에서 logprob와 token id가 달라진다. 4카드 EXAONE과 gpt-oss-20b의 두 번째 공식 block이 첫 공식 block과 다른 비율이 자체 모듈 block의 비율과 같다. token id 동등성은 두 번째 공식 block의 일치율과 함께 읽는다.

목표 2의 gateway는 `PROFILE_CALLS`(64) 호출마다 한 번 lead PE의 stage profile pair를 PE window로 읽는다(`runtime/resident.rs`, 읽기 한 번 약 3 ms). 16 token work의 호출 안에 그 읽기가 들면 그 work의 ITL이 0.2 ms 늘어난다.

## 장치 상태

host가 부팅하면 공식 DKMS 모듈이 카드를 잡는다. polylogy `acquire`의 VFIO 전환은 `/sys/bus/pci/drivers_autoprobe` 쓰기에서 `WriteZero`로 끝나고, root의 `driver_override=vfio-pci`, `unbind`, `vfio-pci/bind`가 카드를 VFIO로 옮긴다.

```sh
furiosa-npu-driver-rngd-runner experiment --goal 1 --available 0,1,2,3 --model /mnt/build/models/<org>/<dir>
```
