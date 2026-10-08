# 모델 서빙 측정 규칙

`benchmarks/serve-*/reproduce.py`는 모델 디렉터리 하나를 데이터로 받아 arm, 요청, 장치 수를 탐침으로 정한다. 모델 이름, 차원, bucket 목록, 카드 수는 모두 모델 디렉터리, SDK, polylogy class에서 읽는다.

| 항목          | 입력                                                                                                       |
| ------------- | ---------------------------------------------------------------------------------------------------------- |
| 기준 artifact | `artifact.json`(SDK `NextGenArtifact.load_without_blob` 통과) 또는 SDK `fxb.show`가 읽는 `*.fxb`           |
| 칩 수         | 첫 EDF CBOR의 `binary_shape[0]` (`[칩, 칩당 cluster, 1, image]`)                                           |
| `--devices`   | artifact: `model.pipelines[].devices` 값의 합집합, FXB: `npu:0..칩-1`                                      |
| `-tp/-pp`     | FXB manifest `parallel_config`, artifact는 자체 값                                                         |
| prompt 길이   | `kv_cache_size=0` attention bucket 중 가장 긴 decode가 최대 attention 안에 드는 값, 기하 간격으로 최대 3개 |
| prompt 내용   | 모델 tokenizer로 `/usr/share/common-licenses/GPL-3`을 부호화한 id의 서로 다른 시작 창                      |
| 기준 ids      | transformers greedy: `model*.safetensors`, artifact 하위 shard 디렉터리 view(+index), 또는 hub id snapshot |

arm은 `official`(공식 모듈), `own-driver`(자체 모듈), `own-fxb`, `gateway`, `builder`, `reference`다. 공식 artifact가 탐침 밖이면 `fxb build`를 [FURIOSA_BUILDER](FURIOSA_BUILDER.md) 조건으로 실행하고 그 FXB를 두 모듈 arm에 쓴다. gateway arm은 `wasm-direct gateway --deployments`와 이 모델을 가리키는 배포 record가 있을 때 열린다.

## 실행 환경

NPU host는 polylogy lease로 칩 수만큼 VFIO 카드를 받아 q35 VM에 넘기고, VM 안의 `furiosa-llm serve`가 일반 process로 돈다. block마다 PCI function reset, 모듈 load, server 기동, 측정, 종료, unload 순서다. block 순서는 ABBA다.

## c=1 결정성

같은 artifact와 같은 모듈에서도 c=1 greedy 출력은 block 사이에 일부 요청에서 logprob와 token id가 달라진다. 4카드 EXAONE과 gpt-oss-20b의 두 번째 공식 block이 첫 공식 block과 다른 비율이 자체 모듈 block의 비율과 같다. token id 동등성은 두 번째 공식 block의 일치율과 함께 읽는다.

## 장치 상태

host가 부팅하면 공식 DKMS 모듈이 카드를 잡는다. polylogy `acquire`의 VFIO 전환은 `/sys/bus/pci/drivers_autoprobe` 쓰기에서 `WriteZero`로 끝나고, root의 `driver_override=vfio-pci`, `unbind`, `vfio-pci/bind`가 카드를 VFIO로 옮긴다.

```sh
python3 benchmarks/serve-*/reproduce.py --model /mnt/build/models/<org>/<dir> [--model ...]
python3 benchmarks/serve-*/reproduce.py --role synthesize --synthesize-from <dir> --synthesize-to <dir> --seed N
```
