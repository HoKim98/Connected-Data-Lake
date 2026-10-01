# GPT checkpoint byte 위치와 resident 소유

공급 모델 디렉터리는 `/mnt/build/models/furiosa-ai/gpt-oss-120b`다. `model.safetensors.index.json`은 687개 tensor를 15개 shard에 배치하고 payload 합 `65,248,815,744`B를 기록한다. 각 safetensors 파일은 little-endian u64 header 길이와 JSON header를 앞에 둔다. Shard 00의 header는 4640B, shard 14는 6056B다. Tensor byte 위치는 `8+header_length+data_offsets[i]`로 계산한다. `examples/ai-inference/gpt-oss-120b/guest/src/checkpoint/assets.rs::Inventory`는 이 byte 범위, dtype, logical shape를 보관한다.

| tensor suffix | dtype | checkpoint logical shape |
|---|---|---|
| `gate_up_proj_blocks` | U8 | `[128,5760,90,16]` |
| `gate_up_proj_scales` | U8 | `[128,5760,90]` |
| `gate_up_proj_bias` | BF16 | `[128,5760]` |
| `down_proj_blocks` | U8 | `[128,2880,90,16]` |
| `down_proj_scales` | U8 | `[128,2880,90]` |
| `down_proj_bias` | BF16 | `[128,2880]` |

MXFP4 block의 마지막 16B는 값 32개를 싣는다. 공급 EDF Copy fragment는 up/gate block `[128,96,768,16]`, scale `[128,96,768]`, bias `[128,768]`, down block `[128,24,3072,16]`, scale `[128,3072,24]`, bias `[128,3072]`의 chip별 물리 축에 맞춰 byte를 배치한다. `contrib/polytime-fxb-compiler/src/target_contract.rs`는 Copy byte stride와 mutable alias를 보존한다. [GPT_RUNTIME.md](GPT_RUNTIME.md)는 각 port의 private argv와 cache 영역을 연결한다.

`checkpoint.rs::host_resident_budget`은 `/proc/meminfo`의 `MemAvailable:` KiB를 최대 8192B `pread`에서 읽고 1024를 곱한다. `resident_requirement(payload)`의 식은 `payload+VOCAB*WIDTH*2+1GiB`이며 u64 checked arithmetic을 사용한다. `VOCAB=201088`, `WIDTH=2880`의 BF16 table은 `1,158,266,880`B, 요구량은 `67,480,824,448`B다. Budget이 요구량 이상이면 `stage_model::Model::load`가 resident 배열을 소유한다. 그 밖의 budget에서는 `StreamedPlacement`가 `Inventory`와 expert 접근을 소유한다. `Inventory::close`는 resident publication에서 열린 guest fd를 닫는다.
