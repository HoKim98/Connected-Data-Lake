# GPT checkpoint byte 위치와 resident 소유

공급 모델 디렉터리는 `/mnt/build/models/furiosa-ai/gpt-oss-120b`다. `model.safetensors.index.json`은 687개 tensor를 15개 shard에 배치하고 payload 합 `65,248,815,744`B를 기록한다. 각 safetensors 파일은 little-endian u64 header 길이와 JSON header를 앞에 둔다. Shard 00의 header는 4640B, shard 14는 6056B다. Tensor byte 위치는 `8+header_length+data_offsets[i]`로 계산한다. `services/ai-inference/gpt-oss-120b`가 쓰는 모델 crate의 `models/ai-inference/src/checkpoint.rs::Inventory`는 이 byte 범위, dtype, 논리 형상을 보관한다.

| tensor suffix         | dtype | checkpoint 논리 형상 |
| --------------------- | ----- | -------------------- |
| `gate_up_proj_blocks` | U8    | `[128,5760,90,16]`   |
| `gate_up_proj_scales` | U8    | `[128,5760,90]`      |
| `gate_up_proj_bias`   | BF16  | `[128,5760]`         |
| `down_proj_blocks`    | U8    | `[128,2880,90,16]`   |
| `down_proj_scales`    | U8    | `[128,2880,90]`      |
| `down_proj_bias`      | BF16  | `[128,2880]`         |

MXFP4 block의 마지막 16B는 값 32개를 싣는다. 공급 EDF Copy fragment는 up/gate block `[128,96,768,16]`, scale `[128,96,768]`, bias `[128,768]`, down block `[128,24,3072,16]`, scale `[128,3072,24]`, bias `[128,3072]`의 chip별 물리 축에 맞춰 byte를 배치한다. [GPT_RUNTIME.md](GPT_RUNTIME.md)는 각 port의 private argv와 cache 영역을 연결한다.

`checkpoint.rs::host_resident_budget`은 `/proc/meminfo`의 `MemAvailable:` KiB를 최대 8192B `pread`에서 읽고 1024를 곱한다. 요구량은 `payload+1GiB` = `66,322,557,568`B다. Budget이 요구량 이상이면 `checkpoint.rs::load_and_hold`가 687개 tensor를 tensor마다 한 번의 positioned read로 resident 버퍼에 읽고, `stage_model::Model::bind`가 tensor 주소와 byte 길이를 묶는다. Gateway는 각 읽기의 파일 범위로 weight port를 파일 상수로 분류한다([HINTED_DEPLOYMENT](HINTED_DEPLOYMENT.md)). `Inventory::close`는 읽기 뒤 guest fd를 닫는다.
