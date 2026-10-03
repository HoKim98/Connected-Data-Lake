# EDF 체크포인트 상수와 mutable alias

공개 포트 계약은 [TARGET_CONTRACT.md](TARGET_CONTRACT.md)에 있다. 공개 포트 밖의 상수는 `{"constant_tensor":"model.layers.0.self_attn.k_proj.bias"}`처럼 checkpoint 이름으로 지정한다. `CheckpointCatalog`는 safetensors tensor의 dtype·shape·file span을 제공한다. 같은 이름은 하나의 linear-memory offset을 공유한다. 상수 arena 시작 주소는 source memory와 scratch 끝의 256-byte 정렬값이다.

EDF `copies`는 device tensor ID의 갱신 alias를, `nodes[].Copy`는 전송 동작을 나타낸다. Qwen decode의 갱신 관계는 `437→497`, `554→588`이고 각 쌍은 같은 block·offset·size를 사용한다. 공식 decode EDF의 task output은 weighted V 하나이고 갱신 id 497·588은 `io_block_map`에 있다. `updated_tensor_index=copies[device_tensor_index]`는 입력의 mutable 속성과 갱신 tensor를 결합한다. 자체 EDF writer(`polytime-fxb-compiler/src/edf.rs`)도 갱신 id를 입력과 같은 block 구간으로 `io_block_map`에 둔다.

## 원본 모델 좌표

| Qwen 역할 | EDF member |
|---|---|
| first T128 | `7482236ed330efa3c9df12377cc7f3a5.edf` |
| mid T128 | `b0377e65585f5c0f9658b0978b5ddf50.edf` |
| last T128 | `3aa4aab44071be8cb22388260eee3ea3.edf` |
| prefill A1024 | `d881ed2c7a76f4ec72ec0074ddfc2c9c.edf` |
| decode A1024 | `3476f596a0b1cfa91c102191cb3356d4.edf` |

원본 ZIP은 `/mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/binary_bundle.zip`이다. First/mid/last 공개 입력·출력 수는 `9/4`, `16/4`, `9/1`; prefill/decode는 `8/1`, `10/1`이다. 설치 b7 ELF의 `0x821e130`은 alias map을 읽고 `0x821e14f`는 descriptor mutable bit와 결합한다. `0x2796730`은 operand layout 길이와 공개 포트 합계를 대조하고 `0x2786b4b`·`0x2786b54`는 방향별 수를 읽는다.

```sh
RNGD_ELF=/mnt/build/venvs/furiosa-llm-2026.4.0b7/lib/python3.12/site-packages/furiosa/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d -Mintel --start-address=0x821e126 --stop-address=0x821e1a9 "$RNGD_ELF"
objdump -d -Mintel --start-address=0x27869e2 --stop-address=0x2786b5d "$RNGD_ELF"
rg -n 'updated_tensor_index|CheckpointCatalog' contrib/polytime-fxb-compiler/src
```
