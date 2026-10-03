# BF16 top-k heap 순서

`services/ai-inference/protocol/src/sampling.rs::sift_min`은 응답의 top-k 순서를 만든다. 확률 값과 순서키는 [BF16_ORDERED_SELECTION.md](BF16_ORDERED_SELECTION.md)에 있다.

`sift_min`은 `(token ordinal,BF16 probability bits)`를 최소 heap에 놓는다. 비음수 BF16 확률은 u16 bit 순서로 크기를 비교한다. heap의 씨앗은 ordinal `0..k`이고 두 자식의 확률이 같으면 왼쪽 자식을 택한다. 나머지 ordinal은 확률이 root보다 클 때 root를 교체한다. 확률은 순서키가 커질 때 같거나 커지므로, 순회는 64개 block마다 root 인코딩의 순서키를 넘는 키가 있는 block만 ordinal 순서로 비교한다. heap의 정렬 출력은 선택 토큰을 한 번 실은 순위 배열을 만든다. `k=0`이면 배열 길이는 0이다. 확률 BF16 저장 경계가 동률을 결정한다.

b7 native ELF `0x2b06354→0x2882350`의 `0x28823e0`은 확률·ordinal 쌍을 만들고, `0x28823ef..2426`은 heap을 구성한다. `0x2882480..24e3`은 root 교체, `0x2882540..2593`은 동률 자식 선택, `0x2882640..266c`는 정렬 출력이다. 응답 구성 `0x2b06454..646e/0x2b06541..65a2`는 선택 토큰과 나머지 순위를 채운다.

```sh
ELF=/mnt/build/venvs/furiosa-llm-2026.4.0b7/lib/python3.12/site-packages/furiosa/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x2882350 --stop-address=0x2882683 "$ELF"
objdump -d --start-address=0x2b0632b --stop-address=0x2b065b2 "$ELF"
```
