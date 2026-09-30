# Vector RF reader 연결

기준은 공식 b7 `llm_native.cpython-312-x86_64-linux-gnu.so`와 Apache2 Qwen EDF다.
ELF 경로는 `/mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so`다.
전체 main 필드와 주소 환산은 `VECTOR_FIELDS.md`를 따른다.

| main 위치 | 크기 | 연결 |
|---|---|---|
| `0x448+i` | 1B, i=0..5 | reader0..4와 writer5의 module 번호 |
| `0x450+i` | 1B, i=0..5 | reader0..4 동작과 writer5 저장 동작 |
| `0x458+2*i` | 2B | 초기 RF index |
| `0x468+32*i` | 16B | 8축 limits |
| `0x478+32*i` | 16B | 8축 strides |
| `0x430` | 24B | clip_min mode와 FP32 scalar 3개 |

read byte는 bits0..1 동작, bit2 진행, bit3 index 갱신, bits4..5 접근 단위다.
공식 norm은 module `[13,14]`, read `[0x26,0x25]`를 연결한다.
공식 mid MLP main `0xfb50`은 reader4=FpMul0(13),writer5=SplitLayer(19)를 연결한다.
main44c/44d=13/19,454/455=23/02이며 앞 reader0..3은0이다. 23은 OperandRead,02는 OperandWrite다.
이 main의 clip_min 24B는0이며 clip_destination은 `0x4000`이다.

ELF `0x82f7e86`은 indexer_modules를 `0x82f91b0`의 6원소 배열 formatter에 전달한다.
배열 formatter는 원소마다 vtable `0xa811bf0`의 +24 슬롯을 호출한다.
RELA `0xa811c08`의 addend는 `0x82f9610`이고, 이 함수는 unsigned byte를 출력한다.
module 의미는 raw 번호와 실제 operand 공급·소비 주소를 함께 연결해 정한다.
별도 enum formatter3b35b50은 길이표787108·포인터표a639748를 raw*8로 읽는다.
raw13은 포인터a6397b0→문자열786c77의 FpMul0,raw19는a6397e0→786ca3의 SplitLayer다.
writer82e4f90는 module5/main44d·writeop455·base462·limits508·strides518을 쓴다.
reader4 base는 main460이다. writer formatter82e92e0은bits0..1만읽으며82ea2d0의 enum0/1/2=Nop/Write/OperandWrite를 쓴다.

```sh
objdump -d --start-address=0x82f7e40 --stop-address=0x82f7f40 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x82f91b0 --stop-address=0x82f9260 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
readelf -rW /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so | rg '000000000a811c08'
objdump -d --start-address=0x82f9610 --stop-address=0x82f9636 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
```
