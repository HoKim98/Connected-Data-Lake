# Vector RF module enum

공식 b7 ELF formatter `0x3b35b50`은 raw 번호를8배 해 아래 두 표를 읽는다.
길이표는 RO `0x787108`,포인터표는 RELA 대상 `0xa639748`이다.
main+448+i는 이 raw byte를 그대로 싣는다. slot i는 reader0..4와 writer5다.

| raw | 이름 | 문자열 VA | raw | 이름 | 문자열 VA |
|---:|---|---|---:|---|---|
|0|Branch|7844a0|16|ClipAdd|786c8e|
|1|LogicAnd|5d8120|17|ClipMax|786c95|
|2|LogicOr|786c2d|18|ClipMin|786c9c|
|3|LogicXor|5d8b10|19|SplitLayer|786ca3|
|4|LogicLshift|786c34|20|GReduceMul|786cad|
|5|LogicRshift|786c3f|21|GReduceAdd|786cb7|
|6|FxpAdd|786c4a|22|GReduceMax|786cc1|
|7|FxpLshift|786c50|23|GReduceMin|786ccb|
|8|FxpMul|786c59|24|ReduceAccTree|786cd5|
|9|FxpRshift|786c5f|25|WriteCache|786aa3|
|10|FpFma|786c68|26|FxpToFp|784505|
|11|FpFpu|786c6d|27|FpToFxp|784515|
|12|FpExp|786c72|28|Filter|786ab2|
|13|FpMul0|786c77|29|WriteVrf|5d86a8|
|14|FpMul1|786c7d|30|ConcatLayer|786ce2|
|15|ReduceFpDiv|786c83||||

MLP mainFB50는 reader4=FpMul0/OperandRead23,writer5=SplitLayer/OperandWrite02를 연결한다.
writer19는 같은 EXEC의 FP32 operand를 보존한다. 실제 RF 흐름은 `QWEN_MLP_FIELDS.md`에서 잇는다.
```sh
objdump -d --start-address=0x3b35b50 --stop-address=0x3b35cb0 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
readelf -rW /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so | rg 'a6397[4-ef]'
od -Ax -tx8 -j $((0x787108)) -N248 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
```
