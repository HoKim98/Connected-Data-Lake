# RNGD FP32 divider와 RMS reciprocal

원형은 Qwen ZIP의 first EDF `7482236ed330efa3c9df12377cc7f3a5.edf`다.
PE payload는 EDF byte1753부터51712B이며 SPM은 payload 내부 byte주소다.
다음 주소는 main SFR의 상대주소다. 정수와 FP32 raw bits는 little endian이다.

ELF `79cb510..79cb68f`의 BinaryArgMode parser는
0=Mode01,1=Mode00,2=Mode10,3=Mode11을 구성한다.
sqrt 단계의 mode2는 scalar1을 왼쪽, sqrt 결과를 오른쪽으로 두어 역수를 낸다.
원형 softmax SPM8d90는 FPU mode1,RF 분모를 사용한다.
RMS의 별도 divider와 softmax FPU division은 각각 원형의 유닛 연결을 따른다.
별도 divider의 software 경로는 `82e21e0→GOT a8f4850→8361e70→8361ed0`이며 mantissa 정수 나눗셈을 쓴다.
`8361fb8..2007`은 `(mantissa_left<<25)/mantissa_right`와 residue를 구하고, mode0 table `9f4934→836202c`가 FP32 nearest-even을 구성한다.

## 원형 수치 분기

binary calculator `7dac8a0`은 op byte를 table `9d4bac`에서 읽는다.
raw21의 상대word는0x073d7ee4이며 target7daca90이 GOTa8eef78을 호출한다.
RELAa8eef78은82e21e0, RELAa8f4850은8361e70을 기록한다.
raw22의 상대word0x073d7ed5는7daca81의 `divss xmm0,xmm1`로 간다.
name formatter7e08940은 pointer a7fad20[21/22]·length9d7180[21/22]를읽는다.
raw21은rodata9d6c29의 `/`, raw22는9d70da의 `/fast`다.
두binary분기는7dac8bc..958에서입력subnormal을signedzero로바꾸고NaN을7fc00000으로정규화한다.
7daca99..ad6은출력에도같은subnormal·NaN경계를적용한다.

정상finite FP32의Mx/My는hiddenbit를포함한24bit가수이고Ex/Ey는8bit지수다.
8361fb8..fc6에서q=`floor((Mx<<25)/My)`와나머지를구한다.
q>=2^25이면mantissa=q>>2, 그렇지않으면q>>1이며지수는Ex−Ey+127−(q<2^25)다.
8361fd0..2007의정규화중간word가guardbit를보존한다.
836202c..2041은guard=1이고(remainder!=0 또는retainedLSB=1)일때가수를1올린다.
이식은정상finite FP32 nearest-even 나눗셈이며`divss`의round-nearest와수치규칙이같다.
normal결과경계·특수값은8361f13..f9a/8362056..2300의별도분기가처리한다.

FloatOp의DivF는enum13이며79068a0→table9b52a0[13]→7906ba5..bdd에서출력된다.
payload+1은7905fe0→GOTa8f1930→7e08810의BinaryArgModeformatter로간다.
FpDivOp의DivFformatter7906240..27c도같은BinaryArgModepayload를쓴다.
이것은두IR나눗셈의입력선택형을직접연결한다.
하드웨어FPU1/별도fp_div1에서각IR및binary21/22를선택하는producer연결은추가분해범위다.
현재수치결론은normal FP32 round-nearest경계이며SFR유닛선택은원형프로그램의연결을따른다.

자체 `native_scalar.rs`는 typed FP32 scalar expression을 대상으로 처리한다.
현재 scalar Div는 FPU mode1·scalar368을 사용하며 Sqrt는 FPU mode2를 사용한다.
Add→Sqrt는 FMA의 FP32 결과를 FPU2에 연결하고 후속 reciprocal은 별도 FPU1로 계산한다.
scalar를 첫 word에 넣고 나머지 word를0으로 채운다. fetch8B×4·한 commit packet의 첫 word를 반환한다.
별도 fp_div+clip Add 후보의32B 입력 구성은 같은 VM에서60.040073s에IPC deadline을 기록했다.
원형의 Buffering 입력폭·누적cycle·commit 연결은 `FETCH_FIELDS.md`의 직접 필드에서 이어 읽는다.
각 temporary의 후속 사용을 읽어 해당 값의 모든 사용이 연결된 연산에 모일 때 묶는다.

재현은 ZIP 원형과 ELF를 직접 읽는다.
```sh
unzip -p /mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/binary_bundle.zip 7482236ed330efa3c9df12377cc7f3a5.edf | dd bs=1 skip=1753 count=51712 status=none of=/tmp/qwen-first-pe.bin
od -Ax -tx4 -j $((0x9468+0x338)) -N $((0xe0)) /tmp/qwen-first-pe.bin
objdump -d --start-address=0x79cb510 --stop-address=0x79cb68f /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d -Mintel --start-address=0x7dac8a0 --stop-address=0x7dacb10 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d -Mintel --start-address=0x8361e70 --stop-address=0x8362300 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
readelf -rW /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so | rg '0a8eef78|0a8f4850|0a8f1930'
```
