# Scalar 비교·condition log·선택적 vector 쓰기

설치 b7 ELF의 scalar comparator `0x7e049d0`은 12-byte descriptor를 사용한다. Descriptor `+0`은 연산 tag, `+4`는 자료형, `+8`은 FP32 또는 정수 scalar bit다. RSI의 tagged stream 값은 high32에 수치를, low bit1에 FP32 선택을 담는다.

| 연산 경로 | x86 명령 | 계산 |
|---|---|---|
| FP32 Greater `0x7e04bfb..bfe` | `ucomiss xmm1,xmm0; seta` | stream > scalar |
| I32 Greater `0x7e04b35..b3b` | `cmp ecx,eax; setg` | stream > scalar |
| FP32 Equal `0x7e04a0c..a31` | equality compare | stream = scalar |

Stream iterator `0x6c5a921`이 tagged 값을 제공한다. `0x6c5a980..995`는 comparator 결과 AL을 condition setter에 보낸다. Setter `0x82e3020`은 log의 지정 bit를 지우고 boolean 값을 그 자리에 쓴다. Getter `0x82e2ff0`은 `bt`·`setb`로 지정 bit를 읽는다.

## Source predicate와 hardware tuple

Condition-vector calculator `0x78f1600`은 node+8의 item 배열, node+16의 개수, node+24의 polarity를 소비한다. Item 0은 무관한 log bit, 1은 참 bit, 2는 거짓 bit다. Polarity 1은 지정 bit 조건의 일치를 선택한다. VEPASS iterator `0x687b410..4d1`은 predicate가 선택한 cell의 `base+4×index`와 scalar word를 반환한다. 선택 집합 밖의 cell은 stream word를 유지한다.

| source 값 | hardware 필드 |
|---|---|
| item 1 | execution ID의 해당 bit 1, mask의 해당 bit 1 |
| item 2 | execution ID의 해당 bit 0, mask의 해당 bit 1 |
| polarity 1 | comparator Equal 2 |
| polarity의 반대 값 | comparator NotEqual 3 |

Lowerer `0x3ae8b75..ba0`은 polarity를 hardware comparator로 옮긴다. ID getter `0x78f0e90`은 item 1을, mask getter `0x78f1180`은 item 1·2를 bit 집합으로 만든다. Hardware predicate는 `(log&mask)==execution_id`다. Item 2가 bit0에 있으면 Equal2/ID0/mask1이다. Writer `0x8304bdd..c00`은 comparator를 mode byte1 low2에, ID를 byte3 low nibble에, mask를 byte3 high nibble에 넣는다. Source item과 hardware comparator는 각자 enum을 사용한다.

Operand selector `0x8306f80`의 pair-to-mode 표는 `[0,1]→0`, `[0,0]→1`, `[1,0]→2`, `[1,1]→3`이다. Logic evaluator `0x686cfc8..d08d`는 선택한 cell에 두 operand의 AND를 쓴다. Pair `[1,1]`과 scalar `c`는 `c&c=c`를 기록한다.

## GPT sampler의 temperature 분모

공급 GPT RC0 FXB의 `edfs/random_sample_sampler4.edf`는 PE image를 EDF byte 60에 둔다. Main SPM `0x1e160`의 Logic mode는 `+0x258=0x10000231`, FP32 scalar는 `+0x260=0x2edbe6ff`다. PE의 Branch mode `0x311`은 condition enable1, Float1, Greater3을 뜻한다. 따라서 log bit0은 `temperature>epsilon`이다. Equal2/ID0/mask1 predicate는 그 비교가 거짓인 cell을 선택하고 `[1,1]` AND가 epsilon bit를 쓴다. 유한 입력의 division 분모는 `max(temperature,epsilon)`이다.

Public temperature는 DMA로 SRAM `0xfd00`에 놓이고 Main Copy는 `0xfb00`에 둔다. SFR descriptor `0x136800000800fb00`은 `0xfb00`의 8 byte를 Main `+0x368` FPU scalar에 연결한다. [SAMPLER_THRESHOLDS.md](SAMPLER_THRESHOLDS.md)는 이 분모의 score scaling 관계를, [VECTOR_FIELDS.md](VECTOR_FIELDS.md)는 Logic·Branch offset을 설명한다.

```sh
RNGD_ELF=/mnt/build/venvs/furiosa-llm-2026.4.0b7/lib/python3.12/site-packages/furiosa/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d -Mintel --start-address=0x7e049d0 --stop-address=0x7e04c10 "$RNGD_ELF"
objdump -d -Mintel --start-address=0x78f0e90 --stop-address=0x78f171e "$RNGD_ELF"
```
