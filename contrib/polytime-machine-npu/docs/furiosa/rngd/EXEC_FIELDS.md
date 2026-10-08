# TUC EXEC의 unit 선택

`contrib/polytime-machine-npu/src/compiler/isa.rs::TucCommand::execute`는 `((16<<25)|(context<<24)|(main_id<<16)|mask)`를 기록한다. `context`는 실행 문맥, `main_id`는 Main image, `mask`는 활성 SFR unit의 bitmap이다. LOADSFR은 image byte를 SFR에 배치하고 EXEC는 그 image의 지정 unit을 소비한다.

| mask bit | SFR 필드                          | 실행 unit                      |
| -------- | --------------------------------- | ------------------------------ |
| `0x003`  | Main `+0x20`의 fetch limits       | Main fetch·전송                |
| `0x004`  | Main `+0xa0`의 iteration limits   | DPE                            |
| `0x008`  | Main `+0x160` low nibble 1..5     | vector                         |
| `0x010`  | Main `+0xfa`의 양수 값            | tensor                         |
| `0x020`  | Main `+0x110`의 commit limits     | Main commit                    |
| `0x041`  | Sub `+0x10`의 fetch limits        | Sub fetch·전송                 |
| `0x080`  | Sub `+0xb0`의 limits              | register-file fetch            |
| `0x100`  | Sub `+0x83` high nibble과 `+0x84` | TRF row count                  |
| `0x200`  | Sub `+0x92` u16                   | vector register-file row count |

각 limits 배열은 u16 여덟 원소가 모두 양수이면 unit bit를 제공한다. DPE fetch·compute·commit mask는 `0x03|0x04|0x20=0x27`, vector 경로는 `0x03|0x08|0x20=0x2b`다. 설치 b7 ELF `0x82f1920`은 Main bitmap을, `0x82f2040`은 Sub bitmap을 산출한다. `pcmpeqw`·`pmovmskb`는 limits의 영 원소를 판별한다.

```sh
RNGD_ELF=/mnt/build/venvs/furiosa-llm-2026.4.0b7/lib/python3.12/site-packages/furiosa/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d -Mintel --start-address=0x82f1920 --stop-address=0x82f1994 "$RNGD_ELF"
objdump -d -Mintel --start-address=0x82f2040 --stop-address=0x82f20ae "$RNGD_ELF"
rg -n 'pub fn execute\(' contrib/polytime-machine-npu/src/compiler/isa.rs
```

명령 전체 bit 배치는 [TUC_DMA.md](TUC_DMA.md), SFR offset은 [SFR_FIELDS.md](SFR_FIELDS.md)를 따른다.
