# RNGD EXEC bitmap과 main 적재 순서

2026-09-28. 원형 ELF는 `/mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so`다.
first PE는 `/mnt/build/polytime-goal2-qwen/official-first-primary.bin`이다.
ELF `0x82f1920..1993`은 MainSFR에서 EXEC bitmap을 생성한다.
limits 활성 조건은 u16 원소8개가 각각 양수인 경우다.

| bitmap | 직접 입력 | 실행 연결 |
|---|---|---|
|0x003,bit0/1|main+0x20 fetch limits|main fetch·전송|
|0x004,bit2|main+0xa0 DPE iteration limits|DPE|
|0x008,bit3|main+0x160 low4 VRU IO source|vector engine|
|0x010,bit4|main+0xfa TPE enable|tensor engine|
|0x020,bit5|main+0x110 commit limits|main commit|
|0x041,bit0/6|sub+0x10 fetch limits|sub fetch·전송|
|0x080,bit7|sub+0xb0 limits|sub register-file fetch|
|0x100,bit8|sub+0x83 high4 OR sub+0x84|TRF write geometry|
|0x200,bit9|sub+0x92 u16 row count|vector register-file write|

```sh
objdump -d --start-address=0x82f1920 --stop-address=0x82f1994 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x82f2040 --stop-address=0x82f20ae /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0xe54 --stop-address=0xf64 /mnt/build/polytime-goal2-qwen/official-first-primary.bin
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0x2260 --stop-address=0x2630 /mnt/build/polytime-goal2-qwen/official-first-primary.bin
```
