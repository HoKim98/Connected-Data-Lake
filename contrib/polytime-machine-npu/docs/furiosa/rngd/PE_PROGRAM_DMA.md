# 상주 PE 프로그램의 SRAM 적재 DMA

2026-09-29. 자체 emitter는 `src/runtime/pe_bootstrap.rs::copy_program`이다.
원형 입력은 `/mnt/build/polytime-own-runtime/primary-peos-image.bin`이다.
좌표는 image-relative AArch64 PC다.

| PC | 직접 동작 |
|---|---|
|151dc..151f4|HBM 주소에 c000000000을 더하고 simple copy16178 호출|
|16190..16198|길이는 양수이며256의 배수|
|16270..16284|descriptor0..15=0; src+10,dst+18; sequencer+20/+50|
|14be8..14c48|limits0=bytes/256; limits1..7=1; stride0=256; 나머지 stride0|
|25aa0..25ae0|tail=c00048,head=c00050; queue=c00100+8×tail; 다음 tail=(tail+1)&31|
|18dd4..18e44|완료 tail=c00058; head부터 modulo32 소비|
|193f8..1940c|완료 소비 뒤 c00050에 head 게시|

```sh
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0x151ac --stop-address=0x15228 /mnt/build/polytime-own-runtime/primary-peos-image.bin
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0x16178 --stop-address=0x1631c /mnt/build/polytime-own-runtime/primary-peos-image.bin
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0x25a9c --stop-address=0x25b20 /mnt/build/polytime-own-runtime/primary-peos-image.bin
```
