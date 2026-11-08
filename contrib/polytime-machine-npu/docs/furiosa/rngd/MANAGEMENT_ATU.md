# 관리 CPU 명령 채널과 PE ATU

`runtime/management_atu.rs`는 관리 명령 100/101로 관리 Linux mailbox를 운용해 ELF64를 실행한다. TEE function 8은 PE ATU, function 10은 PE 실행 상태를 게시한다.

## Mailbox frame

Mailbox pointer는 Image B(`management-2026.2.2-arm64-image.bin`) `+0x834260`, Image A(`management-arm64-image.bin`) `+0x833260`이다. 관리 명령 128이 kind4 control(`≥0x62000`B)과 kind5 data(`≥0x1000`B) region을 준다.

| control offset | 메모리 형식                                           |
| -------------- | ----------------------------------------------------- |
| `0/4`, `8/12`  | SQ head/tail u32, CQ head/tail u32; index mask `1023` |
| `0x1000`       | SQE `{opcode:u32=12,command_bytes:u32,text:[u8;256]}` |
| `0x61008`      | CQE signed status                                     |

SQ tail은 `(tail+1)&1023`, kind5 data는 magic `0xf2542022`, `+4` byte 수, `+320` UTF-8 본문이다.

## Function 8 인수

`management_atu::prepare(mask,virtual_id)`는 `ManagementBus::atu_fusion_mask(mask)`를 읽어 `pe_bootstrap::emit_management_atu(mask,virtual_id,fusion_mask)`에 전달한다. bank0은 `fusion_mask=mask`, bank1은 `fusion_mask=mask<<4`다. 원형은 `0x36aaa4..0x36aabc`의 `CSEL`이다.

자체 ELF(machine `183`, entry `0x200080`, PT_LOAD `0x200000`)는 `/dev/tee0`에서 UUID `1b291ebe-6684-11ed-9bc1-e73b06831304` session을 연다. ioctl `0x8010a402`는 16B descriptor가 가리키는 56B open-session, `0x8010a403`은 152B invoke, `0x8004a405`는 session ID close다.

invoke packet의 function은 `8`, parameter count는 `4`, 각 32B VALUE parameter의 attribute는 `1`이다. 선택 PE `p`의 값은 `{p,fusion_mask,virtual_id,(popcount(mask)>1)}`이다. 자체 emitter는 mask의 set bit를 낮은 PE부터 순회하며 invoke packet `+32`의 첫 value를 `p`로 갱신한다. 원형 caller는 `0x36a9ac..0x36aac0`, invoke 작성은 `0x35d3bc..0x35d3e4`이고, function `7`은 `{physical PE,HBM address,byte length,0}` HBM window다(`0x35d224`). ELF stdout frame `PTATU S RRRRRRRR`은 단계 S와 반환값 R을 표현한다.

## Secure ATU PTA 명령

OP-TEE `secure_atu.ta`(`management-2026.2.2-optee.bin`, load base `0xc000000000`)의 invoke entry `0xc00001ed08`은 cmd id(jump table `0xc00007fbf0`)로 OATU·IATU·PE-ATU register를 운용한다. `secure_atu_init`은 secure MMIO를 iatu `0x80000000`(64K), oatu `0x80010000`(64K), pe_atu `0x80040000`(512K, PE마다 `pe<<16` block), cc `0x180000`(4K), gic `0x3fe00000`(1M)로 맵한다. Register helper는 `(value, offset)` 순서이고, PE-ATU helper `0xc00001ea3c`는 offset에 `pe<<16`을 더한다. PE-ATU entry helper `0xc00001ea44(pe,i,target,size)`는 `0x2000+16i`에 target lo/hi, size lo/hi를 쓴다.

| cmd           | 함수                          | parameter와 효과                                                                                                                                                                                                                                                                                       |
| ------------- | ----------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| 0/1, 2/3, 4/5 | iatu, oatu, pe_atu write/read | `{offset, value}`                                                                                                                                                                                                                                                                                      |
| 6             | pe_atu_default_setting        | combined cluster binning의 set cluster마다 PE `p`: `0x3008=0`, `0x1200=0`, `0x1100=p+9`, `0x1104=1`, entry 0..15 = `{(p+8)<<29, 512 MiB}`                                                                                                                                                              |
| 7             | HBM window                    | `{pe, base, size}`: `0x1008` base lo, `0x100c` `(base>>32)-0xc0`, `0x1010/0x1014` size; done byte `0xc0000a5eea+pe`=1                                                                                                                                                                                  |
| 8             | pe_atu_init                   | `{pe,fusion,virtual_id,multi}`: `0x20/0x24/0x38=1`; done byte가 0이면 HBM window `(multi?lowbit:pe)*0x17c000000+0xc020000000`, size `(multi?popcount:1)*0x17c000000`; done byte=0; entry i=`{0x40_0000_0000+i<<32, 4 GiB}`(i<16), entry virtual_id=`{0x1_0000_0000, 4 GiB}`; `0x3008=0x3ffff`; `0x0=1` |
| 9             | PE ATU 해제                   | `0x0=0`, `0x3008=0`, `0x38`, `0x24`, `0x20=0`                                                                                                                                                                                                                                                          |
| 10            | run 상태                      | `0x30`=enable, enable이면 `0x34=0x1ffff`                                                                                                                                                                                                                                                               |
| 13            | oatu_pe_conf                  | OATU `0x3000+16i`(i<8): PE host window(lo, hi, `+0xc`)                                                                                                                                                                                                                                                 |
| 14            | oatu_soc_conf                 | OATU `0x2000+16i`(i<32): SoC lookup                                                                                                                                                                                                                                                                    |
| 15            | oatu_p2p_conf                 | OATU `0x1000+16i`(i<16): peer PCI address lo/hi, `+8`=2(translated 0)                                                                                                                                                                                                                                  |
| 16            | oatu_default_slave_set        | default slave reg `(vf+0x100)<<3`                                                                                                                                                                                                                                                                      |

PE 주소 창 i(`0x80_0000_0000+i<<32`, i<16)는 PE-ATU entry i로 번역된다. Entry virtual_id는 local PE 공간 `0x1_0000_0000+pe<<29`을, 나머지 entry는 SoC 주소 `0x40_0000_0000+i<<32`를 거쳐 OATU p2p entry i(peer BAR)를 가리킨다. self/peer PE slice window 주소식은 [TUC_DMA.md](TUC_DMA.md)에 있다.

관리 kernel `doorbell_req_work`(`0x360de4`, jump table `0x514c78`)는 host admin ID를 이 명령에 잇는다.

| admin ID | 관리 kernel 함수                                                                                                                                  | PTA  |
| -------- | ------------------------------------------------------------------------------------------------------------------------------------------------- | ---- |
| 0        | `renegade_pe_atu_set_hbm(mask,base,size)`                                                                                                         | 7    |
| 1        | `renegade_oatu_pe_conf(pe, IOVA lo, hi, fn)`: 자체 module의 PE CQ 등록                                                                            | 13   |
| 2        | `renegade_oatu_soc_conf`                                                                                                                          | 14   |
| 3, 5     | `renegade_oatu_p2p_conf`; ID 5 `{vid,nnpu,translated,BAR2,BAR4}`는 entry vid=BAR2, entry `nnpu+each*vid..`(each=`(16-nnpu)/nnpu`)=BAR4 4 GiB 조각 | 15   |
| 6        | `renegade_oatu_default_slave_set`                                                                                                                 | 16   |
| 102, 103 | `renegade_npu_init(mask,vid,size,addr)`, `renegade_npu_deinit(mask)`                                                                              | 8, 9 |

관리 kernel은 PE마다 owner word(`0x838178+pe*0x30+12`, 빈 PE는 `-1`)를 둔다. 102가 owner를 기록하고 103이 `-1`로 되돌린다. `renegade_pe_atu_set_hbm`(`0x35d084`, admin 0)은 mask의 PE마다 `renegade_npu_is_pe_in_use`(`0x36ff60`)를 호출해 owner가 남은 PE에서 `-16`을 반환하고, 공식 module은 이를 `pe atu command failed. -16`으로 기록한다. 103 없이 끝난 VM의 owner는 PCI function reset 뒤에도 남는다. 자체 module의 `peer.rs::program_atu`와 `pe.rs` NPU_INIT은 `-16`에 mask의 103 한 번과 재시도로 owner를 회수한다. host가 5 s 상한에서 `-110`으로 끝낸 102도 firmware 안에서 끝까지 진행해 owner를 남긴다. owner word는 관리 명령 100으로 읽고(`sfr.rs` `state` field), 공식 module의 관리 ioctl `0xc0f84e02`로 보낸 103이 남은 group을 해제한다(`examples/furiosa-npu-driver-rngd/runner/src/experiment.rs::release_owners`). 관리 Linux의 `/sys/kernel/debug/renegade/npu/show_npu_status`는 PE마다 occupied·npu_pe_ids·주파수를 관리 kernel log에 쓴다.

`renegade_pe_atu_init`(`0x35d224`)은 cmd 8만 호출하고, `renegade_npu_init`의 PE loop가 `{physical pe, bank?mask<<4:mask, vid, hweight>1}`로 부른다. `delayed_furiosatop_reinit`은 부트·reinit마다 cmd 6을 combined cluster binning(`0x834210`)으로 게시한다. 자체 `emit_management_atu`의 cmd 8 인수는 이 원형과 같은 순서·bank 규칙을 따른다.

## ATU dump

관리 rootfs의 `sdevmem {iatu,oatu,peatu,cc,gic} {offset(hex)} [count]`는 secure ATU register를 TEE로 읽는다. 실패한 호출의 PE report(`driver.rs::boot_report`)는 카드의 `atu_state` 레코드, `management_atu::dump_atu`의 OATU `0x0/0x1000/0x2000/0x3000`·IATU `0x0`·group PE마다 PE-ATU `0x0/0x1000/0x1100/0x1200/0x2000/0x3000`, `sfr::ManagementBus::engines`의 PE마다 tensor-DMA register(관리 mapping table `0x838120`, 2026.3 `0x837078`) 값이 있는 word를 싣는다([DEVICE_RECORD](DEVICE_RECORD.md)). OATU p2p table은 마지막 peer group의 peer BAR 주소와 비어 있는 자기 vid entry를 보관한다.

관리 kernel symbol과 OP-TEE 명령은 `vmlinux-to-elf`·`kallsyms-finder`로 복원한다.

```sh
kallsyms-finder /mnt/build/polytime-own-runtime/management-firmware/management-2026.2.2-arm64-image.bin > mgmt.syms
vmlinux-to-elf /mnt/build/polytime-own-runtime/management-firmware/management-2026.2.2-arm64-image.bin mgmt.elf
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --adjust-vma=0xc000000000 /mnt/build/polytime-own-runtime/management-firmware/management-2026.2.2-optee.bin | sed -n '/c00001ed08/,/c00001fa40/p'
```

## Function 10과 ELF 적재

`pe_bootstrap.rs::emit_management_run(mask,enabled)`은 같은 TEE session·ioctl frame으로 function `10`을 게시한다. 네 parameter attribute는 `[1,1,1,0]`, 값은 `{physical PE,enabled,0,0}`이다. `management_atu::set_run`은 `PTRUN S RRRRRRRR` 응답을 받는다. Image B의 enable 호출은 `0x370848→0x3730f0→0x35d300→0x35c420`, disable 호출은 `0x370204→0x373150→0x35d300`이다. `start_pe`가 enable, `stop_pe`가 disable을 게시한다.

ELF upload는 관리 명령 12의 base64 분할 전송, 관리 Linux의 `base64 -d`, `chmod 700`, 실행, 실행 파일 삭제로 구성된다. CQ poll 간격은 1 ms다. 적재 순서는 [DEVICE_CLAIM.md](DEVICE_CLAIM.md)에 있다.

```sh
rg -n 'atu_fusion_mask|tensor_dma_setup|fn prepare|fn set_run|execute_image_steps' contrib/polytime-machine-npu/src/runtime/{sfr.rs,management_atu.rs}
rg -n 'emit_management_atu|emit_management_run|0x8010_a403' contrib/polytime-machine-npu/src/runtime/pe_bootstrap.rs
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0x36a9ac --stop-address=0x36aac4 /mnt/build/polytime-own-runtime/management-firmware/management-arm64-image.bin
```
