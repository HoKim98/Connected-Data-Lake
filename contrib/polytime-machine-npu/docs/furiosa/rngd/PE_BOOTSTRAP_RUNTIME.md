# 자체 PE 부팅과 상주 태스크 실행

목표3의 host 세션은 `src/runtime/driver.rs`, frame은 `wire.rs`, AArch64 image는 `pe_bootstrap.rs`가 생성한다. 코드 경로는 자체 커널의 management/PDMA/PE node ABI에 연결된다. 부모 작업이 VM과 장치 실행을 소유한다.

## 직접 원형 주소

원형 b7 ELF는 `/mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so`다. 내부 첫 PEOS image file base는 `0xaa03be`다. image-relative `0x3e3b4`의 `pe/peos/src/ipc/control.rs` 문자열이 file `0xade772`에 있다. 정적 읽기 산출물 `/mnt/build/polytime-own-runtime/primary-peos-image.bin`의 앞 `0x45200` byte를 다음 명령으로 읽는다.

```sh
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0 --stop-address=0x68 /mnt/build/polytime-own-runtime/primary-peos-image.bin
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0x312b0 --stop-address=0x31740 /mnt/build/polytime-own-runtime/primary-peos-image.bin
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0x187c8 --stop-address=0x189c4 /mnt/build/polytime-own-runtime/primary-peos-image.bin
```

| 원형 PC | 직접 값/동작 |
| --- | --- |
| `0xc..0x40` | SCR_EL3=`0x480`, VBAR_EL1=`0x800`, CPACR_EL1=`0x300000`, CNTFRQ=`25000000`, SP_EL1=`0xe8000`, SPSR_EL3=`0x3c5`, ELR_EL3=`0x312b0`, ERET |
| `0x31340..0x3137c` | L1 table=`0x371000`, indices `[0x100,0x200)`, physical start=`0x4000000000`, step=1GiB, descriptor flags=`0x409` |
| `0x31634..0x316b4` | TTBR0/1=`0x370000`, MAIR=`0xff44`, TCR=`0x2b5983518`, SCTLR=`0x1005` |
| `0x1886c..0x188ac` | SQ bases `0x400000+1024*q`; tail=`0x800800+4*q`, head=`0x800900+4*q`, entries=127 |
| `0x188c8..0x18924` | CQ VA/PA=`0x5000200000`, tail at0, head at4, entries at8, entries=255 |
| `0x30530..0x306d4` | CQ window metadata writes start at `0x5000200800` |
| `0x18948..0x189b0` | PEC `0x800c10` control, tensor unit `0xc000000` reset, `+4` pulse and `+0x40` enable |
| `0x18990..0x189a4`,`0x1054..0x1070`,`0x1120..0x1138`,`0x11c4..0x11cc` | Task TUC counter=`0x0c000050`, tail=`+8`; `(tail−head)&15` calls hook with X0=0, then publishes observed tail as head |
| `0x18ddc..0x18e68`,`0x193f8..0x1940c` | Generic future FIFO=`0x00c00050`, head at0, tail at8,32 entries; separate address and consumer |

The CQ identity address follows L0 entry `370000[0]=371003`, L1 index `0x140`, physical `0x5000000000` plus `0x200000`. Management ID1 binds the host coherent IOVA through the device's outbound window. The ARM mapping uses the same identity address.

## 자체 image와 주소 공간

`emit_image()->Result<Vec<u8>,String>` emits90,112B of authored instructions and tables. `bind_image(image,chip,lead_pe,peer,peers,mask)` fills seven u32 words at image offset`0x400`: chip,lead PE,virtual peer,SQ queue=`peer*8+lead_pe`,virtual NPU ID=`peer`,peer count,PE mask. Each fused group receives one staged image and one open group node. A mask`0xf` uses`pe0-3`; a mask`0xf0` uses`pe4-7`.

| 자체 영역 | 주소/범위 |
| --- | --- |
| Permanent runtime | physical/virtual `0x200000`; startup copies the emitted image here |
| EL1 vectors | `0x200800`,16 entries of128B |
| Six MMU tables | `0x210000..0x216000`;40-bit identity address space, local0..4MiB normal noncached pages, global device blocks |
| Request frame | `0x2a0000`; retained until the matching CQ reply |
| Execution owner | `0x2b0000`; runtime SP/callee registers,queue pointers,peer completion slots |
| Task registry | `0x2c0000..0x2d0000`;4096 records of16B |
| Runtime stack | top=`0x2f0000` |
| Task image and stack | image at0;stack top=`0xe8000` |

EL1 starts FPCR=0 and FPSR=0. `native_task.rs::emit_image` selects FPCR=0 for source arithmetic and restores its caller value. The FPCR control image selects nearest-even and gradual underflow. PEOS raw-code scan over `[0,0x36600)` yielded0 FPCR/FPSR MRS/MSR words; the authored startup supplies both registers explicitly.

`Image::addr` encodes ADR with displacement=`label_offset−instruction_offset`. The initial low-address relocation jump adds BASE to `ADR(el3)`. Execution then uses PC=`BASE+el3_offset`; its `ADR(main)` yields `BASE+main_offset` for ELR_EL3. The local page tables retain identity mappings for taskPC0 and runtimeBASE2MiB. Kernel `pe.rs::start` selects `queue=peer::vid(chip)*8+mask.trailing_zeros()`. Host `set_peer_group` uses the same sorted-membership virtual ID and `bind_image` records the matching queue.

## Host ownership and wire

`RngdSession` retains management,8 channel files,cluster group files,io_uring,ATU and arena. `configure_window` uses packed ioctlN3/18B. `upload_bootstrap` uses ioctlN4/16B per group. The upload sets bit31 for the authored raw route. Group node open registers its lead PE's coherent CQ through management ID1 and starts it through `native_boot.rs`. `start_pe` then sends authored Init.

PTN0 frames carry `{magic:u32=0x304e5450,opcode:u16,flags:u16=0,task:u32,body_bytes:u32}`. R13`node.rs:919..1028` accepts PE URING cmd_op0 and its16B `{pointer,capacity:u16,input_len:u16,reserved}` descriptor. `pe.rs:980..990` queues outer opcode1;`poll_one:547..620` matches ID/opcode and copies the reply. The authored header mask`0xff00ffffffffffff` retains opcode1/ID and sets payload count2 for the16B PTN0 reply.

| Opcode | Body |
| --- | --- |
| Init1 | chip,lead PE,virtual NPU ID,virtual peer as4u32;timeout ticks and task-size limit as2u64 |
| Load2 | resident HBM address:u64,program bytes:u32,entry offset:u32;task ID1..4095 |
| Run3 | argc:u32,reserved:u32,argc×u64 slot offsets;argc≤122 |
| Reply | magic/opcode/flags/task/status:i32,16B total |

`load_task` records already uploaded HBM programs. `run_tasks` submits every cluster's lead request before awaiting a CQE. Resident code submits chips concurrently. Run copies the selected image to the local execution window, installs callbacks, invokes its entry with X0 pointing to slots and publishes the returned status. Uploaded HBM images,constant arenas and private tensor allocations stay resident for the session lifetime. Init48B/cap64 and Load32B/cap32 satisfy the kernel descriptor relation; Run retains capacity at least its complete input extent. The kernel vendor-Init timeout field recognizer requires request byte16=`0x80`; PTN0 Init places chip0..7 there.

SQ consumption waits for `count+1` entries, copies payload words and publishes head modulo127 after DSB. CQ publication waits for `count+1` free entries, writes header/payload and publishes tail modulo255 after DSB. Management ID1's coherent pages survive the PE worker and node lifetime. Kernel `pe.rs::stop` joins the worker and drains PE DMA before freeing its Running owner.

## 태스크 완료와 peer DMA

`0xfff88` selects the authored continuous-clock policy. `0xfff90` publishes a3-word opcode`0x80` PE DMA request. Its64B stack frame keeps X29/X30 at16/24 and DMA payload X0/X1/X2 at32/40/48. Kernel `PendingPeerDma` owns the linear transfer and sends a1-word SQ reply. The PE records its result and resumes a `(id|0x300)` wait. `0xfffc0` routes `(0x200)` to event processing and other return statuses to retained runtime SP/callee context. `0xffff8` holds the task interrupt hook;`0xfffa0` selects profile level0.

The embedded C task header at b7 ELF file`0x7a280b` names`0xfff80` as`uint64_t num_peers`;`0x7a2a85` names E0=`npu_vid`,E8=`pe_id`,D8=`npu_id`. The authored F80 value comes from host peer membership,`remotes+1`;D8 receives CONFIG chip. E0 receives the virtual NPU ID from CONFIG and Init. Original PEOS`0x76cc/0x76d8/0x76e8/0x76f4` writes D8/E0/E8/F80 from incoming chip,peer-list ordinal,lead PE and peer-count fields. Original profile callback C8=`0x2e550` writes `{X0,X1,TUC timestamp}` through hidden X8 and retains X0/X1; D0=`0x2e598` enters profiling whose enable byte`0x3bd1c` gates its work. Authored profile0 preserves the tuple boundary.

The original task's slot/callback contract is expanded in [TUC_COMPLETION.md](TUC_COMPLETION.md) and [PE_EMULATION.md](PE_EMULATION.md). Source task image generation is `contrib/polytime-fxb-compiler/src/native_task.rs`. The current implementation boundary includes EL3/EL1,identity MMU,SQ/CQ,Init/Load/Run,TUC FIFO,task return and PE DMA. Parent VM execution supplies the device completion result.

## 관리 부팅 이미지 계약

SDK3 primary ELF=`/mnt/build/polytime-goal2-gpt/sdk-2026.3-primary/llm_native.so`. VA`0x7e118e1..0x7e11920` copies raw PEOS file`0x98de0c`/`0x48000`bytes. VA`0x7e1192f..0x7e11971` copies file`0x9d5e0c`/`0xe05`bytes, starting with PEM certificates for RNGD Root CA and PERT image and ending with binary384B. VA`0x7e11995`→GOT`0xa29a710`→`0x80ad930` stores these two owned buffers. Their combined extent298,501B is the supplied SDK3 firmware transfer. b7 VA`0x86e0a43..0x86e0a54` selects raw file`0xaa03be`/`0x4b000`bytes for its separate loader contract.

The [official runtime design](https://raw.githubusercontent.com/furiosa-ai/furiosa-opt/main/furiosa-opt-rt/DESIGN.md) defines one firmware instance on a fused cluster's lead PE and a signed bootloader bound to its firmware image. [Public bootloader entry](https://raw.githubusercontent.com/furiosa-ai/furiosa-opt/main/furiosa-opt-rt/bootloader/src/main.rs) lines25..50 sets EL3/EL1 registers;lines67..83 define SQ/CQ;lines136..162 accepts a3-word boot request, authenticates/copies firmware and branches to`0x10008`. [Host Link](https://raw.githubusercontent.com/furiosa-ai/furiosa-opt/main/furiosa-opt-rt/src/device/engine/link.rs) lines86..105 stages the bootloader, configures the window and opens a fusion node;lines137..148 uses packed COPY_PE_FW. This public source exposes reset-vector initialization after management admission. Hardware reset/start register programming belongs to the management firmware boundary.

Parent actual raw90112B transfer succeeded for masks1/2/4/8. ID102 SQE=`[0x66,5,1,0,0x16000,0x1e700000,0xc0]` received CQE raw`0xffea0066`/status−22. Parent observed PE0 BAR2 local0/2MiB/8MiB as all`ff` at this boundary. This run ended at group-node management admission, preceding capability ioctl and PTN0 Init. The implementation now stages and opens a fused group once; signed admission and the direct hardware start service remain explicit execution prerequisites.

관리2026.3.0의 ID102 handler `361cbc`가 TEE 인증을 먼저 호출하고, `361cd4`가 raw image 초기화를 호출한다. TEE의 인증서 header 탐색과−22 변환, 관리측 NEC/PEcore/PEC 주소·bit 동작은 [MANAGEMENT_BOOT.md](MANAGEMENT_BOOT.md)에 재현 명령과 함께 둔다.

실제 장치의 ID113은2026.2.2를 돌려준다. 이 형상의 인증 호출은 SRAM 적재 `36e594→35d910`에 있다. 실제 가상주소·NEC/PEC/슬라이스 초기화·PE ATU 설정은 [MANAGEMENT_SFR.md](MANAGEMENT_SFR.md)에 둔다. `src/runtime/sfr.rs`는 자체 관리32bit transport와 매 부팅의 제어 pointer 해석을 구현한다.

```sh
objdump -d --start-address=0x7e118e1 --stop-address=0x7e1199b /mnt/build/polytime-goal2-gpt/sdk-2026.3-primary/llm_native.so
objdump -d --start-address=0x80ad930 --stop-address=0x80ad9c9 /mnt/build/polytime-goal2-gpt/sdk-2026.3-primary/llm_native.so
```

자체 raw 기동은 관리 SFR pointer로 NEC/PEC/슬라이스/TUC를 구성한다.
SPM pointer 배열은 Image+`836e08+24*p`, IPC는+`836ec8+24*p`다.
BAR4 staged bytes를 관리32bit 쓰기로 SPM에 적재하고 lead queue를 초기화한다.
관리 PEcore pointer로 reset을 해제하며 STATE+`a0`의 값1이 런타임 준비 상태다.
주소별 직접 결과와 현재 실행 경계는 [MANAGEMENT_SFR.md](MANAGEMENT_SFR.md)에 연결한다.

The PE file now retains a task reference before waking its IPC worker.
Every stop joins that worker and releases the retained reference. This keeps
the worker object alive through an earlier worker exit and the later file close.
The Linux7 implementation uses `furiosa_pe_thread_hold/release` in `pdma_user.c`.
