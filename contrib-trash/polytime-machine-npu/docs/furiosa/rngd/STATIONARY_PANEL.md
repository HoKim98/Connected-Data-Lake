# 가중치 상주 panel 명령 배치

[STATIONARY_MATMUL.md](STATIONARY_MATMUL.md) 형식의 panel 배치다. 원천은 `native_matmul/stationary.rs`·`row_copies.rs`다.

| 단계      | 배치                                                                                                                                                                                                                                                               |
| --------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| TRF       | Sub fetch [4 word, K/16, entry, mac], stride [8, 32, mac·2K, 2K]                                                                                                                                                                                                   |
| DPE       | fetch·iteration [2, K/16, 1, rows]; `acc_info=0x10010000\|K/16`; route 9                                                                                                                                                                                           |
| panel     | N%16=0. PE의 slice 몫 ⌈N/(pes·16)⌉을 64 slice 이하 panel 수로 나누고, panel마다 ⌈s/panel 수⌉를 8 slice 단위로 올린 몫을 준다. PE q는 panel의 min(n, 나머지 − q·n) channel을 맡고, channel 0인 PE는 빈 slot이다                                                     |
| runtime K | bucket 밖의 K(16의 배수, ≤1024)는 K=1024 template block을 SCM(region `0x8000`)에 복사하고 K 필드(Main flit·row stride·acc limit, TRF flit·stride·row 수, scalar)를 그 K로 덮어쓴 block으로 돈다. 출력 byte는 그 K로 컴파일한 본문과 같다                           |
| 입력      | row block(≤128 row)을 가장 큰 panel의 slice들에 복제한다. block batch는 입력을 게시하고 첫 panel의 TRF load가 입력 전송과 겹친다. 16 row 이상 block은 입력을 row part 4개(tag 16..19)로 싣고 첫 panel DPE가 part마다 SETSFR(fetch·commit base)와 EXEC으로 따라간다 |
| 출력      | slice packet을 row t의 slice t%64에 모으고, PE의 row run 전체(8 KiB 이하, 32 B 단위)를 fragment 하나로 Y에 쓴다(`run_fragment`)                                                                                                                                    |
| 출력 대기 | gather(tag 3)·rows>64(tag 6)·Y(tag 5)를 이 순서로 게시하고 다음 panel DPE 앞(tag 5)과 호출 끝에서 기다린다. panel descriptor block 셋을 돌려 쓴다                                                                                                                  |
| weight    | panel이 SRAM buffer `0x0`·`0x8000`을 번갈아 쓴다. 호출은 진입 직후 첫 panel weight를 tag 1로 게시하고, panel batch는 TRF 앞에서 다음 panel 또는 split-K part의 첫 panel weight를 게시한다                                                                          |
| image     | panel batch는 TRF image 네 조각(context 1)과 DPE Main(context 0)을 weight WAIT 앞에서 LOADSFR한다. 앞 panel의 pass는 batch 첫 명령 전에 끝나고 두 image의 SFR 범위는 서로 다르다. parted block의 첫 panel은 DPE step에서 part Main을 싣는다                        |
| SCM Y     | lead SCM의 Y line은 DMA 앞에서 `DC CIVAC`, DMA 뒤에서 `DC IVAC`를 받는다                                                                                                                                                                                           |

## Row copy

모든 channel이 slice S≤32개를 채우면 PE마다 panel 전체를 들고 PE끼리 row를 나눈다. 사본 g=p·C+c(C=64/S)가 row g·Q..g·Q+Q를 맡아 Y row run 하나로 쓴다. pass 하나는 row 수가 같은 사본만 돌리고 나머지 row는 다음 pass(사본당 1 row, lead부터)가 맡는다: lead slot이 빈 transfer의 WAIT는 다른 PE의 row 도착보다 먼저 끝난다. PE 몫 channel이 S≤32개를 채우면 PE끼리 channel을 나눈다.

```sh
rg -n 'PASS_ROWS|FULL_COPIES|fn ' contrib/polytime-machine-npu/src/compiler/native_matmul/row_copies.rs
```
