# D2H host 목적지와 staging page

PLDA 채널의 D2H 속도는 host 목적지의 물리 연속성과, host·device 주소의 64 B 정렬 관계가 정한다. `benchmarks/rngd-d2h-dest-*`는 HBM 303872 B를 `RngdSession::download`로 경우마다 64회 옮기고 자체 모듈 io_metrics(SG START→STOP)와 호출 wall time을 읽는다.

| host 목적지                                   | 두 주소 mod 64 | START→STOP | 호출 wall  |
| --------------------------------------------- | -------------- | ---------: | ---------: |
| 2 MiB page(THP·`MADV_COLLAPSE`), 물리 run 1개 | 같음           | 19–25 µs   | 28–34 µs   |
| 섞인 4 KiB page 75개                          | 같음           | 61–66 µs   | 79–97 µs   |
| 2 MiB page                                    | 다름           | 102–106 µs | 110–118 µs |
| 섞인 4 KiB page                               | 다름           | 139–145 µs | 156–171 µs |

Guest 출력 버퍼는 guest allocator의 16 B 정렬과 4 KiB page 위에 놓인다. heap 배치가 build마다 정렬 관계를 바꾸고, 그 관계가 Gateway logits D2H의 전송당 70 µs와 136 µs 두 값을 정한다.

## Staging

`driver.rs::Staging`은 session마다 2 MiB page 4개(8 MiB)를 `MADV_HUGEPAGE`·`MADV_COLLAPSE`로 확보한다. `RngdSession::scatter`는 16 KiB 이상 D2H span을 staging의 `device 주소 mod 4096` 자리에서 받고, CQE 뒤 CPU 복사 한 번으로 지정 목적지에 옮긴다. staging에 남은 자리를 넘는 span은 목적지로 직접 간다. device 주소 순서로 앞 run의 끝에서 `STAGE_GAP`(4 KiB) 안에서 시작하는 span은 그 run에 들어간다. span 둘 이상의 run과 `STAGE_MIN` 이상 span 하나의 run은 staging에서 전송 하나로 받고, 각 span은 run 안의 자기 자리에서 목적지로 복사된다. 한 scatter의 합은 `STAGE_TOTAL`(4 MiB) 안에 남는다. Gateway 48 token 입력·16 token 생성 요청의 D2H는 16회 0.64 ms(전송당 40 µs, 복사를 더한 command wall 82 µs)다.

`STAGE_MIN` 이상 span이 2 MiB host page 하나 안에 놓이고, 그 page를 `MADV_COLLAPSE`가 huge page 하나로 답하고(`RngdSession::whole_huge`, page마다 답을 보관), 두 주소가 mod 64로 같으면, 그 span은 staging 없이 목적지로 바로 간다. `OWN_PAGES_BYTES` 이상 fresh port는 크기의 2 거듭제곱(최대 `OWN_PAGES_ALIGN` 2 MiB)에 정렬해 2 MiB page 하나 안에 놓이므로, logits 행은 표 첫 줄의 속도로 guest byte에 바로 내려간다.

```sh
rg -n 'struct Staging|STAGE_MIN|STAGE_BYTES|fn scatter' contrib/polytime-machine-npu/src/runtime/driver.rs
```
