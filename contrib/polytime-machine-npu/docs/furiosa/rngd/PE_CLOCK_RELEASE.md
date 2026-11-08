# PE clock 해제 주파수

RNGD의 PE clock·reset 해제는 PE 주파수 상한 500 MHz 아래에서 일어나고, 해제 뒤 운영 상한이 돌아온다. 관리 firmware의 NPU_INIT(`renegade_npu_init`, Image B `0x3703c4`)이 이 순서를 정하고, 자체 bring-up(`runtime/driver.rs::upload_bootstrap`)이 같은 순서를 따른다.

## 원형 순서

| 단계      | Image B 위치                 | 내용                                                                                |
| --------- | ---------------------------- | ----------------------------------------------------------------------------------- |
| 상한 낮춤 | `0x370514 → 0x371394`        | `renegade_npu_npufreq_max_freq_limit_set(pe, [0x7d2230]=500000000)`                 |
| NEC       | `0x370528/0x37053c/0x370550` | PE clock enable(`+0x10`), reset deassert(`+0x14`), NoC idle exit(`+0x2000/+0x2400`) |
| PEC       | `0x370560/0x370568`          | clock enable(`+0xc04 \|= 7`), reset deassert(`+0xc08 &= ~7`)                        |
| 상한 복원 | `0x370588 → 0x371394`        | `[0x838168]`(debugfs `npu_pe_max_freq`)                                             |
| 이후      | `0x370594..`                 | binning(`+0xc00`), PEC NoC idle exit(`+0xd20/+0xd28`), slice·TUC·tensor-DMA 설정    |

관리 명령 210은 `max_freq_limit_set(8=모든 PE, Hz)`, 211은 모든 PE 상한을 Hz로 돌려준다. 값 0은 firmware 기본 상한 `2147483 kHz`를 고른다. 상한은 `dev_pm_qos` 요청이라 카드에 남고, 모듈 sysfs `npu_clocks`가 PE 8개의 현재 주파수를 보인다.

## 자체 bring-up

`upload_bootstrap`은 group마다 명령 211로 운영 상한을 읽고, 명령 210으로 `PE_RELEASE_FREQUENCY`(500 MHz)를 건 뒤 raw 준비 ioctl(`native_boot::prepare`: hold, NEC·PEC clock·reset·idle 해제, binning word)을 내고, 읽어 둔 상한을 명령 210으로 복원한다. core release(`native_boot::start`)는 운영 주파수에서 일어난다.

| 해제 주파수        | 2.0 GHz 카드의 Qwen gateway                                                                                                | 측정                               |
| ------------------ | -------------------------------------------------------------------------------------------------------------------------- | ---------------------------------- |
| 운영 상한(2.0 GHz) | 첫 4-engine fused DMA_W 이후 lead TUC가 DMA tag WAIT에서 멈추고 한 sibling tensor-DMA가 busy(status 5)로 남는다; status 37 | `rngd-gateway-engines-*`           |
| 500 MHz            | stage 27개 admitted, 8개 CPU 본문, differential 70개 일치, token id 일치                                                   | `rngd-gateway-release-frequency-*` |

PE 상한을 1.7 GHz로 둔 카드는 해제 주파수와 독립으로 서빙한다(`rngd-gateway-frequency-*`). Pwrsense 오류(hardware error `0x4`)를 보고하는 카드는 firmware가 PE를 1.7 GHz로 운영한다(`rngd-card-clocks-*`); GPT `--fxb` profile에서 그 카드가 chip 0일 때 tick이 1.16–1.18배인 원인이 이 주파수 차이다.

```sh
rg -n 'PE_RELEASE_FREQUENCY|fn frequency_limit' contrib/polytime-machine-npu/src/runtime/driver.rs
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --adjust-vma=0xffffffc010000000 --start-address=0xffffffc0103704d0 --stop-address=0xffffffc0103705a8 /mnt/build/polytime-own-runtime/management-firmware/management-2026.2.2-arm64-image.bin
```
