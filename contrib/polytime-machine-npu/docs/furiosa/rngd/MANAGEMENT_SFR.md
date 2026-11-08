# PE group 제어 word

`runtime/sfr.rs::group_controls`가 `PeGeometry`로 fused PE group의 slice·TUC·tensor-DMA word를 만들고 bound image의 `CONFIG`에 싣는다. PE가 EL3 첫 단계에서 `pe_bootstrap.rs::publish_controls`로 자기 자원에 64bit store한다([DEVICE_CLAIM.md](DEVICE_CLAIM.md)). NEC·PEC·core u32 제어는 `guest/src/kmod/native_boot.rs`의 관리 명령 100/101이다.

## 물리 자원

관리 DTB `reg`의 PE `p` 물리주소는 아래 기준값에 `0x20000000*p`를 더한다. NEC는 전역 자원이다.

| 자원                  | 물리 base                     | 길이                   |
| --------------------- | ----------------------------: | ---------------------: |
| NEC                   | `0x80140000`                  | `0x4000`               |
| PE SPM / IPC          | `0x100000000` / `+0x400000`   | `0x380000` / `0x10000` |
| core / PEC            | `0x100600000` / `0x100800000` | `0x100` / `0x10000`    |
| tensor-DMA / TUC      | `0x100c00000` / `0x10c000000` | `0x400`                |
| slice / slice-control | `0x10e000000` / `0x10eff0000` | `0x410000` / `0x10000` |

## Word 값

`ordinal`은 mask의 물리 PE 오름차순 0 기반 위치, `count`는 group PE 수다. `fusion=ordinal|((ordinal>0)<<32)|((ordinal+1<count)<<33)`이다.

| 자원·offset                             | 값                               | 원형 관리 Image writer                   |
| --------------------------------------- | -------------------------------- | ---------------------------------------- |
| slice-control `+8`                      | `ordinal\|((count>1)<<32)`       | `0x36aba4→0x369574`                      |
| NEC `+0x2040/+0x2440`, tensor-DMA `+16` | mode 1에서 `1<<local` OR, `1`    | `0x36ad44→0x360ce0/0x369aa4`             |
| slice `+0x10000*i`, `i=0..64`           | spare 64, 나머지 logical `0..63` | `0x36abc0→0x3696f4`                      |
| slice `+0x308/+0x300`                   | spare 제외 `3→0`, `0xffff`       | Image B `0x370600→0x36ee94`              |
| TUC `+8`, tensor-DMA `+8`               | `fusion`                         | `0x36ac28→0x369904`, `0x36ac50→0x369ad0` |

Tensor-DMA endpoint는 물리 PE `p+4*bank`다. Silicon bank는 관리 Image B `+0x834250`, Image A `+0x833250`의 u32이고(Image 파일: [MANAGEMENT_PL330.md](MANAGEMENT_PL330.md)), mode는 config u64 배열(`+0x834210`/`+0x833210`)의 bits32..34, selector는 bits35..41이다. `ManagementBus::tensor_dma_setup`이 bank와 NEC offset·bit를 반환한다. Spare slice index는 prepare ioctl의 `reserved[8]`이다.

원형 u64 writer는 `DMB OSHST; STR X`(`0x36efd4`)이고 PE writer도 `STR X`다. 자기 자원은 PE local 주소(slice `0x0e000000`, slice-control `0x0eff0000`, TUC `0x0c000000`, tensor-DMA `0x00c00000`), bank 1 endpoint는 물리주소다. NEC clock/reset bit는 `1<<(cluster*5+local)`, idle bit는 `1<<local`이며 `native_boot.rs`가 소유한다.

```sh
rg -n 'group_controls|PeGeometry|tensor_dma_setup|fn nec' contrib/polytime-machine-npu/src/runtime/sfr.rs
rg -n 'publish_controls|PeControls|place_image' contrib/polytime-machine-npu/src/runtime/{pe_bootstrap,pe_window,driver}.rs
```
