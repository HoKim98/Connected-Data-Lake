# 단일 RNGD 커널 모듈의 빌드·장치 소유권

입력은 `examples/furiosa-npu-driver-rngd/guest/src/kmod`의 단일 모듈 소스다. `runner/src/main.rs::Layout`은 repository·work·target·kernel release를 받는다. `toolchain.rs`는 지정 kernel의 header·Rust crate·compiler를 배치하고, `shim.rs`는 freestanding `x86_64-unknown-none` staticlib를 만든다. Rust 옵션은 `panic=abort`, `relocation-model=static`, `-Z plt=yes`다.

`shim.rs::fold`는 `nm --defined-only -g`가 반환한 export symbol을 `ld -r -u <symbol>`에 전달해 `wdcshim.o`로 접는다. `kbuild.rs::build`는 canonical Rust·C 소스와 그 객체를 kbuild에 전달한다. Makefile의 모듈 구성은 아래와 같다.

```make
obj-m += furiosa_rngd.o
furiosa_rngd-y := main.o bar_dmabuf.o pdma_user.o wdcshim.o
```

`runner`의 `--work-dir`, `--target-dir`, `--kernel-release`는 각각 kbuild 객체, freestanding target, 모듈 ABI 입력을 지정한다. 출력은 `<work-dir>/module/furiosa_rngd.ko`다. 모듈 이름은 `furiosa_rngd`, 라이선스 표기는 GPL, DMA-BUF namespace는 `DMA_BUF`다.

| 구현                   | 소유 객체                                |
| ---------------------- | ---------------------------------------- |
| `main.rs::FuriosaRngd` | 모듈 등록과 PDMA 실행기                  |
| `identity.rs::Holder`  | PCI function, BAR, IRQ, DMA mask, hwmon  |
| `admin.rs::Slot`       | 관리 SQ/CQ, BAR 참조, channel lease      |
| `node.rs::Device`      | 관리·채널·PE 문자 장치                   |
| `pe.rs::Running`       | PE group, host CQ, SQ, IPC worker        |
| `transfer.rs::Bridge`  | PLDA channel·descriptor·user DMA mapping |

`identity.rs::bring_up`은 PCI memory decoding, bus master, 47bit coherent DMA mask, BAR 예약·매핑, PLDA IRQ, 관리·peer·node 게시를 연결한다. `tear_down`은 node·peer·IRQ·BAR·PCI 자원을 회수한다. `admin::deactivate`는 관리 BAR pointer와 channel lease를 결합한다. HBM arena와 PF offset은 [RUNTIME_HBM_ADDRESS.md](RUNTIME_HBM_ADDRESS.md), SG 소유권은 [DMA_MEMORY_OWNER.md](DMA_MEMORY_OWNER.md)에 있다.

`transfer.rs::read_io_metrics`는 `/sys/module/furiosa_rngd/parameters/io_metrics`에 H2D·D2H의 count/bytes/ns와 PE의 count/ns를 게시한다. DMA 합계는 SG START→STOP, PE 합계는 host opcode0·1 enqueue→CQ 경계를 사용한다.

```sh
rg -n 'fn build|fn fold|fn makefile' examples/furiosa-npu-driver-rngd/runner/src/{main,shim,kbuild}.rs
rg -n 'fn bring_up|fn tear_down|fn read_io_metrics' examples/furiosa-npu-driver-rngd/guest/src/kmod/{identity,transfer}.rs
```
