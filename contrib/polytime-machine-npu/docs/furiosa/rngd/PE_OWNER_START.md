# PE startup after VM ownership changes

The VM uses Linux7.0.0-30, Q35/KVM/IRQsplit,64vCPU,104GiB and four cards.
A guest reboot closes its PCI owner while the card's management CPU remains
active. The next runtime therefore begins from the card's actual core state.

`native_boot.rs::start` now calls `Board::halt` for every selected PE before
copying its new runtime image. This establishes the reset transition before
`Board::prepare` enables its clock and releases the selected NEC reset bit.
The source is under
`examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/gpt-host70-v4a-cdev-resched/module`.

On 2026-09-29, a recovered VM reached all four lead-core starts with ready=0,
ESR=0 and FAR=0. The management mailbox subsequently read NEC clock=`0x21f`
and reset=`0x3de0`. A direct stop sequence returned both cluster idle replies
to `0xf`, then clock=`0x210` and reset=`0x3def` on all four cards.
The next startup reached both lead groups on all four cards and began model loading.
A READ32 of gated PE4 core+4 (`ffffffc0109c5004`) caused a management kernel
abort in `doorbell_req_work+0xcec`. NEC and shared-memory mailbox accesses
remained available. Core-register reads require that PE's active clock/reset
state; an idle PE supplies its state through NEC instead.

| NEC physical address | Field |
|---|---|
| `0x80140010` | PE clock bits, cluster stride5 |
| `0x80140014` | PE reset bits, cluster stride5 |
| `0x80142008`, `0x80142408` | Cluster idle request, four local bits |
| `0x80142004`, `0x80142404` | Cluster idle acknowledgment |

`Board::halt` requests idle, waits for the corresponding acknowledgment,
clears that PE's clock bit, then asserts its reset bit. The implementation
resolves management virtual pointers for each boot. [MANAGEMENT_SFR.md](MANAGEMENT_SFR.md)
supplies their derivation. [MANAGEMENT_ATU.md](MANAGEMENT_ATU.md) supplies the
PCI mailbox used to read the physical fields independently of READ32.

The module build uses the Linux7 build tree and its Rust1.91 compiler:
`make -C /mnt/build/polytime-npu-work/furiosa-npu-driver-rngd/toolchain/kbuild-7.0.0-30-generic M=$PWD/examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/gpt-host70-v4a-cdev-resched/module RUSTC=/mnt/build/polytime-npu-work/driver-latency-idle-sqcache/toolchain/rustc191/usr/lib/rust-1.91/bin/rustc modules`.
Set `RUSTC_BOOTSTRAP=1` and prepend that compiler's sibling `../lib` directory
to `LD_LIBRARY_PATH` for the build.
