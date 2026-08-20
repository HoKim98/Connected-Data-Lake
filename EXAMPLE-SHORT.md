# PolyASM by example

Write one Rust function. Get one bytecode file. Run it on four engines, and turn
it into code for eBPF, FPGA, GPU, switches and three CPU families. As it does,
the compiler proves which lanes are legal — per function, closure and statement.

## 1. Build

    rustup toolchain link polyasm-stage1 "<stage1 sysroot>"
    rustup override set polyasm-stage1 --path "$PWD"
    cargo build -p polyasm-cli --no-default-features \
        --features hosted,jit,pinned-memory --bin polytime
    alias polytime=./target/debug/polytime

## 2. Compile, run, read it back — `luma.rs`

    fn luma(r: u32, g: u32, b: u32) -> u32 {
        (r * 77 + g * 151 + b * 28) >> 8
    }

    polytime compile-rust luma.rs -o luma.poly
    polytime run luma.poly -- 200 180 90                          # 176
    polytime recover-source luma.poly -o back.rs && cmp luma.rs back.rs

`--engine interpreter`, `wasm` or `ebpf` chooses by hand; all four print `176`. The
source returns byte for byte, and `--release` leaves it out.

## 3. One file, sixteen backends

    polytime emit luma.poly --target ptx -o luma.ptx
    polytime emit luma.poly --target verilog:xilinx-alveo-u250-250mhz -o luma.v

Targets: `wasm` `rust` `ebpf` `xdp` `cxl` `cuda` `dpa` `ptx` `p4` `llvm-bridge`
`verilog:<board>` `native:x86_64` `native:aarch64` `native:riscv64`. The PTX holds
real `mul.lo.u32` and `shr.u32`; the Verilog holds the board clock and cycle count.

## 4. eBPF offload, two lanes

Parameters mean a body can never be a Linux kernel program. It is still eBPF:

    fn checksum(word: u32, seed: u32) -> u32 { word + seed }
    polytime run offload.poly --engine ebpf -- 100 23             # 123

`polytime plan offload.poly` shows the function proving `EBPF` but not `LinuxSafe`,
and the statement inside it proving both — a proof is never one switch for a whole
file. Drop the parameters and the kernel accepts it:

    fn drop_score() -> u32 { let ttl: u32 = 64; (ttl * 3 + 42) & 0xffu32 }
    polytime emit kernel.poly --target ebpf -o kernel.ebpf
    llvm-objdump -d kernel.ebpf    # real BPF: w1 = 0xea; r0 = r1; exit
    polytime run kernel.poly --engine ebpf                        # 234

A proof means legal, not fast. With no measurements the planner reports
`optimal=false`, falls back to the portable engine, and still answers.

## 5. When a proof does not hold

    fn scale() -> f32 { 1.5f32 * 2.5f32 }
    polytime emit reject.poly --target ebpf -o out.ebpf
    error[E0277]: PolyASM cannot prove `Always<EBPF, arch::Ebpf>` for `scale`
     --> module.rs:3:5
      = scope: statement at block 0, instruction 0
      = reason: a floating-point operation is unsupported by this target

Repair the rejected operation — never write the implementation yourself:

    fn scale_fixed() -> u32 { let v: u32 = 200; (v * 3) >> 1 }    # 300, all lanes

## 6. Proofs during `cargo build`

    use polyasm::property::{EBPF, LinuxSafe, arch, require_always};
    pub fn universal() -> u32 { 19_u32 }
    fn checks() {
        require_always::<EBPF, arch::Ebpf, _>(universal);
        require_always::<LinuxSafe, arch::Ebpf, _>(universal);
    }
    cargo build --target polyasm-unknown-unknown

Point the same marker at a float body and the build stops on the offending line.
`require_not_always` checks the opposite; `require_statement` covers one statement.
