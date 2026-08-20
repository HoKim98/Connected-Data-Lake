# PolyASM by example

This is a walk-through. Do the steps in order. Every command is short, and
every output shown here is the output you get.

You write one Rust function. PolyASM turns it into one small file of
bytecode. That one file then runs on several engines and is turned into
code for eBPF, FPGA, GPU, network switches, and three CPU families —
without you writing any of those.

While it does that, the compiler keeps proofs. A proof says "this body is
always legal on that lane". If a proof does not hold, the compiler says so,
points at the exact line, and tells you why.

---

## Step 0 — Build the tools

Build the Rust toolchain that contains the PolyASM target, and link it:

```bash
POLYASM_HOST_TRIPLE="$(rustc -vV | sed -n 's/^host: //p')"
POLYASM_RUST_SRC="$PWD/<the bundled rust compiler sources>"

cd "$POLYASM_RUST_SRC"
./x build library/std library/core library/alloc \
    --src "$PWD" \
    --stage 1 \
    --target "$POLYASM_HOST_TRIPLE,polyasm-unknown-unknown"
cd -

rustup toolchain link polyasm-stage1 \
    "$POLYASM_RUST_SRC/build/$POLYASM_HOST_TRIPLE/stage1"
rustup override set polyasm-stage1 --path "$PWD"
```

The target `polyasm-unknown-unknown` is built into that compiler. There is
no target JSON file, no `rustup target add`, and no wrapper script.

Build the command-line tool. It is called `polytime`:

```bash
cargo build --locked \
    --package polyasm-cli \
    --no-default-features \
    --features hosted,jit,pinned-memory \
    --bin polytime
```

Check that it works:

```bash
./target/debug/polytime --version
```

To keep the rest of this document short, make a shortcut:

```bash
alias polytime=./target/debug/polytime
```

---

## Step 1 — Say hello

`polytime` ships with one built-in example. It writes a message into fixed
memory, sends it over eDMA, reads it back, and pushes it through ePipe.

```bash
polytime hello -o hello.poly
polytime run hello.poly
```

```
Hello, PolyASM!
```

Run the same bytes on the other engines. The answer does not change:

```bash
polytime run hello.poly --engine interpreter
polytime run hello.poly --engine wasm
polytime run hello.poly --engine ebpf
```

---

## Step 2 — Your first Rust program

Make a file called `luma.rs`:

```rust
//! Turn a colour into brightness, using whole numbers only.
fn luma(r: u32, g: u32, b: u32) -> u32 {
    (r * 77 + g * 151 + b * 28) >> 8
}
```

Compile it and look inside:

```bash
polytime compile-rust luma.rs -o luma.poly
polytime validate luma.poly
polytime inspect luma.poly
```

```
valid
format: 5
memory-pages: 1
entry: 0
functions: 1
  [0] luma(U32, U32, U32) -> U32 registers=13 instructions=11 hints=0 locations=11 source=Some(0)
sources: 1
  [0] Rust path="module.rs" bytes=320
```

Eleven instructions. You can read them:

```bash
polytime disassemble luma.poly
```

```
fn 0 luma(r0:u32, r1:u32, r2:u32) -> u32 {
  0000: Const r3 u32 0x000000000000004d
  0001: Mul r4 r0 r3 u32
  0002: Const r5 u32 0x0000000000000097
  0003: Mul r6 r1 r5 u32
  0004: Add r7 r4 r6 u32
  0005: Const r8 u32 0x000000000000001c
  0006: Mul r9 r2 r8 u32
  0007: Add r10 r7 r9 u32
  0008: Const r11 u32 0x0000000000000008
  0009: ShiftRight r12 r10 r11 u32
  0010: Return r12
}
```

---

## Step 3 — One file, four engines

Pass the three colour values after `--`:

```bash
polytime run luma.poly --engine interpreter -- 200 180 90
polytime run luma.poly --engine wasm        -- 200 180 90
polytime run luma.poly --engine ebpf        -- 200 180 90
polytime run luma.poly --engine auto        -- 200 180 90
```

All four print the same number:

```
176
```

- `interpreter` is the plain reference machine.
- `wasm` is the built-in Wasm engine.
- `ebpf` is the built-in eBPF machine, running inside the same process.
- `auto` picks for you. It is the default, so you can leave it out.

---

## Step 4 — One file, many backends

The same bytecode becomes code for very different machines:

```bash
polytime emit luma.poly --target wasm       -o luma.wasm
polytime emit luma.poly --target ptx        -o luma.ptx
polytime emit luma.poly --target p4         -o luma.p4
polytime emit luma.poly --target verilog:xilinx-alveo-u250-250mhz -o luma.v
polytime emit luma.poly --target native:aarch64 -o luma.aarch64.o
```

Here is every target, and what you get:

| Target | Result |
| --- | --- |
| `wasm` | 158 bytes |
| `rust` | 4258 bytes |
| `cxl` | 158 bytes |
| `llvm-bridge` | 2450 bytes |
| `cuda` | 2861 bytes |
| `ptx` | 932 bytes |
| `dpa` | 2218 bytes |
| `p4` | 786 bytes |
| `verilog:xilinx-alveo-u250-250mhz` | 4847 bytes |
| `verilog:xilinx-zynq-7000-100mhz` | 4819 bytes |
| `verilog:intel-agilex-300mhz` | 4837 bytes |
| `native:x86_64` | 688 bytes |
| `native:aarch64` | 664 bytes |
| `native:riscv64` | 680 bytes |

Look at the GPU code. It is real arithmetic, not a stub:

```
ld.param.b32 %r0, [arg_0];
ld.param.b32 %r1, [arg_1];
ld.param.b32 %r2, [arg_2];
mov.b32 %r3, 0x0000004d;
mul.lo.u32 %r4, %r0, %r3;
mov.b32 %r5, 0x00000097;
mul.lo.u32 %r6, %r1, %r5;
add.u32 %r7, %r4, %r6;
mov.b32 %r8, 0x0000001c;
mul.lo.u32 %r9, %r2, %r8;
add.u32 %r10, %r7, %r9;
mov.b32 %r11, 0x00000008;
mov.b32 %shift12, %r11;
and.b32 %shift12, %shift12, 31;
shr.u32 %r12, %r10, %shift12;
st.param.b32 [result_0], %r12;
ret;
```

Look at the FPGA code. It knows the board and its clock:

```verilog
module polyasm_xilinx_alveo_u250_250mhz_luma (
    input wire clk,
    input wire reset_n,
    input wire [31:0] in_0,
    input wire [31:0] in_1,
    input wire [31:0] in_2,
    output wire [31:0] out_0
);
localparam [63:0] POLYASM_CLOCK_HZ = 64'd250000000;
localparam [63:0] POLYASM_STATIC_CYCLES = 64'd11;
assign r4 = (r0 * r3);
assign r6 = (r1 * r5);
assign r7 = (r4 + r6);
assign r9 = (r2 * r8);
assign r10 = (r7 + r9);
assign r12 = (r10 >> (r11 & 32'd31));
assign out_0 = r12;
endmodule
```

Other tools accept these files:

```bash
wasm-tools validate luma.wasm
llvm-objdump -d luma.aarch64.o
```

---

## Step 5 — Get your source back

The bytecode carries your source with it.

```bash
polytime recover-source luma.poly
```

```rust
//! Turn a colour into brightness, using whole numbers only.
fn luma(r: u32, g: u32, b: u32) -> u32 {
    (r * 77 + g * 151 + b * 28) >> 8
}
```

That is byte-for-byte the file you wrote. You can check it:

```bash
polytime recover-source luma.poly -o back.rs
cmp luma.rs back.rs && echo same
```

Add `--release` when compiling if you do not want the source stored:

```bash
polytime compile-rust luma.rs --release -o small.poly
polytime recover-source small.poly    # fails: nothing was stored
```

---

## Step 6 — eBPF offload, lane one: inside your process

PolyASM has two eBPF lanes. This is the first one. It needs no privileges
and no eBPF runtime on your machine.

Make `offload.rs`:

```rust
//! Two parameters, so this cannot be a Linux kernel program.
//! It can still be eBPF, and it runs on the built-in eBPF machine.
fn checksum(word: u32, seed: u32) -> u32 {
    word + seed
}
```

```bash
polytime compile-rust offload.rs -o offload.poly
polytime run offload.poly --engine ebpf -- 100 23
```

```
123
```

Ask the compiler what it proved:

```bash
polytime plan offload.poly
```

```
function: index=0 name=checksum
  proofs: Wasm Rust EBPF Verilog StaticMemory StaticMemoryUpper StaticClock Accelerator Native CUDA DPA PTX P4 LLVMBridge
  scopes:
    kind=Function proofs: Wasm Rust EBPF Verilog StaticMemory ... P4 LLVMBridge
      rejection=Xdp reason=UnsupportedInstruction source=module.rs:6:10
      rejection=LinuxSafe reason=UnsupportedInstruction source=module.rs:6:10
    kind=Statement block=0 instruction=0
      proofs: Wasm Rust EBPF XDP Verilog StaticMemory StaticMemoryUpper LinuxSafe StaticClock Accelerator Native
```

Read that in two parts:

- **The whole function** is eBPF, but not `LinuxSafe`. A Linux kernel eBPF
  program takes no parameters, and this one takes two.
- **The single statement inside it** is `LinuxSafe`. The addition on its own
  is perfectly fine for the kernel.

The compiler decides per function, per closure, and per statement. It is
never one switch for the whole file.

---

## Step 7 — eBPF offload, lane two: the Linux kernel

Now write a function with no parameters. Make `kernel.rs`:

```rust
//! No parameters and no branches, so this is legal for the Linux
//! verifier and the kernel JIT.
fn drop_score() -> u32 {
    let ttl: u32 = 64;
    let proto: u32 = 6;
    (ttl * 3 + proto * 7) & 0xffu32
}
```

```bash
polytime compile-rust kernel.rs -o kernel.poly
polytime emit kernel.poly --target ebpf -o kernel.ebpf
polytime emit kernel.poly --target xdp  -o kernel.xdp
```

This is a real Linux BPF object file:

```bash
file kernel.ebpf
llvm-objdump -h kernel.ebpf
llvm-objdump -d kernel.ebpf
```

```
ELF 64-bit LSB relocatable, eBPF, version 1 (SYSV), not stripped

Idx Name          Size     VMA              Type
  1 socket        00000018 0000000000000000 TEXT
  2 .license      00000004 0000000000000000 DATA
  3 .BTF          00000050 0000000000000000

0000000000000000 <polyasm_fn>:
       0:	b4 01 00 00 ea 00 00 00	w1 = 0xea
       1:	bf 10 00 00 00 00 00 00	r0 = r1
       2:	95 00 00 00 00 00 00 00	exit
```

The `xdp` target gives you the same program in an `xdp` section instead of
a `socket` one.

Run it:

```bash
polytime run kernel.poly --engine ebpf
```

```
234
```

Loading into the kernel needs the right permission. Most machines set
`kernel.unprivileged_bpf_disabled` to `2`, which means only a privileged
process may load a program. You can see the effect:

```bash
polytime run kernel.poly --show-placement | grep EbpfKernel
sudo ./target/debug/polytime run kernel.poly --show-placement | grep EbpfKernel
```

```
lane=EbpfKernel available=false reason=EnvironmentUnavailable
lane=EbpfKernel available=false reason=MissingTelemetry
```

Without the permission the kernel lane is simply not there. With it, the
lane exists and is only waiting for measurements. Which brings us to the
next point.

---

## Step 8 — Nothing is promoted on a guess

Run any module and ask to see the plan:

```bash
polytime run kernel.poly --show-placement
```

```
placement: proof=PortableBootstrap optimal=false
candidate: lane=EbpfKernel      available=false reason=MissingTelemetry
candidate: lane=EbpfUser        available=false reason=MissingTelemetry
candidate: lane=OtherDevice     available=false reason=MissingTelemetry
candidate: lane=Wasm            available=false reason=MissingTelemetry
candidate: lane=VerilogEmulator available=false reason=MissingTelemetry
routed: prepared=true offload-attempted=false fallback-completed=true outcome=wasm
stats: regions=1 offload_attempts=0 offloaded_regions=0 fallback_regions=1
234
```

A proof says a lane is *legal*. It does not say the lane is *faster*. Only
real measurements can promote a lane. With none supplied, the planner says
`optimal=false`, falls back to the portable engine, and still gives you the
right answer.

Feed it measurements with `--prometheus`, and describe your workload:

```bash
polytime plan kernel.poly \
    --prometheus metrics.prom \
    --queries 10000 \
    --input-bytes-per-query 4096 \
    --output-bytes-per-query 512
```

---

## Step 9 — When a proof does not hold

Make `reject.rs`:

```rust
//! eBPF has no floating-point instructions.
fn scale() -> f32 {
    1.5f32 * 2.5f32
}
```

```bash
polytime compile-rust reject.rs -o reject.poly
polytime emit reject.poly --target ebpf -o out.ebpf
```

```
error[E0277]: PolyASM cannot prove `Always<EBPF, arch::Ebpf>` for `scale`
 --> module.rs:3:5
  = owner: function
  = scope: statement at block 0, instruction 0
  = reason: a floating-point operation is unsupported by this target
  = note: the compiler derives `Always` for every function, closure, and
          normalized statement; isolate or repair the rejected operation
          instead of adding a manual implementation
```

Four lines tell you everything:

- **owner** — which function was read.
- **scope** — how much of it was rejected. Here, one statement.
- **reason** — what exactly is wrong.
- **the arrow** — the line and column in *your* file.

The same body, aimed at an FPGA, gives its own reason:

```bash
polytime emit reject.poly --target verilog:intel-agilex-300mhz -o out.v
```

```
error[E0277]: PolyASM cannot prove `Always<Verilog, arch::Fpga>` for `scale`
  = reason: a floating-point operation is unsupported by this target
```

Now try a branch instead. Make `branch.rs`:

```rust
//! A real branch. Hardware wants straight-line logic.
fn gate(x: u32) -> u32 {
    if x > 128 {
        return x;
    }
    return 0;
}
```

```bash
polytime compile-rust branch.rs -o branch.poly
polytime emit branch.poly --target verilog:intel-agilex-300mhz -o out.v
```

```
error[E0277]: PolyASM cannot prove `Always<Verilog, arch::Fpga>` for `gate`
 --> module.rs:5:12
  = reason: the target requires straight-line control flow
```

It still runs everywhere else:

```bash
polytime run branch.poly -- 200
polytime run branch.poly -- 10
```

```
200
0
```

---

## Step 10 — Repair the body, get the proof back

The rejection told you the float was the problem. Use whole numbers.
Make `repair.rs`:

```rust
//! The same idea in fixed point.
fn scale_fixed() -> u32 {
    let v: u32 = 200;
    (v * 3) >> 1
}
```

```bash
polytime compile-rust repair.rs -o repair.poly
polytime emit repair.poly --target ebpf -o ok.ebpf
polytime emit repair.poly --target xdp  -o ok.xdp
polytime emit repair.poly --target verilog:intel-agilex-300mhz -o ok.v
polytime run repair.poly
```

```
728 bytes
728 bytes
4316 bytes
300
```

Every proof is back. You never write a manual implementation and you never
weaken a check — you repair the operation that was rejected.

---

## Step 11 — Many functions in one file

One module can hold bodies with completely different proof results.
Make `polydemo.rs`:

```rust
//! Eight functions, one module, every proof outcome.
//!
//! Most backends compile only the first function, so the harder bodies
//! below never reach them. The first function stays simple on purpose.

/// [0] the entry: no parameters, no branches, whole numbers only.
fn digest() -> u32 {
    let seed: u32 = 0xDEAD_BEEFu32;
    let folded: u32 = (seed >> 16) ^ (seed & 0xFFFFu32);
    let spread: u32 = (folded << 5) | (folded >> 11);
    let masked: u32 = !spread & 0x1FFu32;
    let bits: u32 = masked ^ 0b1010_1010u32;
    bits + 64u32 - 1u32
}

/// [1] 64-bit unsigned work.
fn mix() -> u64 {
    let seed: u64 = 0xFFu64;
    ((seed << 3) | 1u64) ^ ((seed + 0xFFu64) & !seed)
}

/// [2] 64-bit signed work.
fn fold() -> i64 {
    let value: i64 = 1024i64;
    (value >> 4) ^ (value << 2)
}

/// [3] single precision. No eBPF, no XDP, no FPGA.
fn blend() -> f32 {
    1.5f32 * 2.5f32 - 0.25f32
}

/// [4] double precision.
fn average() -> f64 {
    (1.5f64 + 2.5f64) * 0.5f64
}

/// [5] a function that returns nothing.
fn ping() {
}

/// [6] a loop with a fixed number of turns.
fn squares() -> u64 {
    let mut acc: u64 = 0u64;
    let mut k: u64 = 0u64;
    while k < 10u64 {
        acc = acc + k * k;
        k = k + 1u64;
    }
    acc
}

/// [7] a real branch, with division and remainder.
fn classify(seed: u32) -> u32 {
    if seed > 64u32 {
        return seed % 97u32;
    }
    return seed / 3u32;
}
```

```bash
polytime compile-rust polydemo.rs -o polydemo.poly
polytime plan polydemo.poly
```

Each function gets its own list of proofs:

```
[0] digest    Wasm Rust EBPF XDP Verilog StaticMemory LinuxSafe StaticClock Accelerator Native CUDA DPA PTX P4 LLVMBridge
[1] mix       Wasm Rust EBPF Verilog StaticMemory LinuxSafe StaticClock Accelerator Native CUDA DPA PTX P4 LLVMBridge
[2] fold      Wasm Rust EBPF Verilog StaticMemory LinuxSafe StaticClock Accelerator Native CUDA DPA PTX P4 LLVMBridge
[3] blend     Wasm Rust StaticMemory StaticClock Accelerator Native CUDA LLVMBridge
[4] average   Wasm Rust StaticMemory StaticClock Accelerator Native CUDA LLVMBridge
[5] ping      Wasm Rust EBPF Verilog StaticMemory LinuxSafe StaticClock Accelerator Native CUDA DPA PTX P4 LLVMBridge
[6] squares   Wasm Rust StaticMemory StaticClock Native LLVMBridge
[7] classify  Wasm Rust StaticMemory StaticClock Native LLVMBridge
```

You can read the whole picture at a glance:

- `blend` and `average` use floats, so eBPF, XDP, FPGA, DPA, PTX and P4 all
  drop out.
- `squares` has a loop and `classify` has a branch, so hardware drops out.
- `digest` is simple, so everything stays.

Count the reasons:

```bash
polytime plan polydemo.poly | grep -o 'rejection=[A-Za-z]* reason=[A-Za-z]*' | sort | uniq -c
```

```
  2 rejection=Accelerator reason=NonStraightLine
  2 rejection=Dpa         reason=UnsupportedInstruction
 12 rejection=Ebpf        reason=Float
 16 rejection=Ebpf        reason=UnsupportedInstruction
 10 rejection=LinuxSafe   reason=Float
  6 rejection=LinuxSafe   reason=UnsupportedInstruction
  2 rejection=Ptx         reason=UnsupportedInstruction
 12 rejection=Verilog     reason=Float
  2 rejection=Verilog     reason=NonStraightLine
 12 rejection=Xdp         reason=Float
 19 rejection=Xdp         reason=UnsupportedInstruction
```

Every single one carries the line and column that caused it.

Because the first function stayed simple, all sixteen backends still work
on this file, and the module runs:

```bash
polytime run polydemo.poly
```

```
344
```

---

## Step 12 — Proofs while you type

So far the compiler told you about a proof when you asked for a backend.
You can also ask for a proof in the source itself, and then an ordinary
`cargo build` answers.

Make a small crate. `Cargo.toml`:

```toml
[package]
name = "guest"
version = "0.1.0"
edition = "2024"

[dependencies]
polyasm = { path = "<path to the polyasm crate>", default-features = false }

[lib]
crate-type = ["cdylib", "rlib"]
```

`src/lib.rs`:

```rust
#![no_std]

use core::{
    alloc::{GlobalAlloc, Layout},
    panic::PanicInfo,
    ptr,
};
use polyasm::property::{EBPF, LinuxSafe, Verilog, Wasm, arch, require_always};

struct NoAllocation;

unsafe impl GlobalAlloc for NoAllocation {
    unsafe fn alloc(&self, _layout: Layout) -> *mut u8 {
        ptr::null_mut()
    }
    unsafe fn dealloc(&self, _pointer: *mut u8, _layout: Layout) {}
}

#[global_allocator]
static GUEST_ALLOCATOR: NoAllocation = NoAllocation;

#[panic_handler]
fn panic(_information: &PanicInfo<'_>) -> ! {
    loop {}
}

/// Simple enough for every lane.
#[inline(never)]
pub fn universal() -> u32 {
    19_u32
}

/// Ask the compiler to check it, right here in the source.
fn checks() {
    require_always::<EBPF, arch::Ebpf, _>(universal);
    require_always::<LinuxSafe, arch::Ebpf, _>(universal);
    require_always::<Verilog, arch::Fpga, _>(universal);
    require_always::<Wasm, arch::Wasm32, _>(universal);
}

#[inline(never)]
pub fn polyasm_entry() -> u32 {
    checks();
    universal()
}
```

Build it with ordinary Cargo:

```bash
cargo build --target polyasm-unknown-unknown
```

Cargo writes the bytecode straight out:

```bash
polytime validate target/polyasm-unknown-unknown/debug/guest.poly
polytime run      target/polyasm-unknown-unknown/debug/guest.poly
```

```
valid
19
```

Now break it on purpose. Add a float body and ask for the same proof:

```rust
fn scale(value: f32) -> f32 {
    value * 1.5_f32
}

fn checks_that_fail() {
    require_always::<EBPF, arch::Ebpf, _>(scale);
}
```

```bash
cargo build --target polyasm-unknown-unknown
```

The build stops, and the compiler explains itself:

```
error[E0277]: PolyASM cannot prove `Always<EBPF, Ebpf>` for `fn(f32) -> f32 {scale}`
   |
   |     require_always::<EBPF, arch::Ebpf, _>(scale);
   |                                           ^^^^^ this code does not satisfy
   |                                                 the requested PolyASM property
   |
note: PolyASM compiler proof rejected this callable: floating-point values are
      not admitted by the eBPF/XDP/P4 integer subset
   |
   | fn scale(value: f32) -> f32 {
   | ^^^^^^^^^^^^^^^^^^^^^^^^^^^
   |
   = note: the compiler derives `Always` for each statement, closure, and
           function; inspect its source-located proof rejection instead of
           adding a manual implementation
```

Three markers are available:

| Marker | Meaning |
| --- | --- |
| `require_always::<P, A, _>(f)` | `f` must always satisfy property `P` on `A` |
| `require_not_always::<P, A, _>(f)` | `f` must *not* always satisfy it |
| `require_statement::<P, A, _>(expr)` | this one expression must satisfy it |

Use `require_statement` when a whole function cannot qualify but one part of
it can — exactly the split you saw in Step 6.

---

## What to remember

1. You write plain Rust. One file of bytecode comes out.
2. That one file runs on four engines and becomes code for sixteen targets.
3. Your source comes back out of the bytecode, byte for byte.
4. eBPF has two lanes: inside your process, and inside the Linux kernel.
   Which one you get depends on the shape of your function.
5. A proof is checked for every function, every closure, and every
   statement — never once for the whole file.
6. When a proof fails you get the owner, the scope, the reason, and the
   line. Repair that operation; never write the implementation yourself.
7. A proof means legal, not fast. Only measurements promote a lane, and
   without them the answer still comes back from the portable engine.

## Quick reference

```bash
polytime compile-rust <in.rs> [-o <out.poly>] [--release]
polytime validate     <mod.poly>
polytime inspect      <mod.poly>
polytime disassemble  <mod.poly>
polytime run          <mod.poly> [--engine auto|interpreter|wasm|ebpf] [--show-placement] [-- <args>...]
polytime plan         <mod.poly> [--queries N] [--prometheus <file>]
polytime emit         <mod.poly> --target <target> [-o <out>]
polytime recover-source <mod.poly> [-o <out>]
polytime recover-rust   <mod.poly> [-o <out.rs>]
polytime hello        [-o <out.poly>]
```

Targets: `wasm`, `rust`, `ebpf`, `xdp`, `cxl`, `cuda`, `dpa`, `ptx`, `p4`,
`llvm-bridge`, `verilog:<board>`, `native:x86_64`, `native:aarch64`,
`native:riscv64`.

Boards: `xilinx-zynq-7000-100mhz`, `xilinx-alveo-u250-250mhz`,
`intel-agilex-300mhz`.
