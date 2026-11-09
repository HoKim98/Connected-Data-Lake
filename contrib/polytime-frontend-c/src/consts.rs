//! Every constant of this crate.

/// The program that writes the LLVM bitcode of a unit.
pub(crate) const CLANG: &str = "clang";

/// The flags Clang reads every unit under, from standard input into bitcode
/// on standard output: the layout of 64-bit WebAssembly, of which PolyASM is
/// the CISC form, returning several values at once; the optimizing pipeline
/// over freestanding C, with every byte of linear memory free to alias any
/// other, the address zero valid, and zero jump tables and vectors.
pub(crate) const FLAGS: &str = "-target wasm64 -Xclang -target-abi -Xclang \
    experimental-mv -O2 -ffreestanding -fno-strict-aliasing \
    -fno-delete-null-pointer-checks -fno-jump-tables -fno-vectorize \
    -fno-slp-vectorize -w -c -emit-llvm -o - -";

/// The opening of every unit the target direction writes: the type of each
/// register, the unaligned words of linear memory, the pointer of an address,
/// and the order of every atomic access.
pub(crate) const PRELUDE: &str = "\
typedef unsigned i32;
typedef unsigned long long i64;
typedef float f32;
typedef double f64;
typedef unsigned char u8;
typedef unsigned short __attribute__((aligned(1))) u16;
typedef unsigned __attribute__((aligned(1))) u32;
typedef unsigned long long __attribute__((aligned(1))) u64;
#define P(x) ((void *)(__UINTPTR_TYPE__)(x))
#define SEQ __ATOMIC_SEQ_CST
";
