//! Every constant this crate defines.
//!
//! Three families meet here, sorted together because a reader looking for one
//! value goes straight to it whichever family it belongs to: the defaults
//! [`crate::CFrontend`] answers when a command line names nothing, because a
//! tuning value is a constant and a constant lives here, the clang command
//! line a unit becomes bitcode under, and the C spellings the target
//! direction writes PolyASM IR in.

/// The clang program that writes a unit's LLVM bitcode.
///
/// The one on the search path, the compiler the machine itself carries.
pub(crate) const CLANG: &str = "clang";

/// The argument that names standard input or standard output to clang.
///
/// The unit arrives as bytes and the bitcode leaves as bytes, so both ends of
/// the one clang run are its standard streams.
pub(crate) const CLANG_STREAM: &str = "-";

/// The flags clang writes a unit's LLVM bitcode under.
///
/// One scalar module at the first optimization level, every loop left as
/// written and every library call left a call, so the LLVM frontend's own
/// pipeline decides what a loop and a call become.
pub(crate) const CODEGEN_FLAGS: &[&str] = &[
    "-c",
    "-emit-llvm",
    "-O1",
    "-fno-vectorize",
    "-fno-slp-vectorize",
    "-fno-unroll-loops",
    "-fno-builtin",
];

/// The C++ standard a `.cpp` unit is read under.
///
/// C++20, the newest standard clang implements completely, so a unit lowers
/// every construct the compiler on the machine understands.
pub(crate) const CXX_STANDARD: &str = "c++20";

/// The name this frontend answers for a C translation unit.
pub(crate) const LANGUAGE_C: &str = "c";

/// The name this frontend answers for a C++ translation unit.
pub(crate) const LANGUAGE_CXX: &str = "c++";

/// The C standard a `.c` unit is read under.
///
/// C17, the last standard with no optional-feature surface, so what a unit
/// means stays the same whichever of clang's C23 features are finished.
pub(crate) const STANDARD: &str = "c17";

/// The target triple clang lays types out for.
///
/// It decides how wide a `long` is, how a `struct` is padded and what `sizeof`
/// folds to, so it (rather than this crate) is the authority on every C layout
/// question. A sixty-four bit little-endian target with no operating system,
/// matching PolyASM's own pointer width and carrying zero platform headers into
/// the unit.
pub(crate) const TRIPLE: &str = "x86_64-unknown-none";

/// The name a unit that arrived as bytes carries in every stop.
///
/// `unit`, which is what every stop names, so a caller that translated a
/// buffer and named no file still reads a message with a name in it.
pub(crate) const UNIT_NAME: &str = "unit";

/// The C spellings of the target direction, PolyASM IR written as C code.
pub(crate) mod target {
    /// The opening of every unit the target direction writes: the headers,
    /// the machine state every record reads and writes, the operations the host
    /// that compiles the unit defines, and the helpers the statements read.
    ///
    /// The state holds the integer file, the floating file (each register
    /// keeps its value's bits, an `f32` in its low half) and the guest's
    /// linear memory, which a guest addresses by offset. Every helper reads
    /// and writes memory through `memcpy`, so an access at any alignment is
    /// one well-defined copy, and the host's own order is little-endian, the
    /// order PolyASM spells a word in.
    pub(crate) const PRELUDE: &str = "\
#include <math.h>
#include <stdint.h>
#include <string.h>

struct polyasm {
    uint64_t x[32];
    uint64_t f[32];
    uint8_t *memory;
};

void polyasm_host(struct polyasm *machine, uint32_t operation);
void polyasm_stop(struct polyasm *machine, uint32_t site);
void polyasm_enter(struct polyasm *machine, uint64_t counter);

static inline uint64_t polyasm_load(const uint8_t *memory, uint64_t address, uint32_t bytes)
{
    uint64_t value = 0;
    memcpy(&value, memory + address, bytes);
    return value;
}

static inline void polyasm_store(uint8_t *memory, uint64_t address, uint32_t bytes, uint64_t value)
{
    memcpy(memory + address, &value, bytes);
}

static inline float polyasm_f32(uint64_t bits)
{
    uint32_t word = (uint32_t)bits;
    float value;
    memcpy(&value, &word, sizeof value);
    return value;
}

static inline double polyasm_f64(uint64_t bits)
{
    double value;
    memcpy(&value, &bits, sizeof value);
    return value;
}

static inline uint64_t polyasm_b32(float value)
{
    uint32_t word;
    memcpy(&word, &value, sizeof word);
    return word;
}

static inline uint64_t polyasm_b64(double value)
{
    uint64_t bits;
    memcpy(&bits, &value, sizeof bits);
    return bits;
}

static inline uint64_t polyasm_rotl32(uint64_t value, uint64_t by)
{
    uint32_t word = (uint32_t)value;
    uint32_t count = (uint32_t)by & 31u;
    return (uint32_t)((word << count) | (word >> ((32u - count) & 31u)));
}

static inline uint64_t polyasm_rotr32(uint64_t value, uint64_t by)
{
    uint32_t word = (uint32_t)value;
    uint32_t count = (uint32_t)by & 31u;
    return (uint32_t)((word >> count) | (word << ((32u - count) & 31u)));
}

static inline uint64_t polyasm_rotl64(uint64_t value, uint64_t by)
{
    uint32_t count = (uint32_t)by & 63u;
    return (value << count) | (value >> ((64u - count) & 63u));
}

static inline uint64_t polyasm_rotr64(uint64_t value, uint64_t by)
{
    uint32_t count = (uint32_t)by & 63u;
    return (value >> count) | (value << ((64u - count) & 63u));
}

static inline uint64_t polyasm_ctz32(uint64_t value)
{
    return (uint32_t)value == 0u ? 32u : (uint64_t)__builtin_ctz((uint32_t)value);
}

static inline uint64_t polyasm_ctz64(uint64_t value)
{
    return value == 0u ? 64u : (uint64_t)__builtin_ctzll(value);
}

static inline uint64_t polyasm_clz32(uint64_t value)
{
    return (uint32_t)value == 0u ? 32u : (uint64_t)__builtin_clz((uint32_t)value);
}

static inline uint64_t polyasm_clz64(uint64_t value)
{
    return value == 0u ? 64u : (uint64_t)__builtin_clzll(value);
}

static inline uint64_t polyasm_div32s(uint64_t left, uint64_t right)
{
    int32_t dividend = (int32_t)(uint32_t)left;
    int32_t divisor = (int32_t)(uint32_t)right;
    return divisor == -1 ? (uint32_t)(0u - (uint32_t)dividend) : (uint32_t)(dividend / divisor);
}

static inline uint64_t polyasm_rem32s(uint64_t left, uint64_t right)
{
    int32_t dividend = (int32_t)(uint32_t)left;
    int32_t divisor = (int32_t)(uint32_t)right;
    return divisor == -1 ? 0u : (uint32_t)(dividend % divisor);
}

static inline uint64_t polyasm_div64s(uint64_t left, uint64_t right)
{
    int64_t dividend = (int64_t)left;
    int64_t divisor = (int64_t)right;
    return divisor == -1 ? 0u - left : (uint64_t)(dividend / divisor);
}

static inline uint64_t polyasm_rem64s(uint64_t left, uint64_t right)
{
    int64_t dividend = (int64_t)left;
    int64_t divisor = (int64_t)right;
    return divisor == -1 ? 0u : (uint64_t)(dividend % divisor);
}

static inline double polyasm_minimum(double left, double right)
{
    if (left != left || right != right) {
        return left + right;
    }
    if (left == right) {
        return signbit(left) ? left : right;
    }
    return left < right ? left : right;
}

static inline double polyasm_maximum(double left, double right)
{
    if (left != left || right != right) {
        return left + right;
    }
    if (left == right) {
        return signbit(left) ? right : left;
    }
    return left > right ? left : right;
}

";

    /// The name every record's function carries, followed by its ordinal.
    pub(crate) const RECORD: &str = "polyasm_record_";

    /// The label every step carries, followed by its index in its record.
    pub(crate) const STEP: &str = "step_";

    /// The integer register file, as the state names it.
    pub(crate) const INTEGER_FILE: &str = "x";

    /// The floating register file, as the state names it.
    pub(crate) const FLOAT_FILE: &str = "f";
}
