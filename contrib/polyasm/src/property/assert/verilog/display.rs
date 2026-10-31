//! Displays: the system tasks `$display`, `$displayh`, `$displayo` and
//! `$displayb` that Yosys reads into `$print` cells or prints as it reads an
//! `initial` block, their formats, flags, widths, bases, signs, strings,
//! characters, times and `x` and `z` digits, and the text `write_cxxrtl`,
//! Icarus Verilog and Yosys print for them, each design the rows the machine
//! spells for the text it prints.
//!
//! The family gathers, below `tests`:
//!
//! - `fmt/initial_display.v`, which `fmt/generate_mk.py` reads under the target
//!   `initial_display` (`read_verilog`, the text between `<<<BEGIN>>>` and
//!   `<<<END>>>` against Icarus Verilog): `m`.
//! - `fmt/always_display.v` under the targets `always_display_clk`,
//!   `always_display_clk_rst`, `always_display_star`, `always_display_clk_en`,
//!   `always_display_clk_rst_en` and `always_display_star_en` (`read_verilog
//!   -DEVENT_CLK`, `-DEVENT_CLK_RST`, `-DEVENT_STAR` and `-DCOND_EN`, `proc;
//!   opt_expr -mux_bool; clean`, and the same flow over the Verilog it writes,
//!   the two outputs alike): `m`.
//! - `fmt/roundtrip.v` with the bench `fmt/roundtrip_tb.v` under the targets
//!   `roundtrip_dec_unsigned`, `roundtrip_dec_signed`,
//!   `roundtrip_hex_unsigned`, `roundtrip_hex_signed`,
//!   `roundtrip_oct_unsigned`, `roundtrip_oct_signed`, `roundtrip_bin_unsigned`
//!   and `roundtrip_bin_signed` (two rounds of `read_verilog; proc; clean` and
//!   Icarus Verilog over the source and over each round, the three logs alike):
//!   `m`.
//! - `fmt/always_full.v` with `fmt/always_full_tb.v` and
//!   `fmt/always_full_tb.cc` under the targets `cxxrtl_always_full`
//!   (`write_cxxrtl -print-output std::cerr` against Icarus Verilog) and
//!   `always_full_equiv` (`prep` and Icarus Verilog over the Verilog it writes,
//!   against the log of the source): `always_full`.
//! - `fmt/always_comb.v` with `fmt/always_comb_tb.v` and
//!   `fmt/always_comb_tb.cc` under the target `cxxrtl_always_comb`: `top`,
//!   `sub`.
//! - `fmt/display_lm.v` with `fmt/display_lm_tb.cc` under the target
//!   `display_lm` (`read_verilog` and `write_cxxrtl`, each log holding the
//!   lines `%l: \bot` and `%m: \bot`): `top`, `mid`, `bot`.
//!
//! `fmt/fuzz/x_test.cc` checks the decimal text of the C++ runtime of
//! `write_cxxrtl` for 128-bit values against `BigUnsigned`, a check of the
//! runtime alone.
//!
//! A system task reads as the text it prints. The body writes the bytes of
//! each line, then `\n`, into the [`Text`] the caller lends, through
//! [`print`], which follows `Fmt::parse_verilog` and `Fmt::render` of
//! `kernel/fmt.cc`; Icarus Verilog prints the same text for every format the
//! suite runs:
//!
//! - A format string reads as the byte string the source spells (`":%+-020d:"`
//!   reads `b":%+-020d:"`) and each argument as an [`Arg`]: a sized literal as
//!   [`value`] or [`signed`] of its value and width (`16'shaa` reads
//!   `signed(0xaa, 16)`, the integer `1` reads `signed(1, 32)`), a binary
//!   literal of `x` and `z` digits as [`bits`] of its digits, a string literal
//!   as [`string`] of its characters, and `$time` as [`Arg::Time`] of the time
//!   of the print, 0 for an `initial` block Yosys prints as it reads the
//!   design.
//! - `%%` prints `%`, and `%l` and `%m` print the name of the module, `\bot`
//!   for the module `bot`. A specifier takes the flags `-` (left justified) and
//!   `+` (a sign on every decimal), a leading `0`, the width, and its
//!   conversion: `%b`, `%o`, `%d` and `%h` (`%x`) of the next argument in base
//!   2, 8, 10 and 16, upper case alike, `%c` of its low 8 bits, `%s` of its
//!   bytes and `%t` of the time, 20 places wide without a width.
//! - A decimal without a leading `0` takes at least the places its width needs
//!   (`compute_required_decimal_places`: 5 for 16 unsigned bits, 6 for 16
//!   signed bits, 11 for the integer); a binary, octal or hexadecimal value
//!   without a leading `0` prints every digit its width holds, padded with
//!   zeros (`compute_required_nondecimal_places`), and a wider field pads with
//!   spaces on the side the flag `-` leaves open. A leading `0` pads a
//!   right-justified field with zeros after the sign and prints the value in
//!   the fewest digits.
//! - A negative signed decimal prints `-` and its magnitude. A decimal with `x`
//!   bits prints `x` where every bit is `x` and `X` otherwise, and with `z`
//!   bits `z` and `Z` alike; a binary, octal or hexadecimal digit does the same
//!   over its own bits.
//! - An argument past those the format consumes prints in the base of the task
//!   (`$displayh` in base 16) at the places its width takes, and a second
//!   string argument starts a format of its own (`$display("%d", 1, "%d", 1)`
//!   reads as two prints on one line).
//! - A clocked process reads as one clock edge whose prints run in the order of
//!   the source, at the time the bench gives the edge, and a combinational
//!   process as one evaluation after the values settle.
//!
//! Yosys reads each design, writes it back and reads it again to the same
//! Verilog, and every log matches the log of Icarus Verilog: each design
//! holds.

use super::*;

/// Bytes the caller lends, filled from the first: the text of a design, the
/// digits of one value. A byte past the end lands nowhere.
struct Bytes<const N: usize> {
    bytes: [u8; N],
    len: usize,
}

impl<const N: usize> Bytes<N> {
    /// An empty run of bytes.
    #[inline(always)]
    fn new() -> Self {
        Self {
            bytes: [0; N],
            len: 0,
        }
    }

    /// Appends `byte`.
    #[inline(always)]
    fn push(&mut self, byte: u8) {
        if let Some(slot) = self.bytes.get_mut(self.len) {
            *slot = byte;
            self.len = self.len.wrapping_add(1);
        }
    }

    /// Appends `count` copies of `byte`.
    #[inline(always)]
    fn fill(&mut self, byte: u8, count: usize) {
        let mut index = 0_usize;
        while index < count {
            self.push(byte);
            index = index.wrapping_add(1);
        }
    }
}

/// The text the system tasks of a design print, every line in the order the
/// design prints it.
type Text = Bytes<8192>;

/// An argument of a system task.
#[derive(Clone, Copy)]
enum Arg {
    /// A value of `width` bits, from 1 to 63, read as its ones, its `x` bits
    /// and its `z` bits.
    Integer {
        ones: u64,
        x: u64,
        z: u64,
        width: u32,
        signed: bool,
    },
    /// The simulation time `$time` answers.
    Time(u64),
}

/// An unsigned value of `width` bits (`16'haa` reads `value(0xaa, 16)`).
#[inline(always)]
fn value(ones: u64, width: u32) -> Arg {
    Arg::Integer {
        ones,
        x: 0,
        z: 0,
        width,
        signed: false,
    }
}

/// A signed value of `width` bits (`16'shaa` reads `signed(0xaa, 16)`).
#[inline(always)]
fn signed(ones: u64, width: u32) -> Arg {
    Arg::Integer {
        ones,
        x: 0,
        z: 0,
        width,
        signed: true,
    }
}

/// The unsigned value of a binary literal, one bit a digit `0`, `1`, `x` or
/// `z`, the first digit highest (`16'b101010101010101x` reads
/// `bits(b"101010101010101x")`).
#[inline(always)]
fn bits<const N: usize>(digits: &[u8; N]) -> Arg {
    let (mut ones, mut x, mut z) = (0_u64, 0_u64, 0_u64);
    let mut index = 0_usize;
    while index < N {
        ones <<= 1;
        x <<= 1;
        z <<= 1;
        match digits[index] {
            b'1' => ones |= 1,
            b'x' => x |= 1,
            b'z' => z |= 1,
            _ => {}
        }
        index = index.wrapping_add(1);
    }
    Arg::Integer {
        ones,
        x,
        z,
        width: N as u32,
        signed: false,
    }
}

/// The unsigned value of a string literal, eight bits a character, the first
/// character highest (`"foo"` reads `string(b"foo")`).
#[inline(always)]
fn string<const N: usize>(characters: &[u8; N]) -> Arg {
    let mut ones = 0_u64;
    let mut index = 0_usize;
    while index < N {
        ones = ones << 8 | u64::from(characters[index]);
        index = index.wrapping_add(1);
    }
    Arg::Integer {
        ones,
        x: 0,
        z: 0,
        width: N.wrapping_mul(8) as u32,
        signed: false,
    }
}

/// The side a field pads (`FmtPart::justify`): before the sign, after the
/// digits, or between the sign and the digits.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Justify {
    Right,
    Left,
    Numeric,
}

/// One specifier of a format (`FmtPart`): its justification, its padding
/// byte, its width and the sign `+` asks for.
#[derive(Clone, Copy)]
struct Part {
    justify: Justify,
    padding: u8,
    width: usize,
    plus: bool,
}

/// The places a decimal of `width` bits takes, its sign among them where it
/// is signed (`compute_required_decimal_places`).
#[inline(always)]
fn decimal_places(width: u32, signed: bool) -> usize {
    let top = if signed { width.wrapping_sub(1) } else { width };
    let mut max = 1_u64.wrapping_shl(top);
    let mut places = 0_usize;
    while max != 0 {
        places = places.wrapping_add(1);
        max /= 10;
    }
    if signed {
        places.wrapping_add(1)
    } else {
        places
    }
}

/// The digits of `base` a value of `width` bits takes
/// (`compute_required_nondecimal_places`).
#[inline(always)]
fn nondecimal_places(width: u32, base: u64) -> usize {
    let mut max = 1_u64.wrapping_shl(width.wrapping_sub(1));
    let mut places = 0_usize;
    while max != 0 {
        places = places.wrapping_add(1);
        max /= base;
    }
    places
}

/// Writes `prefix` (none for 0) and `digits`, the last one first, padded to
/// the width of `part` on the side its justification names.
#[inline(always)]
fn emit(text: &mut Text, part: Part, prefix: u8, digits: &Bytes<64>) {
    let total = usize::from(prefix != 0).wrapping_add(digits.len);
    let pad = part.width.saturating_sub(total);
    if part.justify == Justify::Right {
        text.fill(part.padding, pad);
    }
    if prefix != 0 {
        text.push(prefix);
    }
    if part.justify == Justify::Numeric {
        text.fill(part.padding, pad);
    }
    let mut index = digits.len;
    while index > 0 {
        index = index.wrapping_sub(1);
        if let Some(&digit) = digits.bytes.get(index) {
            text.push(digit);
        }
    }
    if part.justify == Justify::Left {
        text.fill(part.padding, pad);
    }
}

/// Writes the value `arg` in `base` under `part` (`Fmt::render`).
#[inline(always)]
fn integer(text: &mut Text, part: Part, base: u64, arg: Arg) {
    let Arg::Integer {
        ones,
        x,
        z,
        width,
        signed,
    } = arg
    else {
        return;
    };
    let all = low(u64::MAX, width);
    let (ones, x, z) = (ones & all, x & all, z & all);
    let mut magnitude = ones;
    let mut prefix = 0_u8;
    if x == 0
        && z == 0
        && signed
        && ones.wrapping_shr(width.wrapping_sub(1)) & 1 != 0
    {
        prefix = b'-';
        magnitude = low(ones.wrapping_neg(), width);
    } else if part.plus {
        prefix = b'+';
    }
    let mut digits = Bytes::<64>::new();
    if base == 10 {
        if x == all {
            digits.push(b'x');
        } else if z == all {
            digits.push(b'z');
        } else if x != 0 {
            digits.push(b'X');
        } else if z != 0 {
            digits.push(b'Z');
        } else if magnitude == 0 {
            digits.push(b'0');
        } else {
            while magnitude != 0 {
                digits.push(b'0'.wrapping_add((magnitude % 10) as u8));
                magnitude /= 10;
            }
        }
    } else {
        let step = match base {
            16 => 4,
            8 => 3,
            _ => 1,
        };
        let set = ones | x | z;
        let size = if set == 0 {
            1
        } else {
            64_u32.wrapping_sub(set.leading_zeros())
        };
        let mut index = 0_u32;
        while index < size {
            let sub = low(u64::MAX, step.min(size.wrapping_sub(index)));
            let digit = ones.wrapping_shr(index) & sub;
            let (sub_x, sub_z) =
                (x.wrapping_shr(index) & sub, z.wrapping_shr(index) & sub);
            digits.push(if sub_x == sub {
                b'x'
            } else if sub_z == sub {
                b'z'
            } else if sub_x != 0 {
                b'X'
            } else if sub_z != 0 {
                b'Z'
            } else if digit < 10 {
                b'0'.wrapping_add(digit as u8)
            } else {
                b'a'.wrapping_add(digit.wrapping_sub(10) as u8)
            });
            index = index.wrapping_add(step);
        }
    }
    emit(text, part, prefix, &digits);
}

/// Writes the value `arg` in `base` under `part`, sized the way
/// `Fmt::apply_verilog_automatic_sizing_and_add` sizes a specifier without
/// a leading `0` and an argument without a specifier.
#[inline(always)]
fn sized(
    text: &mut Text,
    mut part: Part,
    base: u64,
    leading_zero: bool,
    arg: Arg,
) {
    let Arg::Integer { width, signed, .. } = arg else {
        return;
    };
    if leading_zero {
        integer(text, part, base, arg);
    } else if base == 10 {
        part.padding = b' ';
        part.width = part.width.max(decimal_places(width, signed));
        integer(text, part, base, arg);
    } else {
        part.padding = b'0';
        let places = nondecimal_places(width, base);
        if part.width <= places {
            if part.width < places {
                part.justify = Justify::Right;
                part.width = places;
            }
            integer(text, part, base, arg);
        } else {
            let gap = part.width.wrapping_sub(places);
            part.width = places;
            if part.justify == Justify::Right {
                text.fill(b' ', gap);
                integer(text, part, base, arg);
            } else {
                part.justify = Justify::Right;
                integer(text, part, base, arg);
                text.fill(b' ', gap);
            }
        }
    }
}

/// Writes the bytes of `arg`, the highest first, leaving out each zero byte
/// (`RTLIL::Const::decode_string`), under `part`.
#[inline(always)]
fn characters(text: &mut Text, part: Part, arg: Arg) {
    let Arg::Integer { ones, width, .. } = arg else {
        return;
    };
    let ones = ones & low(u64::MAX, width);
    let mut digits = Bytes::<64>::new();
    let mut index = 0_u32;
    while index < width {
        let character = (ones.wrapping_shr(index) & 0xFF) as u8;
        if character != 0 {
            digits.push(character);
        }
        index = index.wrapping_add(8);
    }
    emit(text, part, 0, &digits);
}

/// Writes the time `arg` in decimal under `part`.
#[inline(always)]
fn time(text: &mut Text, part: Part, arg: Arg) {
    let Arg::Time(mut time) = arg else {
        return;
    };
    let mut digits = Bytes::<64>::new();
    if time == 0 {
        digits.push(b'0');
    }
    while time != 0 {
        digits.push(b'0'.wrapping_add((time % 10) as u8));
        time /= 10;
    }
    emit(text, part, 0, &digits);
}

/// The argument `arg` read unsigned, the way a specifier of base 2, 8 or 16
/// reads it.
#[inline(always)]
fn unsigned(arg: Arg) -> Arg {
    match arg {
        Arg::Integer {
            ones, x, z, width, ..
        } => Arg::Integer {
            ones,
            x,
            z,
            width,
            signed: false,
        },
        Arg::Time(time) => Arg::Time(time),
    }
}

/// The low 8 bits of `arg`, the character `%c` prints.
#[inline(always)]
fn low_byte(arg: Arg) -> Arg {
    match arg {
        Arg::Integer {
            ones, x, z, signed, ..
        } => Arg::Integer {
            ones: ones & 0xFF,
            x: x & 0xFF,
            z: z & 0xFF,
            width: 8,
            signed,
        },
        Arg::Time(time) => Arg::Time(time),
    }
}

/// Prints `format` over `args` within the module `module`, each argument the
/// format leaves over in `base`, the way `Fmt::parse_verilog` and
/// `Fmt::render` of `kernel/fmt.cc` print a system task.
#[inline(never)]
fn print<const M: usize, const F: usize, const A: usize>(
    text: &mut Text,
    module: &[u8; M],
    base: u64,
    format: &[u8; F],
    args: [Arg; A],
) {
    let mut next = 0_usize;
    let mut index = 0_usize;
    while index < F {
        let byte = format[index];
        index = index.wrapping_add(1);
        if byte != b'%' {
            text.push(byte);
            continue;
        }
        match format.get(index) {
            Some(b'%') => {
                text.push(b'%');
                index = index.wrapping_add(1);
                continue;
            }
            Some(b'l' | b'L' | b'm' | b'M') => {
                let mut character = 0_usize;
                while character < M {
                    text.push(module[character]);
                    character = character.wrapping_add(1);
                }
                index = index.wrapping_add(1);
                continue;
            }
            _ => {}
        }
        let mut part = Part {
            justify: Justify::Right,
            padding: 0,
            width: 0,
            plus: false,
        };
        while let Some(&flag) = format.get(index) {
            match flag {
                b'-' => part.justify = Justify::Left,
                b'+' => part.plus = true,
                _ => break,
            }
            index = index.wrapping_add(1);
        }
        let (mut leading_zero, mut has_width) = (false, false);
        let mut conversion = 0_u8;
        while let Some(&digit) = format.get(index) {
            index = index.wrapping_add(1);
            if digit.is_ascii_digit() {
                if digit == b'0' && !has_width {
                    leading_zero = true;
                } else {
                    has_width = true;
                    part.width = part
                        .width
                        .wrapping_mul(10)
                        .wrapping_add(usize::from(digit.wrapping_sub(b'0')));
                }
            } else {
                conversion = digit;
                break;
            }
        }
        let Some(&arg) = args.get(next) else {
            return;
        };
        next = next.wrapping_add(1);
        if matches!(conversion, b's' | b'S') {
            part.padding = b' ';
        } else if leading_zero && part.justify == Justify::Right {
            part.padding = b'0';
            part.justify = Justify::Numeric;
        } else {
            part.padding = b' ';
        }
        match conversion {
            b'b' | b'B' => sized(text, part, 2, leading_zero, unsigned(arg)),
            b'o' | b'O' => sized(text, part, 8, leading_zero, unsigned(arg)),
            b'd' | b'D' => sized(text, part, 10, leading_zero, arg),
            b'h' | b'H' | b'x' | b'X' => {
                sized(text, part, 16, leading_zero, unsigned(arg))
            }
            b'c' | b'C' => characters(text, part, low_byte(arg)),
            b's' | b'S' => characters(text, part, arg),
            b't' | b'T' => {
                if !has_width && !leading_zero {
                    part.width = 20;
                }
                time(text, part, arg);
            }
            _ => {}
        }
    }
    while let Some(&arg) = args.get(next) {
        next = next.wrapping_add(1);
        let part = Part {
            justify: Justify::Right,
            padding: b' ',
            width: if matches!(arg, Arg::Time(_)) { 20 } else { 0 },
            plus: false,
        };
        match arg {
            Arg::Integer { .. } => sized(text, part, base, false, arg),
            Arg::Time(_) => time(text, part, arg),
        }
    }
}

/// `$display`: `format` over `args`, then a newline.
#[inline(always)]
fn display<const F: usize, const A: usize>(
    text: &mut Text,
    format: &[u8; F],
    args: [Arg; A],
) {
    print(text, b"", 10, format, args);
    text.push(b'\n');
}

/// `$displayh`, `$displayo` and `$displayb`: `args` in `base`, then a
/// newline.
#[inline(always)]
fn display_base<const A: usize>(text: &mut Text, base: u64, args: [Arg; A]) {
    print(text, b"", base, b"", args);
    text.push(b'\n');
}

/// `fmt/initial_display.v`, the module `m` under the target
/// `initial_display`: its `initial $display` statements, from
/// `<<<BEGIN>>>` to `<<<END>>>`, print 16-bit unsigned and signed values
/// small and big (`16'haa`, `16'haaaa`, `16'shaa`, `16'shaaaa`) under every
/// flag, leading zero and width of `%d`, `%h`, `%o` and `%b`, the time under
/// `%t`, `"foo"` under `%s` and `%c`, the aliases `%x`, `%X`, `%H`, `%O` and
/// `%B`, the `x` and `z` digits of binary literals, `$displayh`, `$displayo`
/// and `$displayb`, and two formats in one task. `read_verilog` prints the
/// text as it reads the design, `$time` reading 0, and `diff` finds it equal
/// to the text Icarus Verilog prints: the design holds.
const _: () = {
    #[inline(never)]
    fn initial_display(text: &mut Text) {
        display(text, b"<<<BEGIN>>>", []);
        display(text, b"==> small unsigned %%d", []);
        display(text, b":%d:", [value(0xaa, 16)]);
        display(text, b":%-d:", [value(0xaa, 16)]);
        display(text, b":%+d:", [value(0xaa, 16)]);
        display(text, b":%+-d:", [value(0xaa, 16)]);
        display(text, b":%0d:", [value(0xaa, 16)]);
        display(text, b":%-0d:", [value(0xaa, 16)]);
        display(text, b":%+0d:", [value(0xaa, 16)]);
        display(text, b":%+-0d:", [value(0xaa, 16)]);
        display(text, b":%20d:", [value(0xaa, 16)]);
        display(text, b":%-20d:", [value(0xaa, 16)]);
        display(text, b":%+20d:", [value(0xaa, 16)]);
        display(text, b":%+-20d:", [value(0xaa, 16)]);
        display(text, b":%020d:", [value(0xaa, 16)]);
        display(text, b":%-020d:", [value(0xaa, 16)]);
        display(text, b":%+020d:", [value(0xaa, 16)]);
        display(text, b":%+-020d:", [value(0xaa, 16)]);
        display(text, b"==> big unsigned %%d", []);
        display(text, b":%d:", [value(0xaaaa, 16)]);
        display(text, b":%-d:", [value(0xaaaa, 16)]);
        display(text, b":%+d:", [value(0xaaaa, 16)]);
        display(text, b":%+-d:", [value(0xaaaa, 16)]);
        display(text, b":%0d:", [value(0xaaaa, 16)]);
        display(text, b":%-0d:", [value(0xaaaa, 16)]);
        display(text, b":%+0d:", [value(0xaaaa, 16)]);
        display(text, b":%+-0d:", [value(0xaaaa, 16)]);
        display(text, b":%20d:", [value(0xaaaa, 16)]);
        display(text, b":%-20d:", [value(0xaaaa, 16)]);
        display(text, b":%+20d:", [value(0xaaaa, 16)]);
        display(text, b":%+-20d:", [value(0xaaaa, 16)]);
        display(text, b":%020d:", [value(0xaaaa, 16)]);
        display(text, b":%-020d:", [value(0xaaaa, 16)]);
        display(text, b":%+020d:", [value(0xaaaa, 16)]);
        display(text, b":%+-020d:", [value(0xaaaa, 16)]);
        display(text, b"==> small signed %%d", []);
        display(text, b":%d:", [signed(0xaa, 16)]);
        display(text, b":%-d:", [signed(0xaa, 16)]);
        display(text, b":%+d:", [signed(0xaa, 16)]);
        display(text, b":%+-d:", [signed(0xaa, 16)]);
        display(text, b":%0d:", [signed(0xaa, 16)]);
        display(text, b":%-0d:", [signed(0xaa, 16)]);
        display(text, b":%+0d:", [signed(0xaa, 16)]);
        display(text, b":%+-0d:", [signed(0xaa, 16)]);
        display(text, b":%20d:", [signed(0xaa, 16)]);
        display(text, b":%-20d:", [signed(0xaa, 16)]);
        display(text, b":%+20d:", [signed(0xaa, 16)]);
        display(text, b":%+-20d:", [signed(0xaa, 16)]);
        display(text, b":%020d:", [signed(0xaa, 16)]);
        display(text, b":%-020d:", [signed(0xaa, 16)]);
        display(text, b":%+020d:", [signed(0xaa, 16)]);
        display(text, b":%+-020d:", [signed(0xaa, 16)]);
        display(text, b"==> big signed %%d", []);
        display(text, b":%d:", [signed(0xaaaa, 16)]);
        display(text, b":%-d:", [signed(0xaaaa, 16)]);
        display(text, b":%+d:", [signed(0xaaaa, 16)]);
        display(text, b":%+-d:", [signed(0xaaaa, 16)]);
        display(text, b":%0d:", [signed(0xaaaa, 16)]);
        display(text, b":%-0d:", [signed(0xaaaa, 16)]);
        display(text, b":%+0d:", [signed(0xaaaa, 16)]);
        display(text, b":%+-0d:", [signed(0xaaaa, 16)]);
        display(text, b":%20d:", [signed(0xaaaa, 16)]);
        display(text, b":%-20d:", [signed(0xaaaa, 16)]);
        display(text, b":%+20d:", [signed(0xaaaa, 16)]);
        display(text, b":%+-20d:", [signed(0xaaaa, 16)]);
        display(text, b":%020d:", [signed(0xaaaa, 16)]);
        display(text, b":%-020d:", [signed(0xaaaa, 16)]);
        display(text, b":%+020d:", [signed(0xaaaa, 16)]);
        display(text, b":%+-020d:", [signed(0xaaaa, 16)]);
        display(text, b"==> small unsigned %%h", []);
        display(text, b":%h:", [value(0xaa, 16)]);
        display(text, b":%-h:", [value(0xaa, 16)]);
        display(text, b":%0h:", [value(0xaa, 16)]);
        display(text, b":%-0h:", [value(0xaa, 16)]);
        display(text, b":%20h:", [value(0xaa, 16)]);
        display(text, b":%-20h:", [value(0xaa, 16)]);
        display(text, b":%020h:", [value(0xaa, 16)]);
        display(text, b":%-020h:", [value(0xaa, 16)]);
        display(text, b"==> big unsigned %%h", []);
        display(text, b":%h:", [value(0xaaaa, 16)]);
        display(text, b":%-h:", [value(0xaaaa, 16)]);
        display(text, b":%0h:", [value(0xaaaa, 16)]);
        display(text, b":%-0h:", [value(0xaaaa, 16)]);
        display(text, b":%20h:", [value(0xaaaa, 16)]);
        display(text, b":%-20h:", [value(0xaaaa, 16)]);
        display(text, b":%020h:", [value(0xaaaa, 16)]);
        display(text, b":%-020h:", [value(0xaaaa, 16)]);
        display(text, b"==> small signed %%h", []);
        display(text, b":%h:", [signed(0xaa, 16)]);
        display(text, b":%-h:", [signed(0xaa, 16)]);
        display(text, b":%0h:", [signed(0xaa, 16)]);
        display(text, b":%-0h:", [signed(0xaa, 16)]);
        display(text, b":%20h:", [signed(0xaa, 16)]);
        display(text, b":%-20h:", [signed(0xaa, 16)]);
        display(text, b":%020h:", [signed(0xaa, 16)]);
        display(text, b":%-020h:", [signed(0xaa, 16)]);
        display(text, b"==> big signed %%h", []);
        display(text, b":%h:", [signed(0xaaaa, 16)]);
        display(text, b":%-h:", [signed(0xaaaa, 16)]);
        display(text, b":%0h:", [signed(0xaaaa, 16)]);
        display(text, b":%-0h:", [signed(0xaaaa, 16)]);
        display(text, b":%20h:", [signed(0xaaaa, 16)]);
        display(text, b":%-20h:", [signed(0xaaaa, 16)]);
        display(text, b":%020h:", [signed(0xaaaa, 16)]);
        display(text, b":%-020h:", [signed(0xaaaa, 16)]);
        display(text, b"==> small unsigned %%o", []);
        display(text, b":%o:", [value(0xaa, 16)]);
        display(text, b":%-o:", [value(0xaa, 16)]);
        display(text, b":%0o:", [value(0xaa, 16)]);
        display(text, b":%-0o:", [value(0xaa, 16)]);
        display(text, b":%20o:", [value(0xaa, 16)]);
        display(text, b":%-20o:", [value(0xaa, 16)]);
        display(text, b":%020o:", [value(0xaa, 16)]);
        display(text, b":%-020o:", [value(0xaa, 16)]);
        display(text, b"==> big unsigned %%o", []);
        display(text, b":%o:", [value(0xaaaa, 16)]);
        display(text, b":%-o:", [value(0xaaaa, 16)]);
        display(text, b":%0o:", [value(0xaaaa, 16)]);
        display(text, b":%-0o:", [value(0xaaaa, 16)]);
        display(text, b":%20o:", [value(0xaaaa, 16)]);
        display(text, b":%-20o:", [value(0xaaaa, 16)]);
        display(text, b":%020o:", [value(0xaaaa, 16)]);
        display(text, b":%-020o:", [value(0xaaaa, 16)]);
        display(text, b"==> small signed %%o", []);
        display(text, b":%o:", [signed(0xaa, 16)]);
        display(text, b":%-o:", [signed(0xaa, 16)]);
        display(text, b":%0o:", [signed(0xaa, 16)]);
        display(text, b":%-0o:", [signed(0xaa, 16)]);
        display(text, b":%20o:", [signed(0xaa, 16)]);
        display(text, b":%-20o:", [signed(0xaa, 16)]);
        display(text, b":%020o:", [signed(0xaa, 16)]);
        display(text, b":%-020o:", [signed(0xaa, 16)]);
        display(text, b"==> big signed %%o", []);
        display(text, b":%o:", [signed(0xaaaa, 16)]);
        display(text, b":%-o:", [signed(0xaaaa, 16)]);
        display(text, b":%0o:", [signed(0xaaaa, 16)]);
        display(text, b":%-0o:", [signed(0xaaaa, 16)]);
        display(text, b":%20o:", [signed(0xaaaa, 16)]);
        display(text, b":%-20o:", [signed(0xaaaa, 16)]);
        display(text, b":%020o:", [signed(0xaaaa, 16)]);
        display(text, b":%-020o:", [signed(0xaaaa, 16)]);
        display(text, b"==> small unsigned %%b", []);
        display(text, b":%b:", [value(0xaa, 16)]);
        display(text, b":%-b:", [value(0xaa, 16)]);
        display(text, b":%0b:", [value(0xaa, 16)]);
        display(text, b":%-0b:", [value(0xaa, 16)]);
        display(text, b":%20b:", [value(0xaa, 16)]);
        display(text, b":%-20b:", [value(0xaa, 16)]);
        display(text, b":%020b:", [value(0xaa, 16)]);
        display(text, b":%-020b:", [value(0xaa, 16)]);
        display(text, b"==> big unsigned %%b", []);
        display(text, b":%b:", [value(0xaaaa, 16)]);
        display(text, b":%-b:", [value(0xaaaa, 16)]);
        display(text, b":%0b:", [value(0xaaaa, 16)]);
        display(text, b":%-0b:", [value(0xaaaa, 16)]);
        display(text, b":%20b:", [value(0xaaaa, 16)]);
        display(text, b":%-20b:", [value(0xaaaa, 16)]);
        display(text, b":%020b:", [value(0xaaaa, 16)]);
        display(text, b":%-020b:", [value(0xaaaa, 16)]);
        display(text, b"==> small signed %%b", []);
        display(text, b":%b:", [signed(0xaa, 16)]);
        display(text, b":%-b:", [signed(0xaa, 16)]);
        display(text, b":%0b:", [signed(0xaa, 16)]);
        display(text, b":%-0b:", [signed(0xaa, 16)]);
        display(text, b":%20b:", [signed(0xaa, 16)]);
        display(text, b":%-20b:", [signed(0xaa, 16)]);
        display(text, b":%020b:", [signed(0xaa, 16)]);
        display(text, b":%-020b:", [signed(0xaa, 16)]);
        display(text, b"==> big signed %%b", []);
        display(text, b":%b:", [signed(0xaaaa, 16)]);
        display(text, b":%-b:", [signed(0xaaaa, 16)]);
        display(text, b":%0b:", [signed(0xaaaa, 16)]);
        display(text, b":%-0b:", [signed(0xaaaa, 16)]);
        display(text, b":%20b:", [signed(0xaaaa, 16)]);
        display(text, b":%-20b:", [signed(0xaaaa, 16)]);
        display(text, b":%020b:", [signed(0xaaaa, 16)]);
        display(text, b":%-020b:", [signed(0xaaaa, 16)]);
        display(text, b"==> time %%t", []);
        display(text, b":%t:", [Arg::Time(0)]);
        display(text, b":%-t:", [Arg::Time(0)]);
        display(text, b":%0t:", [Arg::Time(0)]);
        display(text, b":%-0t:", [Arg::Time(0)]);
        display(text, b":%10t:", [Arg::Time(0)]);
        display(text, b":%-10t:", [Arg::Time(0)]);
        display(text, b":%015t:", [Arg::Time(0)]);
        display(text, b":%-015t:", [Arg::Time(0)]);
        display(text, b"===> %%s", []);
        display(text, b":%10s:", [string(b"foo")]);
        display(text, b":%010s:", [string(b"foo")]);
        display(text, b":%-10s:", [string(b"foo")]);
        display(text, b":%-010s:", [string(b"foo")]);
        display(text, b"===> %%c", []);
        display(text, b":%10c:", [string(b"foo")]);
        display(text, b":%010c:", [string(b"foo")]);
        display(text, b":%-10c:", [string(b"foo")]);
        display(text, b":%-010c:", [string(b"foo")]);
        display(text, b"==> aliases", []);
        display(text, b":%x:", [signed(0xaa, 16)]);
        display(text, b":%X:", [signed(0xaa, 16)]);
        display(text, b":%H:", [signed(0xaa, 16)]);
        display(text, b":%O:", [signed(0xaa, 16)]);
        display(text, b":%B:", [signed(0xaa, 16)]);
        display(text, b"==> x/z", []);
        display(text, b":%d:", [bits(b"1010101010101010")]);
        display(text, b":%d:", [bits(b"101010101010101x")]);
        display(text, b":%d:", [bits(b"101010101010101z")]);
        display(text, b":%x:", [bits(b"1010101010101010")]);
        display(text, b":%x:", [bits(b"101010101010101x")]);
        display(text, b":%x:", [bits(b"101010101010101z")]);
        display(text, b":%x:", [bits(b"101010101010xxxx")]);
        display(text, b":%x:", [bits(b"101010101010zzzz")]);
        display(text, b":%o:", [bits(b"1010101010101010")]);
        display(text, b":%o:", [bits(b"101010101010101x")]);
        display(text, b":%o:", [bits(b"101010101010101z")]);
        display(text, b":%o:", [bits(b"1010101010101xxx")]);
        display(text, b":%o:", [bits(b"1010101010101zzz")]);
        display(text, b":%b:", [bits(b"1010101010101010")]);
        display(text, b":%b:", [bits(b"101010101010101x")]);
        display(text, b":%b:", [bits(b"101010101010101z")]);
        display(text, b"==> default base", []);
        display_base(text, 16, [value(0xaa, 16)]);
        display_base(text, 8, [value(0xaa, 16)]);
        display_base(text, 2, [value(0xaa, 16)]);
        display(text, b"==> write/format", []);
        print(text, b"", 10, b"%d", [signed(1, 32)]);
        display(text, b"%d", [signed(1, 32)]);
        display(text, b"<<<END>>>", []);
    }

    pending!(initial_display => [Verilog]);
};

/// `fmt/always_full.v`, the module `always_full` under the targets
/// `cxxrtl_always_full` and `always_full_equiv`: the statements of
/// `fmt/initial_display.v` but the markers, the `x` and `z` digits and the
/// commented `$sformatf`, in one `always @(posedge clk)` process. The bench
/// `fmt/always_full_tb.v` raises `clk` at time 1 and ends at time 2, and
/// `fmt/always_full_tb.cc` steps the `write_cxxrtl` model once with
/// `vlog_time() == 1`, so the edge prints once at time 1. The log of
/// `write_cxxrtl -print-output std::cerr` and the log of Icarus Verilog over
/// the Verilog `prep` writes each equal the log of Icarus Verilog over the
/// source: each design holds.
const _: () = {
    #[inline(always)]
    fn always_full(time: u64, text: &mut Text) {
        display(text, b"==> small unsigned %%d", []);
        display(text, b":%d:", [value(0xaa, 16)]);
        display(text, b":%-d:", [value(0xaa, 16)]);
        display(text, b":%+d:", [value(0xaa, 16)]);
        display(text, b":%+-d:", [value(0xaa, 16)]);
        display(text, b":%0d:", [value(0xaa, 16)]);
        display(text, b":%-0d:", [value(0xaa, 16)]);
        display(text, b":%+0d:", [value(0xaa, 16)]);
        display(text, b":%+-0d:", [value(0xaa, 16)]);
        display(text, b":%20d:", [value(0xaa, 16)]);
        display(text, b":%-20d:", [value(0xaa, 16)]);
        display(text, b":%+20d:", [value(0xaa, 16)]);
        display(text, b":%+-20d:", [value(0xaa, 16)]);
        display(text, b":%020d:", [value(0xaa, 16)]);
        display(text, b":%-020d:", [value(0xaa, 16)]);
        display(text, b":%+020d:", [value(0xaa, 16)]);
        display(text, b":%+-020d:", [value(0xaa, 16)]);
        display(text, b"==> big unsigned %%d", []);
        display(text, b":%d:", [value(0xaaaa, 16)]);
        display(text, b":%-d:", [value(0xaaaa, 16)]);
        display(text, b":%+d:", [value(0xaaaa, 16)]);
        display(text, b":%+-d:", [value(0xaaaa, 16)]);
        display(text, b":%0d:", [value(0xaaaa, 16)]);
        display(text, b":%-0d:", [value(0xaaaa, 16)]);
        display(text, b":%+0d:", [value(0xaaaa, 16)]);
        display(text, b":%+-0d:", [value(0xaaaa, 16)]);
        display(text, b":%20d:", [value(0xaaaa, 16)]);
        display(text, b":%-20d:", [value(0xaaaa, 16)]);
        display(text, b":%+20d:", [value(0xaaaa, 16)]);
        display(text, b":%+-20d:", [value(0xaaaa, 16)]);
        display(text, b":%020d:", [value(0xaaaa, 16)]);
        display(text, b":%-020d:", [value(0xaaaa, 16)]);
        display(text, b":%+020d:", [value(0xaaaa, 16)]);
        display(text, b":%+-020d:", [value(0xaaaa, 16)]);
        display(text, b"==> small signed %%d", []);
        display(text, b":%d:", [signed(0xaa, 16)]);
        display(text, b":%-d:", [signed(0xaa, 16)]);
        display(text, b":%+d:", [signed(0xaa, 16)]);
        display(text, b":%+-d:", [signed(0xaa, 16)]);
        display(text, b":%0d:", [signed(0xaa, 16)]);
        display(text, b":%-0d:", [signed(0xaa, 16)]);
        display(text, b":%+0d:", [signed(0xaa, 16)]);
        display(text, b":%+-0d:", [signed(0xaa, 16)]);
        display(text, b":%20d:", [signed(0xaa, 16)]);
        display(text, b":%-20d:", [signed(0xaa, 16)]);
        display(text, b":%+20d:", [signed(0xaa, 16)]);
        display(text, b":%+-20d:", [signed(0xaa, 16)]);
        display(text, b":%020d:", [signed(0xaa, 16)]);
        display(text, b":%-020d:", [signed(0xaa, 16)]);
        display(text, b":%+020d:", [signed(0xaa, 16)]);
        display(text, b":%+-020d:", [signed(0xaa, 16)]);
        display(text, b"==> big signed %%d", []);
        display(text, b":%d:", [signed(0xaaaa, 16)]);
        display(text, b":%-d:", [signed(0xaaaa, 16)]);
        display(text, b":%+d:", [signed(0xaaaa, 16)]);
        display(text, b":%+-d:", [signed(0xaaaa, 16)]);
        display(text, b":%0d:", [signed(0xaaaa, 16)]);
        display(text, b":%-0d:", [signed(0xaaaa, 16)]);
        display(text, b":%+0d:", [signed(0xaaaa, 16)]);
        display(text, b":%+-0d:", [signed(0xaaaa, 16)]);
        display(text, b":%20d:", [signed(0xaaaa, 16)]);
        display(text, b":%-20d:", [signed(0xaaaa, 16)]);
        display(text, b":%+20d:", [signed(0xaaaa, 16)]);
        display(text, b":%+-20d:", [signed(0xaaaa, 16)]);
        display(text, b":%020d:", [signed(0xaaaa, 16)]);
        display(text, b":%-020d:", [signed(0xaaaa, 16)]);
        display(text, b":%+020d:", [signed(0xaaaa, 16)]);
        display(text, b":%+-020d:", [signed(0xaaaa, 16)]);
        display(text, b"==> small unsigned %%h", []);
        display(text, b":%h:", [value(0xaa, 16)]);
        display(text, b":%-h:", [value(0xaa, 16)]);
        display(text, b":%0h:", [value(0xaa, 16)]);
        display(text, b":%-0h:", [value(0xaa, 16)]);
        display(text, b":%20h:", [value(0xaa, 16)]);
        display(text, b":%-20h:", [value(0xaa, 16)]);
        display(text, b":%020h:", [value(0xaa, 16)]);
        display(text, b":%-020h:", [value(0xaa, 16)]);
        display(text, b"==> big unsigned %%h", []);
        display(text, b":%h:", [value(0xaaaa, 16)]);
        display(text, b":%-h:", [value(0xaaaa, 16)]);
        display(text, b":%0h:", [value(0xaaaa, 16)]);
        display(text, b":%-0h:", [value(0xaaaa, 16)]);
        display(text, b":%20h:", [value(0xaaaa, 16)]);
        display(text, b":%-20h:", [value(0xaaaa, 16)]);
        display(text, b":%020h:", [value(0xaaaa, 16)]);
        display(text, b":%-020h:", [value(0xaaaa, 16)]);
        display(text, b"==> small signed %%h", []);
        display(text, b":%h:", [signed(0xaa, 16)]);
        display(text, b":%-h:", [signed(0xaa, 16)]);
        display(text, b":%0h:", [signed(0xaa, 16)]);
        display(text, b":%-0h:", [signed(0xaa, 16)]);
        display(text, b":%20h:", [signed(0xaa, 16)]);
        display(text, b":%-20h:", [signed(0xaa, 16)]);
        display(text, b":%020h:", [signed(0xaa, 16)]);
        display(text, b":%-020h:", [signed(0xaa, 16)]);
        display(text, b"==> big signed %%h", []);
        display(text, b":%h:", [signed(0xaaaa, 16)]);
        display(text, b":%-h:", [signed(0xaaaa, 16)]);
        display(text, b":%0h:", [signed(0xaaaa, 16)]);
        display(text, b":%-0h:", [signed(0xaaaa, 16)]);
        display(text, b":%20h:", [signed(0xaaaa, 16)]);
        display(text, b":%-20h:", [signed(0xaaaa, 16)]);
        display(text, b":%020h:", [signed(0xaaaa, 16)]);
        display(text, b":%-020h:", [signed(0xaaaa, 16)]);
        display(text, b"==> small unsigned %%o", []);
        display(text, b":%o:", [value(0xaa, 16)]);
        display(text, b":%-o:", [value(0xaa, 16)]);
        display(text, b":%0o:", [value(0xaa, 16)]);
        display(text, b":%-0o:", [value(0xaa, 16)]);
        display(text, b":%20o:", [value(0xaa, 16)]);
        display(text, b":%-20o:", [value(0xaa, 16)]);
        display(text, b":%020o:", [value(0xaa, 16)]);
        display(text, b":%-020o:", [value(0xaa, 16)]);
        display(text, b"==> big unsigned %%o", []);
        display(text, b":%o:", [value(0xaaaa, 16)]);
        display(text, b":%-o:", [value(0xaaaa, 16)]);
        display(text, b":%0o:", [value(0xaaaa, 16)]);
        display(text, b":%-0o:", [value(0xaaaa, 16)]);
        display(text, b":%20o:", [value(0xaaaa, 16)]);
        display(text, b":%-20o:", [value(0xaaaa, 16)]);
        display(text, b":%020o:", [value(0xaaaa, 16)]);
        display(text, b":%-020o:", [value(0xaaaa, 16)]);
        display(text, b"==> small signed %%o", []);
        display(text, b":%o:", [signed(0xaa, 16)]);
        display(text, b":%-o:", [signed(0xaa, 16)]);
        display(text, b":%0o:", [signed(0xaa, 16)]);
        display(text, b":%-0o:", [signed(0xaa, 16)]);
        display(text, b":%20o:", [signed(0xaa, 16)]);
        display(text, b":%-20o:", [signed(0xaa, 16)]);
        display(text, b":%020o:", [signed(0xaa, 16)]);
        display(text, b":%-020o:", [signed(0xaa, 16)]);
        display(text, b"==> big signed %%o", []);
        display(text, b":%o:", [signed(0xaaaa, 16)]);
        display(text, b":%-o:", [signed(0xaaaa, 16)]);
        display(text, b":%0o:", [signed(0xaaaa, 16)]);
        display(text, b":%-0o:", [signed(0xaaaa, 16)]);
        display(text, b":%20o:", [signed(0xaaaa, 16)]);
        display(text, b":%-20o:", [signed(0xaaaa, 16)]);
        display(text, b":%020o:", [signed(0xaaaa, 16)]);
        display(text, b":%-020o:", [signed(0xaaaa, 16)]);
        display(text, b"==> small unsigned %%b", []);
        display(text, b":%b:", [value(0xaa, 16)]);
        display(text, b":%-b:", [value(0xaa, 16)]);
        display(text, b":%0b:", [value(0xaa, 16)]);
        display(text, b":%-0b:", [value(0xaa, 16)]);
        display(text, b":%20b:", [value(0xaa, 16)]);
        display(text, b":%-20b:", [value(0xaa, 16)]);
        display(text, b":%020b:", [value(0xaa, 16)]);
        display(text, b":%-020b:", [value(0xaa, 16)]);
        display(text, b"==> big unsigned %%b", []);
        display(text, b":%b:", [value(0xaaaa, 16)]);
        display(text, b":%-b:", [value(0xaaaa, 16)]);
        display(text, b":%0b:", [value(0xaaaa, 16)]);
        display(text, b":%-0b:", [value(0xaaaa, 16)]);
        display(text, b":%20b:", [value(0xaaaa, 16)]);
        display(text, b":%-20b:", [value(0xaaaa, 16)]);
        display(text, b":%020b:", [value(0xaaaa, 16)]);
        display(text, b":%-020b:", [value(0xaaaa, 16)]);
        display(text, b"==> small signed %%b", []);
        display(text, b":%b:", [signed(0xaa, 16)]);
        display(text, b":%-b:", [signed(0xaa, 16)]);
        display(text, b":%0b:", [signed(0xaa, 16)]);
        display(text, b":%-0b:", [signed(0xaa, 16)]);
        display(text, b":%20b:", [signed(0xaa, 16)]);
        display(text, b":%-20b:", [signed(0xaa, 16)]);
        display(text, b":%020b:", [signed(0xaa, 16)]);
        display(text, b":%-020b:", [signed(0xaa, 16)]);
        display(text, b"==> big signed %%b", []);
        display(text, b":%b:", [signed(0xaaaa, 16)]);
        display(text, b":%-b:", [signed(0xaaaa, 16)]);
        display(text, b":%0b:", [signed(0xaaaa, 16)]);
        display(text, b":%-0b:", [signed(0xaaaa, 16)]);
        display(text, b":%20b:", [signed(0xaaaa, 16)]);
        display(text, b":%-20b:", [signed(0xaaaa, 16)]);
        display(text, b":%020b:", [signed(0xaaaa, 16)]);
        display(text, b":%-020b:", [signed(0xaaaa, 16)]);
        display(text, b"==> time %%t", []);
        display(text, b":%t:", [Arg::Time(time)]);
        display(text, b":%-t:", [Arg::Time(time)]);
        display(text, b":%0t:", [Arg::Time(time)]);
        display(text, b":%-0t:", [Arg::Time(time)]);
        display(text, b":%10t:", [Arg::Time(time)]);
        display(text, b":%-10t:", [Arg::Time(time)]);
        display(text, b":%015t:", [Arg::Time(time)]);
        display(text, b":%-015t:", [Arg::Time(time)]);
        display(text, b"===> %%s", []);
        display(text, b":%10s:", [string(b"foo")]);
        display(text, b":%010s:", [string(b"foo")]);
        display(text, b":%-10s:", [string(b"foo")]);
        display(text, b":%-010s:", [string(b"foo")]);
        display(text, b"===> %%c", []);
        display(text, b":%10c:", [string(b"foo")]);
        display(text, b":%010c:", [string(b"foo")]);
        display(text, b":%-10c:", [string(b"foo")]);
        display(text, b":%-010c:", [string(b"foo")]);
        display(text, b"==> aliases", []);
        display(text, b":%x:", [signed(0xaa, 16)]);
        display(text, b":%X:", [signed(0xaa, 16)]);
        display(text, b":%H:", [signed(0xaa, 16)]);
        display(text, b":%O:", [signed(0xaa, 16)]);
        display(text, b":%B:", [signed(0xaa, 16)]);
        display(text, b"==> default base", []);
        display_base(text, 16, [value(0xaa, 16)]);
        display_base(text, 8, [value(0xaa, 16)]);
        display_base(text, 2, [value(0xaa, 16)]);
        display(text, b"==> write/format", []);
        print(text, b"", 10, b"%d", [signed(1, 32)]);
        display(text, b"%d", [signed(1, 32)]);
    }

    #[inline(never)]
    fn cxxrtl_always_full(text: &mut Text) {
        always_full(1, text);
    }

    #[inline(never)]
    fn always_full_equiv(text: &mut Text) {
        always_full(1, text);
    }

    pending!(cxxrtl_always_full, always_full_equiv => [Verilog]);
};

/// `fmt/always_display.v`, the module `m` under the targets
/// `always_display_clk` (`-DEVENT_CLK`, `always @(posedge clk)`),
/// `always_display_clk_rst` (`-DEVENT_CLK_RST`, `always @(posedge clk or
/// negedge rst)`), `always_display_star` (`-DEVENT_STAR`, `always @(*)`) and
/// their `_en` twins (`-DCOND_EN`, `if (en)`): each event prints
/// `$display("data=%d", data)` of the 32-bit unsigned `data`, ten places
/// wide; `rst` stands in the event list alone. `read_verilog; proc;
/// opt_expr -mux_bool; clean` writes the `$print` cell back as Verilog, and
/// the same flow over that Verilog writes it alike (`diff`): each design
/// holds.
const _: () = {
    #[inline(never)]
    fn always_display_clk(data: u32, text: &mut Text) {
        display(text, b"data=%d", [value(u64::from(data), 32)]);
    }

    #[inline(never)]
    fn always_display_clk_rst(data: u32, text: &mut Text) {
        display(text, b"data=%d", [value(u64::from(data), 32)]);
    }

    #[inline(never)]
    fn always_display_star(data: u32, text: &mut Text) {
        display(text, b"data=%d", [value(u64::from(data), 32)]);
    }

    #[inline(never)]
    fn always_display_clk_en(en: bool, data: u32, text: &mut Text) {
        if en {
            display(text, b"data=%d", [value(u64::from(data), 32)]);
        }
    }

    #[inline(never)]
    fn always_display_clk_rst_en(en: bool, data: u32, text: &mut Text) {
        if en {
            display(text, b"data=%d", [value(u64::from(data), 32)]);
        }
    }

    #[inline(never)]
    fn always_display_star_en(en: bool, data: u32, text: &mut Text) {
        if en {
            display(text, b"data=%d", [value(u64::from(data), 32)]);
        }
    }

    pending!(
        always_display_clk,
        always_display_clk_rst,
        always_display_star,
        always_display_clk_en,
        always_display_clk_rst_en,
        always_display_star_en,
        => [Verilog]
    );
};

/// `fmt/roundtrip.v`, the module `m` under the targets of `roundtrip()` in
/// `fmt/generate_mk.py`: on `posedge clk`, `-DBASE_DEC` prints the 32-bit
/// `data` sixteen times through
/// `":%d:%-d:%+d:%+-d:%0d:%-0d:%+0d:%+-0d:%20d:%-20d:%+20d:%+-20d:%020d:%-020d:
/// %+020d:%+-020d:"` (`roundtrip_dec_unsigned`, and `roundtrip_dec_signed`
/// under `-DSIGN="signed"`), and `-DBASE_HEX` eight times through
/// `":%h:%-h:%0h:%-0h:%20h:%-20h:%020h:%-020h:"` (`roundtrip_hex_unsigned`,
/// `roundtrip_hex_signed`); the targets `roundtrip_oct_unsigned`,
/// `roundtrip_oct_signed`, `roundtrip_bin_unsigned` and
/// `roundtrip_bin_signed` define `BASE_HEX` as well, so each prints the
/// hexadecimal line. The bench `fmt/roundtrip_tb.v` clocks `32'haa` and then
/// `32'haaaa`. Two rounds of `read_verilog; proc; clean` write the same
/// Verilog, and Icarus Verilog prints the same log over the source and over
/// each round: each design holds.
const _: () = {
    #[inline(never)]
    fn roundtrip_dec_unsigned(data: u32, text: &mut Text) {
        display(
            text,
            b":%d:%-d:%+d:%+-d:%0d:%-0d:%+0d:%+-0d:%20d:%-20d:%+20d:%+-20d:%020d:%-020d:%+020d:%+-020d:",
            [value(u64::from(data), 32); 16],
        );
    }

    #[inline(never)]
    fn roundtrip_dec_signed(data: u32, text: &mut Text) {
        display(
            text,
            b":%d:%-d:%+d:%+-d:%0d:%-0d:%+0d:%+-0d:%20d:%-20d:%+20d:%+-20d:%020d:%-020d:%+020d:%+-020d:",
            [signed(u64::from(data), 32); 16],
        );
    }

    #[inline(always)]
    fn hex_unsigned(data: u32, text: &mut Text) {
        display(
            text,
            b":%h:%-h:%0h:%-0h:%20h:%-20h:%020h:%-020h:",
            [value(u64::from(data), 32); 8],
        );
    }

    #[inline(always)]
    fn hex_signed(data: u32, text: &mut Text) {
        display(
            text,
            b":%h:%-h:%0h:%-0h:%20h:%-20h:%020h:%-020h:",
            [signed(u64::from(data), 32); 8],
        );
    }

    #[inline(never)]
    fn roundtrip_hex_unsigned(data: u32, text: &mut Text) {
        hex_unsigned(data, text);
    }

    #[inline(never)]
    fn roundtrip_hex_signed(data: u32, text: &mut Text) {
        hex_signed(data, text);
    }

    #[inline(never)]
    fn roundtrip_oct_unsigned(data: u32, text: &mut Text) {
        hex_unsigned(data, text);
    }

    #[inline(never)]
    fn roundtrip_oct_signed(data: u32, text: &mut Text) {
        hex_signed(data, text);
    }

    #[inline(never)]
    fn roundtrip_bin_unsigned(data: u32, text: &mut Text) {
        hex_unsigned(data, text);
    }

    #[inline(never)]
    fn roundtrip_bin_signed(data: u32, text: &mut Text) {
        hex_signed(data, text);
    }

    pending!(
        roundtrip_dec_unsigned,
        roundtrip_dec_signed,
        roundtrip_hex_unsigned,
        roundtrip_hex_signed,
        roundtrip_oct_unsigned,
        roundtrip_oct_signed,
        roundtrip_bin_unsigned,
        roundtrip_bin_signed,
        => [Verilog]
    );
};

/// `fmt/always_comb.v`, the modules `top` and `sub` under the target
/// `cxxrtl_always_comb`: `top` steps `a <= (!a && !b) || (a && !b)` and `b
/// <= (a && !b) || (a && b)` on `posedge clk` from `reg a = 0` and `reg b =
/// 0`, and `sub` answers `y = a & b` and runs `always @* if (y & (y == (a &
/// b))) $display(a, b, y);`, three 1-bit values one place each. The body is
/// one edge of `top` and the evaluation of `sub` after it. The benches
/// `fmt/always_comb_tb.v` and `fmt/always_comb_tb.cc` run two instances over
/// ten edges, and the log of `write_cxxrtl -print-output std::cerr` equals
/// the log of Icarus Verilog: the design holds.
const _: () = {
    #[inline(always)]
    fn sub(a: bool, b: bool, text: &mut Text) -> bool {
        let y = a & b;
        if y & (y == (a & b)) {
            display(
                text,
                b"",
                [
                    value(u64::from(a), 1),
                    value(u64::from(b), 1),
                    value(u64::from(y), 1),
                ],
            );
        }
        y
    }

    #[inline(never)]
    fn cxxrtl_always_comb(a: bool, b: bool, text: &mut Text) -> (bool, bool) {
        let next_a = (!a && !b) || (a && !b);
        let next_b = (a && !b) || (a && b);
        sub(next_a, next_b, text);
        (next_a, next_b)
    }

    pending!(cxxrtl_always_comb => [Verilog]);
};

/// `fmt/display_lm.v`, the modules `top`, `mid` and `bot` under the target
/// `display_lm`: `top` instantiates `mid` and `mid` instantiates `bot`,
/// whose `initial` and `always` blocks each run `$display("%%l: %l\n%%m:
/// %m")`. `read_verilog` prints the `initial` text as it reads the design,
/// and the `write_cxxrtl` model of `top` prints the `always` text on its one
/// step (`fmt/display_lm_tb.cc`); `grep` finds the lines `%l: \bot` and `%m:
/// \bot` in each log: the design holds.
const _: () = {
    #[inline(always)]
    fn bot(text: &mut Text) {
        print(text, b"\\bot", 10, b"%%l: %l\n%%m: %m", []);
        text.push(b'\n');
    }

    #[inline(always)]
    fn mid(text: &mut Text) {
        bot(text);
    }

    #[inline(always)]
    fn top(text: &mut Text) {
        mid(text);
    }

    #[inline(never)]
    fn display_lm(text: &mut Text) {
        top(text);
        top(text);
    }

    pending!(display_lm => [Verilog]);
};
