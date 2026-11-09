//! Every constant of this crate.

use ::polytime_core::ir::{Attributes, Families};

/// The families the machine spells beside the integer base: every family
/// apart from `HOST`, since a running shader reaches zero imports, and apart
/// from the tables, the passive data segments and the waits.
pub(crate) const SPELLS: Families = Families::all()
    .difference(Families::HOST.union(Families::TABLE))
    .difference(Families::SEGMENT.union(Families::WAIT));

/// The attributes the machine demands of every record: the shader reaches
/// linear memory with zero bound guards, and a launch holds the device until
/// its loops end.
pub(crate) const DEMANDS: Attributes =
    Attributes::BOUNDED_MEMORY.union(Attributes::BOUNDED_LOOPS);

/// The bounds a trapping truncation of a 32-bit float lies strictly between,
/// for the integers of 32 bits signed and unsigned and of 64 bits signed and
/// unsigned: the largest float at or below the least integer less one, and
/// the least float above the greatest integer.
pub(crate) const BOUNDS_F32: [[f32; 2]; 4] = [
    [-2_147_483_904.0, 2_147_483_648.0],
    [-1.0, 4_294_967_296.0],
    [-9_223_373_136_366_403_584.0, 9_223_372_036_854_775_808.0],
    [-1.0, 18_446_744_073_709_551_616.0],
];

/// The state of a compute run: one storage array of words.
pub(crate) const STORAGE: &str =
    "@group(0) @binding(0) var<storage, read_write> state: array<u32>;\n";

/// The vertex stage of the render module: one triangle over the whole target,
/// whose coordinates `uv` run from 0 to 1 from the left to the right and from
/// the top to the bottom.
pub(crate) const VERTEX: &str = r"struct Pixel { @builtin(position) clip: vec4<f32>, @location(0) uv: vec2<f32> }
@vertex
fn polyasm_vertex(@builtin(vertex_index) k: u32) -> Pixel {
  let c = vec2(f32((k << 1u) & 2u), f32(k & 2u));
  return Pixel(vec4(c * 2.0 - 1.0, 0.0, 1.0), vec2(c.x, 1.0 - c.y));
}
";

/// The module after its two offsets and its state: the stop flag of the
/// invocation, and the functions the statements of the records call. A
/// 64-bit integer is a `vec2<u32>` of its low and high words; `load<n>` and
/// `store<n>` move `n` bits of linear memory at any byte, `wide` widens a
/// word with its sign, `<op>64` spells an operation over 64 bits, `divu64`
/// and `divs64` answer the quotient and the remainder, `min_f32` and
/// `max_f32` answer a NaN for a NaN on either side and order -0 below +0,
/// `sat_*` truncate a float to an integer at the limits of the integer, and
/// `u64_f32` and `i64_f32` round a 64-bit integer to the nearest float.
pub(crate) const PRELUDE: &str = r"var<private> stopped: bool;
fn fbits(x: u32) -> f32 { return bitcast<f32>(x); }
fn is_nan(x: f32) -> bool { return (bitcast<u32>(x) & 0x7fffffffu) > 0x7f800000u; }
fn load8(a: u32) -> u32 { return (state[a >> 2u] >> ((a & 3u) * 8u)) & 0xffu; }
fn load16(a: u32) -> u32 { return load32(a) & 0xffffu; }
fn load32(a: u32) -> u32 {
  let s = (a & 3u) * 8u;
  if s == 0u { return state[a >> 2u]; }
  return (state[a >> 2u] >> s) | (state[(a >> 2u) + 1u] << (32u - s));
}
fn load64(a: u32) -> vec2<u32> { return vec2(load32(a), load32(a + 4u)); }
fn store8(a: u32, x: u32) {
  let s = (a & 3u) * 8u;
  state[a >> 2u] = (state[a >> 2u] & ~(0xffu << s)) | ((x & 0xffu) << s);
}
fn store16(a: u32, x: u32) { store8(a, x); store8(a + 1u, x >> 8u); }
fn store32(a: u32, x: u32) {
  if (a & 3u) == 0u { state[a >> 2u] = x; return; }
  store16(a, x);
  store16(a + 2u, x >> 16u);
}
fn store64(a: u32, x: vec2<u32>) { store32(a, x.x); store32(a + 4u, x.y); }
fn wide(x: u32) -> vec2<u32> { return vec2(x, bitcast<u32>(bitcast<i32>(x) >> 31u)); }
fn add64(a: vec2<u32>, b: vec2<u32>) -> vec2<u32> {
  let x = a.x + b.x;
  return vec2(x, a.y + b.y + select(0u, 1u, x < a.x));
}
fn sub64(a: vec2<u32>, b: vec2<u32>) -> vec2<u32> {
  return vec2(a.x - b.x, a.y - b.y - select(0u, 1u, a.x < b.x));
}
fn neg64(a: vec2<u32>) -> vec2<u32> { return sub64(vec2(0u), a); }
fn abs64(a: vec2<u32>) -> vec2<u32> {
  return select(a, neg64(a), bitcast<i32>(a.y) < 0i);
}
fn mul32(a: u32, b: u32) -> vec2<u32> {
  let p = (a & 0xffffu) * (b & 0xffffu);
  let q = (a & 0xffffu) * (b >> 16u);
  let r = (a >> 16u) * (b & 0xffffu);
  let m = (p >> 16u) + (q & 0xffffu) + (r & 0xffffu);
  let h = (a >> 16u) * (b >> 16u) + (q >> 16u) + (r >> 16u) + (m >> 16u);
  return vec2((m << 16u) | (p & 0xffffu), h);
}
fn mul64(a: vec2<u32>, b: vec2<u32>) -> vec2<u32> {
  let p = mul32(a.x, b.x);
  return vec2(p.x, p.y + a.x * b.y + a.y * b.x);
}
fn shl64(a: vec2<u32>, b: u32) -> vec2<u32> {
  let n = b & 63u;
  if n == 0u { return a; }
  if n < 32u { return vec2(a.x << n, (a.y << n) | (a.x >> (32u - n))); }
  return vec2(0u, a.x << (n - 32u));
}
fn shru64(a: vec2<u32>, b: u32) -> vec2<u32> {
  let n = b & 63u;
  if n == 0u { return a; }
  if n < 32u { return vec2((a.x >> n) | (a.y << (32u - n)), a.y >> n); }
  return vec2(a.y >> (n - 32u), 0u);
}
fn shrs64(a: vec2<u32>, b: u32) -> vec2<u32> {
  let n = b & 63u;
  let y = bitcast<i32>(a.y);
  if n == 0u { return a; }
  if n < 32u { return vec2((a.x >> n) | (a.y << (32u - n)), bitcast<u32>(y >> n)); }
  return vec2(bitcast<u32>(y >> (n - 32u)), bitcast<u32>(y >> 31u));
}
fn rotl64(a: vec2<u32>, b: u32) -> vec2<u32> {
  return shl64(a, b) | shru64(a, 64u - (b & 63u));
}
fn rotr64(a: vec2<u32>, b: u32) -> vec2<u32> {
  return shru64(a, b) | shl64(a, 64u - (b & 63u));
}
fn ltu64(a: vec2<u32>, b: vec2<u32>) -> bool {
  return a.y < b.y || (a.y == b.y && a.x < b.x);
}
fn lts64(a: vec2<u32>, b: vec2<u32>) -> bool {
  return bitcast<i32>(a.y) < bitcast<i32>(b.y) || (a.y == b.y && a.x < b.x);
}
fn divu64(a: vec2<u32>, b: vec2<u32>) -> vec4<u32> {
  var q = vec2(0u);
  var r = vec2(0u);
  for (var k = 63u; k < 64u; k = k - 1u) {
    let c = (r.y >> 31u) != 0u;
    r = shl64(r, 1u) | vec2(shru64(a, k).x & 1u, 0u);
    if c || !ltu64(r, b) {
      r = sub64(r, b);
      q = q | shl64(vec2(1u, 0u), k);
    }
  }
  return vec4(q, r);
}
fn divs64(a: vec2<u32>, b: vec2<u32>) -> vec4<u32> {
  let d = divu64(abs64(a), abs64(b));
  let q = select(d.xy, neg64(d.xy), ((a.y ^ b.y) >> 31u) != 0u);
  return vec4(q, select(d.zw, neg64(d.zw), bitcast<i32>(a.y) < 0i));
}
fn min_f32(a: f32, b: f32) -> f32 {
  if is_nan(a) || is_nan(b) { return fbits(0x7fc00000u); }
  if a == b { return bitcast<f32>(bitcast<u32>(a) | bitcast<u32>(b)); }
  return select(b, a, a < b);
}
fn max_f32(a: f32, b: f32) -> f32 {
  if is_nan(a) || is_nan(b) { return fbits(0x7fc00000u); }
  if a == b { return bitcast<f32>(bitcast<u32>(a) & bitcast<u32>(b)); }
  return select(b, a, a > b);
}
fn whole64(x: f32) -> vec2<u32> {
  let e = (bitcast<u32>(x) >> 23u) & 0xffu;
  let m = (bitcast<u32>(x) & 0x7fffffu) | 0x800000u;
  if e < 127u { return vec2(0u); }
  if e < 150u { return vec2(m >> (150u - e), 0u); }
  return shl64(vec2(m, 0u), e - 150u);
}
fn sat_s32(x: f32) -> u32 {
  if is_nan(x) { return 0u; }
  if x >= 2147483648.0 { return 0x7fffffffu; }
  if x < -2147483648.0 { return 0x80000000u; }
  return bitcast<u32>(i32(x));
}
fn sat_u32(x: f32) -> u32 {
  if is_nan(x) || x <= 0.0 { return 0u; }
  if x >= 4294967296.0 { return 0xffffffffu; }
  return u32(x);
}
fn sat_s64(x: f32) -> vec2<u32> {
  if is_nan(x) { return vec2(0u); }
  if x >= 9223372036854775808.0 { return vec2(0xffffffffu, 0x7fffffffu); }
  if x < -9223372036854775808.0 { return vec2(0u, 0x80000000u); }
  return select(whole64(x), neg64(whole64(x)), x < 0.0);
}
fn sat_u64(x: f32) -> vec2<u32> {
  if is_nan(x) || x <= 0.0 { return vec2(0u); }
  if x >= 18446744073709551616.0 { return vec2(0xffffffffu); }
  return whole64(x);
}
fn u64_f32(a: vec2<u32>) -> f32 {
  if a.y == 0u { return f32(a.x); }
  let n = countLeadingZeros(a.y);
  let t = shl64(a, n);
  return ldexp(f32(t.y | select(0u, 1u, t.x != 0u)), i32(32u - n));
}
fn i64_f32(a: vec2<u32>) -> f32 {
  let m = u64_f32(abs64(a));
  return select(m, -m, bitcast<i32>(a.y) < 0i);
}
";
