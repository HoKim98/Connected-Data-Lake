//! Every constant of this crate.

use ::polytime_core::ir::Families;

/// The arm where a run rests once the frame of its record returns: the reset
/// writes it into the return cell of that frame.
pub(crate) const DONE: u64 = 0;

/// The arm where a run rests once it traps.
pub(crate) const TRAP: u64 = 1;

/// The first arm of the records, past the two arms where a run rests.
pub(crate) const ARMS: u64 = 2;

/// The frames a run spans at most, the frame of the entered record among them.
pub(crate) const FRAMES: u64 = 64;

/// The families the machine spells beside the integer base: the complex
/// families over integers through the base instructions of their default
/// bodies.
pub(crate) const SPELLS: Families = Families::ATOMIC
    .union(Families::DIVIDE)
    .union(Families::GROW)
    .union(Families::MEMORY)
    .union(Families::ARRAY)
    .union(Families::MATRIX);

/// The functions of the design: the leading zeros, the trailing zeros and the
/// one bits of a 64-bit value.
pub(crate) const FUNCTIONS: &str = "  function [63:0] clz(input [63:0] v);
    integer k;
    begin
      clz = 64'd64;
      for (k = 0; k < 64; k = k + 1) if (v[k]) clz = 63 - k;
    end
  endfunction
  function [63:0] ctz(input [63:0] v);
    integer k;
    begin
      ctz = 64'd64;
      for (k = 63; k >= 0; k = k - 1) if (v[k]) ctz = k;
    end
  endfunction
  function [63:0] popcnt(input [63:0] v);
    integer k;
    begin
      popcnt = 64'd0;
      for (k = 0; k < 64; k = k + 1) popcnt = popcnt + v[k];
    end
  endfunction
";
