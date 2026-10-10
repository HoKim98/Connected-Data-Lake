//! Every constant this crate defines.

/// The decimal scale of the canonical Q6 revenue scalar.
pub(crate) const CANONICAL_SCALE: i8 = 4;

/// The ranged reads in flight of the oracle's Result Return call.
pub(crate) const ORACLE_RESULT_RETURN_DEPTH: u32 = 8;

/// The TPC-H Q6 statement.
pub(crate) const Q6: &str = "
SELECT SUM(l_extendedprice * l_discount) AS revenue
FROM lineitem
WHERE l_shipdate >= DATE '1994-01-01'
  AND l_shipdate < DATE '1995-01-01'
  AND l_discount BETWEEN 0.05 AND 0.07
  AND l_quantity < 24
";
