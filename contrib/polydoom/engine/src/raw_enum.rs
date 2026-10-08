//! Enums that are also tables of the original game: the variants are numbered
//! `0, 1, 2, ...` in declaration order, and the numbers appear in savegames and
//! in the state/sprite/mobj tables.

/// Declares a field-less enum together with a function that maps a raw index
/// back to the variant.
///
/// The variant list is written once, so the enum and its lookup cannot drift
/// apart. The lookup panics on an index that names no variant (a corrupt
/// savegame or table).
macro_rules! raw_enum {
    (
        $(#[$meta:meta])*
        $vis:vis enum $name:ident, $from_raw:ident, $what:literal {
            $($variant:ident),* $(,)?
        }
    ) => {
        $(#[$meta])*
        $vis enum $name {
            $($variant),*
        }

        $vis fn $from_raw(v: i32) -> $name {
            const ALL: &[$name] = &[$($name::$variant),*];
            usize::try_from(v)
                .ok()
                .and_then(|i| ALL.get(i))
                .copied()
                .unwrap_or_else(|| panic!(concat!("invalid ", $what, " {}"), v))
        }
    };
}
