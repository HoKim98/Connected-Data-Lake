extern crate alloc;

use alloc::vec::Vec;

crate::stable_enum! {
    /// A standardized executable or metadata section kind.
    ///
    /// The numbering starts at two: zero and one name zero kinds. The gap
    /// stays, because renumbering the kinds that follow would change what
    /// every linked image means, and a number every kind leaves unnamed stops at
    /// [`Section::kind`]'s reader.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum SectionKind: u16 {
        NativeX86_64 = 2,
        NativeAarch64 = 3,
        NativeRiscv64 = 4,
        WorkLifecycle = 5,
        PolytimeExecutable = 6,
        Port = 7,
        C = 8,
        Pulley = 9
    }
    from_number(u16), "Decodes a standardized section number.",
    to_number() -> u16, "Encodes a standardized section number."
}

/// One kind- and length-tagged `.poly` container section.
///
/// A section carries zero revision fields of its own. This format has one
/// encoding, and format and a reader interprets it directly, so a number saying
/// which encoding to expect would only ever say the one thing every reader
/// assumes. A kind this build leaves unnamed stops at
/// [`Section::standardized_kind`], because carrying it would grant an
/// unknown producer a place in an image every check skips.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Section {
    contents: Vec<u8>,
    kind: SectionKind,
}

impl Section {
    /// Creates a section of one standardized kind.
    ///
    /// The kind is taken as the enum instead of a number, so every section
    /// built here carries a kind the format names, and the type says so
    /// once for every reader.
    #[inline]
    pub fn standardized(
        kind: SectionKind,
        contents: impl Into<Vec<u8>>,
    ) -> Self {
        Self {
            contents: contents.into(),
            kind,
        }
    }

    /// Returns the exact section bytes.
    #[inline]
    pub fn contents(&self) -> &[u8] {
        &self.contents
    }

    /// Returns the stable section number this kind encodes as.
    #[inline]
    pub const fn kind(&self) -> u16 {
        self.kind.to_number()
    }

    /// Returns the standardized kind this section is.
    ///
    /// Total rather than optional: a `Section` holds only a kind something
    /// names, so a caller handles zero absences.
    #[inline]
    pub const fn standardized_kind(&self) -> SectionKind {
        self.kind
    }
}
