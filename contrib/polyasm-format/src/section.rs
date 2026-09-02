extern crate alloc;

use alloc::vec::Vec;

stable_enum! {
    /// A standardized executable or metadata section kind.
    ///
    /// The numbering starts at two because one named the Cranelift
    /// interchange, which no longer exists. The gap is left rather than
    /// closed: renumbering the kinds that survive would change what every
    /// already-linked image means without changing a single call site, and
    /// a number nothing names is refused by [`Section::kind`]'s reader
    /// anyway.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum SectionKind: u16 {
        NativeX86_64 = 2,
        NativeAarch64 = 3,
        NativeRiscv64 = 4,
        WorkLifecycle = 5,
        PolytimeExecutable = 6
    }
    from_number(u16), "Decodes a standardized section number.",
    to_number() -> u16, "Encodes a standardized section number."
}

/// One kind- and length-tagged `.poly` container section.
///
/// A section carries no version of its own. There is one encoding of this
/// format and a reader interprets it directly, so a number saying which
/// encoding to expect could only ever say the one thing every reader already
/// assumes. A kind this build does not name is refused at
/// [`Section::standardized_kind`] rather than carried, because carrying it
/// would be granting an unknown producer a place in an image nothing checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Section {
    contents: Vec<u8>,
    kind: SectionKind,
}

impl Section {
    /// Creates a section of one standardized kind.
    ///
    /// The kind is taken as the enum and not as a number, so a section whose
    /// kind nothing names cannot be built at all; the refusal spread across
    /// every reader is a thing the type now says once.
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
    /// Total rather than optional: a `Section` cannot hold a kind nothing
    /// names, so there is no absence for a caller to handle.
    #[inline]
    pub const fn standardized_kind(&self) -> SectionKind {
        self.kind
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_section_carries_its_kind_and_its_bytes_and_nothing_else() {
        let section =
            Section::standardized(SectionKind::WorkLifecycle, [1, 2, 3]);

        assert_eq!(section.kind(), 5);
        assert_eq!(section.standardized_kind(), SectionKind::WorkLifecycle);
        assert_eq!(section.contents(), [1, 2, 3]);
    }

    #[test]
    fn an_unnamed_section_number_decodes_to_nothing() {
        assert_eq!(SectionKind::from_number(1), None);
        assert_eq!(SectionKind::from_number(0x8000), None);
    }
}
