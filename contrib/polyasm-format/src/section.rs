extern crate alloc;

use alloc::vec::Vec;

stable_enum! {
    /// A standardized executable or metadata section kind.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum SectionKind: u16 {
        ReservedLegacyExecutable1 = 1,
        NativeX86_64 = 2,
        NativeAarch64 = 3,
        NativeRiscv64 = 4,
        WorkLifecycle = 5,
        PolytimeExecutable = 6
    }
    from_number(u16), "Decodes a standardized section number."
}

/// One kind-, version- and length-tagged v6 container section.
///
/// Unknown kinds are preserved so tooling can inspect and round-trip future
/// sections. Consumers grant execution authority only to explicitly supported
/// `(kind, version)` pairs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Section {
    contents: Vec<u8>,
    kind: u16,
    version: u16,
}

impl Section {
    /// Creates a section with an explicit stable kind and version.
    #[inline]
    pub fn new(kind: u16, version: u16, contents: impl Into<Vec<u8>>) -> Self {
        Self {
            contents: contents.into(),
            kind,
            version,
        }
    }

    /// Creates a standardized section.
    #[inline]
    pub fn standardized(
        kind: SectionKind,
        version: u16,
        contents: impl Into<Vec<u8>>,
    ) -> Self {
        Self::new(kind as u16, version, contents)
    }

    /// Returns the exact section bytes.
    #[inline]
    pub fn contents(&self) -> &[u8] {
        &self.contents
    }

    /// Returns the stable section number.
    #[inline]
    pub const fn kind(&self) -> u16 {
        self.kind
    }

    /// Returns the standardized kind, when known to this format version.
    #[inline]
    pub const fn standardized_kind(&self) -> Option<SectionKind> {
        SectionKind::from_number(self.kind)
    }

    /// Returns the section-local format version.
    #[inline]
    pub const fn version(&self) -> u16 {
        self.version
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_unknown_sections_without_granting_them_a_kind() {
        let section = Section::new(0x8000, 9, [1, 2, 3]);

        assert_eq!(section.kind(), 0x8000);
        assert_eq!(section.version(), 9);
        assert_eq!(section.contents(), [1, 2, 3]);
        assert_eq!(section.standardized_kind(), None);
    }
}
