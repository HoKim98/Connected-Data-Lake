/// Lower ring trait.
///
/// # Safety
///
/// - The upper ring trait should be valid.
pub const unsafe trait LowerRing {
    /// A child [super::UpperRing].
    type Upper: super::UpperRing;

    /// Returns an upper ring reference.
    fn upper(&mut self) -> &mut Self::Upper;
}
