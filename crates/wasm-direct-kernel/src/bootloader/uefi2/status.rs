#[repr(usize)]
pub(super) enum EfiStatus {
    Success = 0,
    BufferTooSmall,
    OutOfResource,
}
