use super::{event::EfiEvent, status::EfiStatus};

type EfiInputReset =
    extern "efiapi" fn(this: &EfiSimpleTextInputProtocol, extended_verification: bool) -> EfiStatus;

type EfiInputReadKey =
    extern "efiapi" fn(this: &EfiSimpleTextInputProtocol, key: &mut EfiInputKey) -> EfiStatus;

pub(super) struct EfiInputKey {
    scan_code: u16,
    unicode_char: u16,
}

/// The Simple Text Input protocol defines the minimum input required to support the ConsoleIn device.
///
/// This protocol is used to obtain input from the ConsoleIn device.
/// The EFI specification requires that the [EfiSimpleTextInputProtocol] supports the same languages
/// as the corresponding [EfiSimpleTextOutputProtocol].
///
#[repr(C)]
pub(super) struct EfiSimpleTextInputProtocol<'a> {
    /// Reset the ConsoleIn device, [EfiSimpleTextInputProtocol::reset].
    reset: &'a EfiInputReset,

    /// Returns the next input character, [EfiSimpleTextInputProtocol::read_key_stroke].
    read_key_stroke: &'a EfiInputReadKey,

    /// Event to use with [EfiBootServices::wait_for_event] to wait for a key to be available.
    wait_for_key: &'a EfiEvent,
}

impl<'a> EfiSimpleTextInputProtocol<'a> {
    /// Reset the input device hardware.
    ///
    #[inline]
    pub(super) fn reset(&self, extended_verification: bool) -> EfiStatus {
        (self.reset)(self, extended_verification)
    }

    /// Reads the next keystroke from the input device.
    ///
    #[inline]
    pub(super) fn read_key_stroke(&self, key: &mut EfiInputKey) -> EfiStatus {
        (self.read_key_stroke)(self, key)
    }

    /// Returns the event to use with [EfiBootServices::wait_for_event] to wait for a key to be available.
    #[inline]
    pub(super) fn wait_for_key(&'a self) -> &'a EfiEvent {
        self.wait_for_key
    }
}

/// This protocol is used to control text-based output devices.
///
/// The Simple Text Output protocol defines the minimum requirements for a text-based `con_out` device.
/// The EFI specification requires that the [EfiSimpleTextInputProtocol] support the same languages
/// as the corresponding [EfiSimpleTextOutputProtocol].
///
#[repr(C)]
pub(super) struct EfiSimpleTextOutputProtocol<'a> {
    /// Reset the ConsoleIn device, [EfiSimpleTextInputProtocol::reset].
    reset: &'a EfiInputReset,

    /// Returns the next input character, [EfiSimpleTextInputProtocol::read_key_stroke].
    read_key_stroke: &'a EfiInputReadKey,

    /// Event to use with [EfiBootServices::wait_for_event] to wait for a key to be available.
    wait_for_key: &'a EfiEvent,
}
