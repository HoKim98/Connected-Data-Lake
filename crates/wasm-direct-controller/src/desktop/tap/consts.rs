//! The private tap of the sound of a macOS session.

use core::ffi::CStr;

/// The method that makes an object of a class.
pub(super) const ALLOC: &CStr = c"alloc";

/// The service of TCC of the sound of the session a tap reads.
pub(super) const AUDIO_CAPTURE: &CStr = c"kTCCServiceAudioCapture";

/// The empty array of Foundation, the processes the tap leaves out.
pub(super) const ARRAY: (&CStr, &CStr) = (c"NSArray", c"array");

/// The array of Foundation of one object.
pub(super) const ARRAY_OF: (&CStr, &CStr) = (c"NSArray", c"arrayWithObject:");

/// The function that makes an aggregate device of a dictionary.
pub(super) const CREATE_DEVICE: &CStr = c"AudioHardwareCreateAggregateDevice";

/// The function that makes a tap of a `CATapDescription` (macOS 14.2 and
/// later).
pub(super) const CREATE_TAP: &CStr = c"AudioHardwareCreateProcessTap";

/// The handle of dlsym(3) that searches every image of the process
/// (`RTLD_DEFAULT`).
pub(super) const DEFAULT: isize = -2;

/// The description of a stereo tap of the whole sound of the session but the
/// processes of an array.
pub(super) const DESCRIPTION: (&CStr, &CStr) = (
    c"CATapDescription",
    c"initStereoGlobalTapButExcludeProcesses:",
);

/// The function that ends an aggregate device.
pub(super) const DESTROY_DEVICE: &CStr = c"AudioHardwareDestroyAggregateDevice";

/// The function that ends a tap.
pub(super) const DESTROY_TAP: &CStr = c"AudioHardwareDestroyProcessTap";

/// The dictionary of Foundation of objects and their keys.
pub(super) const DICTIONARY: (&CStr, &CStr) =
    (c"NSDictionary", c"dictionaryWithObjects:forKeys:count:");

/// The send of a datagram or a stream part that answers `EAGAIN` at once
/// when the socket holds no room for it (`MSG_DONTWAIT`).
pub(super) const DONTWAIT: i32 = 0x80;

/// The key of a tap of an aggregate device that keeps its clock in step
/// (`kAudioSubTapDriftCompensationKey`).
pub(super) const DRIFT: &CStr = c"drift";

/// The bytes of an `AudioStreamBasicDescription`.
pub(super) const FORMAT: usize = 40;

/// The bytes the IOProc interleaves at once at most: 4096 stereo frames of
/// 32-bit floats.
pub(super) const FRAMES: usize = 32_768;

/// The answer of `PREFLIGHT` for a service TCC grants (Datas-iMac.local: 0
/// for `kTCCServiceSystemPolicyAllFiles` of a granted process, 2 for
/// `kTCCServiceAudioCapture` of one without a grant).
pub(super) const GRANTED: i32 = 0;

/// The global scope of a property (`kAudioObjectPropertyScopeGlobal`).
pub(super) const GLOBAL: u32 = u32::from_be_bytes(*b"glob");

/// The key of the name of an aggregate device (`kAudioAggregateDeviceNameKey`).
pub(super) const KEY_NAME: &CStr = c"name";

/// The key of an aggregate device seen by its own process alone
/// (`kAudioAggregateDeviceIsPrivateKey`).
pub(super) const KEY_PRIVATE: &CStr = c"private";

/// The key of the taps of an aggregate device
/// (`kAudioAggregateDeviceTapListKey`).
pub(super) const KEY_TAPS: &CStr = c"taps";

/// The key of the UID of an aggregate device or of one of its taps.
pub(super) const KEY_UID: &CStr = c"uid";

/// The method of the mute behavior of a tap.
pub(super) const MUTE: &CStr = c"setMuteBehavior:";

/// The name of the tap and of its aggregate device.
pub(super) const NAME: &CStr = c"Data Pond sound";

/// The level and the option of a socket that keeps a send to a peer that
/// left from raising SIGPIPE (`SOL_SOCKET`, `SO_NOSIGPIPE`).
pub(super) const NO_SIGPIPE: (i32, i32) = (0xFFFF, 0x1022);

/// The number of Foundation of a boolean.
pub(super) const NUMBER: (&CStr, &CStr) = (c"NSNumber", c"numberWithBool:");

/// The function of TCC that reads the grant of a service without a prompt.
pub(super) const PREFLIGHT: &CStr = c"TCCAccessPreflight";

/// The method of a tap seen by its own process alone.
pub(super) const PRIVATE: &CStr = c"setPrivate:";

/// The method that hands an object back.
pub(super) const RELEASE: &CStr = c"release";

/// The method of the name of a tap.
pub(super) const SET_NAME: &CStr = c"setName:";

/// The string of Foundation of UTF-8 bytes.
pub(super) const STRING: (&CStr, &CStr) =
    (c"NSString", c"stringWithUTF8String:");

/// The property of the format of the PCM of a tap (`kAudioTapPropertyFormat`).
pub(super) const TAP_FORMAT: u32 = u32::from_be_bytes(*b"tfmt");

/// The property of the UID of a tap (`kAudioTapPropertyUID`).
pub(super) const TAP_UID: u32 = u32::from_be_bytes(*b"tuid");

/// The mute behavior that leaves the sound of the session on its output
/// (`CATapUnmuted`).
pub(super) const UNMUTED: isize = 0;

/// A new UUID of Foundation and its string.
pub(super) const UUID: (&CStr, &CStr, &CStr) =
    (c"NSUUID", c"UUID", c"UUIDString");
