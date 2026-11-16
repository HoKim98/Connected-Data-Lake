// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
use core::ffi::CStr;

pub(super) const APPLICATION: &CStr = c"Data Pond";
pub(super) const DESCRIPTION: &CStr =
    c"Your devices, files and desktops in one workspace.";
pub(super) const MENU: [&CStr; 3] = [c"Open", c"About", c"Stop"];
pub(super) const TARGET: &CStr = c"DataPondStatusItemTarget";
pub(super) const SUPERCLASS: &CStr = c"NSObject";
pub(super) const CHOOSE: &CStr = c"choose:";
pub(super) const CHOOSE_TYPES: &CStr = c"v@:@";
pub(super) const CHOICE: &CStr = c"choice";
pub(super) const CHOICE_TYPE: &CStr = c"q";
pub(super) const RUN_LOOP_MODE: &CStr = c"kCFRunLoopDefaultMode";
pub(super) const ABOUT_NAME: &CStr = c"ApplicationName";
pub(super) const ABOUT_ICON: &CStr = c"ApplicationIcon";
pub(super) const ABOUT_CREDITS: &CStr = c"Credits";
pub(super) const ABOUT_VERSION: &CStr = c"Version";
pub(super) const EMPTY: &CStr = c"";
pub(super) const COLOR_SPACE: &CStr = c"NSDeviceRGBColorSpace";
pub(super) const ACCESSORY: isize = 1;
pub(super) const UTF8: usize = 4;
pub(super) const VARIABLE_LENGTH: f64 = -1.0;
pub(super) const ICON_POINTS: f64 = 18.0;
pub(super) const NON_PREMULTIPLIED: usize = 1 << 1;
pub(super) const BITS_PER_SAMPLE: isize = 8;
pub(super) const ALL_EVENTS: u64 = u64::MAX;
pub(super) const NO_CHOICE: isize = -1;
pub(super) const POLL_MILLISECONDS: u64 = 50;
pub(super) const REPLIES: i32 = 1;
