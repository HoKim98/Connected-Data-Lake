//! Every constant this crate defines.

/// Address the board page reports.
pub(crate) const BOARD_IP: &str = "192.168.1.168";

/// Sysfs directory of the board LED.
pub(crate) const LED: &str = "/sys/class/leds/run led";
