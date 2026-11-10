use anyhow::{Result, ensure};

use crate::consts;

// IOKit/serial/ioss.h: _IOW('T', 2, speed_t). The payload has the native
// speed_t width, including the 64-bit IOSerial interface on Apple silicon.
const IOSSIOSPEED: libc::c_ulong = 0x8000_0000
    | ((core::mem::size_of::<libc::speed_t>() as libc::c_ulong) << 16)
    | ((b'T' as libc::c_ulong) << 8)
    | 2;

pub(super) fn configure(fd: libc::c_int, baud: u32) -> Result<()> {
    let mut settings = core::mem::MaybeUninit::<libc::termios>::uninit();
    ensure!(
        unsafe { libc::tcgetattr(fd, settings.as_mut_ptr()) } == 0,
        "Serial settings could not be read"
    );
    let mut settings = unsafe { settings.assume_init() };
    settings.c_iflag = consts::IGNPAR;
    settings.c_oflag = 0;
    settings.c_lflag = 0;
    settings.c_cflag = (settings.c_cflag & consts::HUPCL)
        | consts::CS8
        | consts::CREAD
        | consts::CLOCAL;
    settings.c_cc[consts::VMIN] = 1;
    settings.c_cc[consts::VTIME] = 0;

    // tcsetattr accepts a standard speed; IOSSIOSPEED applies the requested
    // device rate afterwards, as in the original serialport adapter.
    settings.c_ispeed = consts::B9600;
    settings.c_ospeed = consts::B9600;
    ensure!(
        unsafe { libc::tcsetattr(fd, consts::TCSANOW, &settings) } == 0,
        "Serial settings could not be applied"
    );
    let mut actual = core::mem::MaybeUninit::<libc::termios>::uninit();
    ensure!(
        unsafe { libc::tcgetattr(fd, actual.as_mut_ptr()) } == 0,
        "Serial settings could not be verified"
    );
    let actual = unsafe { actual.assume_init() };
    ensure!(
        actual.c_iflag == settings.c_iflag
            && actual.c_oflag == settings.c_oflag
            && actual.c_lflag == settings.c_lflag
            && actual.c_cflag == settings.c_cflag
            && actual.c_cc[consts::VMIN] == 1
            && actual.c_cc[consts::VTIME] == 0,
        "Serial settings were not applied"
    );
    let speed = baud as libc::speed_t;
    ensure!(
        unsafe { libc::ioctl(fd, IOSSIOSPEED, &speed) } == 0,
        "Serial baud rate could not be applied"
    );
    Ok(())
}
