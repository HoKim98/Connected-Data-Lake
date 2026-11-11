use anyhow::{Result, ensure};

use crate::consts::audio::serial;

pub(super) fn configure(fd: libc::c_int, baud: u32) -> Result<()> {
    let mut settings = core::mem::MaybeUninit::<libc::termios>::uninit();
    ensure!(
        unsafe { libc::tcgetattr(fd, settings.as_mut_ptr()) } == 0,
        "Serial settings could not be read"
    );
    let mut settings = unsafe { settings.assume_init() };
    settings.c_iflag = serial::IGNPAR;
    settings.c_oflag = 0;
    settings.c_lflag = 0;
    settings.c_cflag = (settings.c_cflag & serial::HUPCL)
        | serial::CS8
        | serial::CREAD
        | serial::CLOCAL;
    settings.c_cc[serial::VMIN] = 1;
    settings.c_cc[serial::VTIME] = 0;

    // tcsetattr accepts a standard speed; IOSSIOSPEED applies the requested
    // device rate afterwards, as in the original serialport adapter.
    settings.c_ispeed = serial::B9600;
    settings.c_ospeed = serial::B9600;
    ensure!(
        unsafe { libc::tcsetattr(fd, serial::TCSANOW, &settings) } == 0,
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
            && actual.c_cc[serial::VMIN] == 1
            && actual.c_cc[serial::VTIME] == 0,
        "Serial settings were not applied"
    );
    let speed = baud as libc::speed_t;
    ensure!(
        unsafe { libc::ioctl(fd, serial::IOSSIOSPEED, &speed) } == 0,
        "Serial baud rate could not be applied"
    );
    Ok(())
}
