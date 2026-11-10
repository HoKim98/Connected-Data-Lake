use anyhow::{Result, ensure};

use crate::consts;

pub(super) fn configure(fd: libc::c_int, baud: u32) -> Result<()> {
    // Configure the original 8N1, raw, no-flow-control USB PCM port.
    let mut settings = core::mem::MaybeUninit::<libc::termios2>::uninit();
    ensure!(
        unsafe { libc::ioctl(fd, consts::TCGETS2, settings.as_mut_ptr()) } == 0,
        "Serial settings could not be read"
    );
    let mut settings = unsafe { settings.assume_init() };
    settings.c_iflag = consts::IGNPAR;
    settings.c_oflag = 0;
    settings.c_lflag = 0;
    settings.c_cflag = (settings.c_cflag
        & !(consts::CSIZE
            | consts::PARENB
            | consts::PARODD
            | consts::CSTOPB
            | consts::CRTSCTS
            | consts::CBAUD
            | consts::CIBAUD))
        | consts::CS8
        | consts::CREAD
        | consts::CLOCAL
        | consts::BOTHER;
    settings.c_ispeed = baud;
    settings.c_ospeed = baud;
    settings.c_cc[consts::VMIN] = 1;
    settings.c_cc[consts::VTIME] = 0;
    ensure!(
        unsafe { libc::ioctl(fd, consts::TCSETS2, &settings) } == 0,
        "Serial settings could not be applied"
    );
    // 교시: "물론 동일한 작업을 내가 전화, 문자 등 다른 채널로도 할 수
    // 있어야 한다."
    // USB serial drivers normalize hardware flags in TCSETS2. Its completion
    // owns the result; the returned flags need not reproduce the input bits.
    Ok(())
}
