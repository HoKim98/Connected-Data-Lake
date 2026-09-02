use core::arch::asm;

// --- 시리얼 포트 드라이버 (Low Level I/O) ---
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub(super) const COM1_PORT: u16 = 0x3f8; // COM1

mod uart8520 {}

// x86 I/O 명령어 래퍼
#[inline]
unsafe fn outb(port: u16, val: u8) {
    unsafe {
        asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack, preserves_flags))
    }
}

#[inline]
unsafe fn inb(port: u16) -> u8 {
    let ret: u8;
    unsafe {
        asm!("in al, dx",  in("dx") port, out("al") ret, options(nomem, nostack, preserves_flags))
    };
    ret
}

pub(crate) const trait Device {
    fn is_mounted(&self) -> bool;
}

pub(crate) const trait SerialPortInfo: [const] Device {}

pub(crate) const trait SerialPort: [const] SerialPortInfo {
    /// Flush the remaining TX buffer to ensure not to be full.
    fn flush_tx(&self);

    /// Send a string.
    #[inline]
    fn send(&self, s: &str) {
        let mut index = 0;
        while index < s.len() {
            let byte = s.as_bytes()[index];
            if !self.send_u8(byte) {
                break;
            }
            index += 1;
        }
    }

    /// Send an byte character.
    /// Flush the buffer if full.
    /// Returns `true` if succeeded.
    fn send_u8(&self, byte: u8) -> bool {
        // Flush the buffer
        self.flush_tx();

        match byte {
            // escape
            b'\0' => false,
            // newline
            b'\n' => {
                unsafe {
                    self.send_u8_unchecked(b'\r');
                    self.send_u8_unchecked(byte);
                }
                true
            }
            // non-ASCII
            128.. => true,
            // normal word
            _ => {
                unsafe { self.send_u8_unchecked(byte) }
                true
            }
        }
    }

    /// Send an byte character.
    ///
    /// # Safety
    ///
    /// The byte should be valid.
    unsafe fn send_u8_unchecked(&self, byte: u8);
}

pub(crate) const trait SerialPortBuilder:
    [const] SerialPort
{
    fn init(port: u16) -> Self
    where
        Self: Sized;
}

#[cfg(target_arch = "x86_64")]
#[repr(transparent)]
pub(crate) struct X86SerialPort {
    port: u16,
}

#[cfg(target_arch = "x86_64")]
const impl Device for X86SerialPort {
    #[inline]
    fn is_mounted(&self) -> bool {
        true
    }
}

#[cfg(target_arch = "x86_64")]
const impl SerialPortInfo for X86SerialPort {}

#[cfg(target_arch = "x86_64")]
impl SerialPort for X86SerialPort {
    // Flush the buffer
    #[inline]
    fn flush_tx(&self) {
        while unsafe { inb(self.port + 5) & 0x20 } == 0 {
            ::core::hint::spin_loop()
        }
    }

    #[inline]
    unsafe fn send_u8_unchecked(&self, byte: u8) {
        unsafe { outb(self.port, byte) }
    }
}

#[cfg(target_arch = "x86_64")]
impl SerialPortBuilder for X86SerialPort {
    #[inline]
    fn init(port: u16) -> Self {
        unsafe {
            outb(port + 1, 0x00); // 인터럽트 비활성화
            outb(port + 3, 0x80); // DLAB 활성화 (Baud rate 설정용)
            outb(port + 0, 0x03); // 38400 baud (LO byte)
            outb(port + 1, 0x00); // 38400 baud (HI byte)
            outb(port + 3, 0x03); // 8 bits, no parity, one stop bit
            outb(port + 2, 0xC7); // FIFO 활성화
            outb(port + 4, 0x0B); // IRQs enabled, RTS/DSR set
        }
        Self { port }
    }
}

#[repr(C)]
pub(crate) struct BootSerialsInfo<S> {
    pub(crate) com1: S,
}

#[repr(C)]
pub(crate) struct BootInfo<S> {
    pub(crate) serials: BootSerialsInfo<S>,
}
