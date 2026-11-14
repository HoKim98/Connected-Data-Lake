//! Selection and input observation use the guest's existing X11 transport.
extern crate alloc;
use alloc::vec::Vec;

use wasm_direct_core::{error::ErrorKind, result::Result};

use crate::{
    consts::{observe::*, session::CLIENT_MESSAGE},
    desktop::{atom, connect},
    display::Display,
    keysym::ESCAPE,
    session::load_keymap,
    wire::{Conn, Setup, pad4, u16_at, u32_at},
};

pub(crate) async fn extension(conn: &mut Conn, name: &str) -> Result<(u8, u8)> {
    conn.begin(98, 0, 8 + name.len() + pad4(name.len()));
    conn.u16(name.len() as u16);
    conn.u16(0);
    conn.bytes(name.as_bytes());
    conn.pad();
    let reply = conn.reply(conn.seq).await?;
    if reply[8] == 0 {
        return Err(ErrorKind::NotFound.into());
    }
    Ok((reply[9], reply[10]))
}

pub(crate) async fn events(conn: &mut Conn) -> Result<Vec<[u8; 32]>> {
    conn.begin(43, 0, 4);
    conn.reply(conn.seq).await?;
    if conn.errors != 0 {
        return Err(ErrorKind::InvalidData.into());
    }
    Ok(core::mem::take(&mut conn.events))
}

pub struct Selection {
    conn: Conn,
    event: u8,
    revision: u64,
}

impl Selection {
    // 교시: "xcb 같은 소리하네"
    // 교시: "wasm-direct-x11 는 장식이냐?"
    pub async fn open(display: &Display) -> Result<Self> {
        let (conn, setup) = connect(display).await?;
        let fd = conn.raw_fd();
        match Self::create(conn, setup).await {
            Ok(watch) => Ok(watch),
            Err(error) => {
                crate::wire::close_socket(fd).await;
                Err(error)
            }
        }
    }

    async fn create(mut conn: Conn, setup: Setup) -> Result<Self> {
        let (major, event) = extension(&mut conn, XFIXES).await?;
        conn.begin(major, 0, 12);
        conn.u32(5);
        conn.u32(0);
        conn.reply(conn.seq).await?;
        let selection = atom(&mut conn, CLIPBOARD).await?;
        conn.begin(major, SELECT_SELECTION, 16);
        conn.u32(setup.root);
        conn.u32(selection);
        conn.u32(7);
        events(&mut conn).await?;
        Ok(Self {
            conn,
            event,
            revision: 0,
        })
    }

    pub async fn revision(&mut self) -> Result<u64> {
        for event in events(&mut self.conn).await? {
            if event[0] & 0x7f == self.event {
                self.revision = self.revision.wrapping_add(1);
            }
        }
        Ok(self.revision)
    }

    // 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고"
    /// Sends `window` a client message, which completes the eDMA receive of
    /// the connection that created `window`.
    pub async fn wake(&mut self, window: u32) -> Result<()> {
        self.conn.begin(25, 0, 44);
        self.conn.u32(window);
        self.conn.u32(0);
        self.conn.u8(CLIENT_MESSAGE);
        self.conn.u8(32);
        self.conn.u16(0);
        self.conn.u32(window);
        for word in [0u32; 6] {
            self.conn.u32(word);
        }
        self.conn.flush().await
    }

    pub async fn close(self) {
        self.conn.close().await;
    }
}

pub struct Gesture {
    conn: Conn,
    setup: Setup,
    opcode: u8,
    escape: [bool; 256],
    revision: u64,
    held: bool,
    cancelled: bool,
    consumed: bool,
}

impl Gesture {
    pub async fn open(display: &Display) -> Result<Self> {
        let (conn, setup) = connect(display).await?;
        let fd = conn.raw_fd();
        match Self::create(conn, setup).await {
            Ok(watch) => Ok(watch),
            Err(error) => {
                crate::wire::close_socket(fd).await;
                Err(error)
            }
        }
    }

    async fn create(mut conn: Conn, setup: Setup) -> Result<Self> {
        let (opcode, _) = extension(&mut conn, XINPUT).await?;
        conn.begin(opcode, QUERY_VERSION, 8);
        conn.u16(2);
        conn.u16(0);
        conn.reply(conn.seq).await?;
        conn.begin(opcode, SELECT_EVENTS, 20);
        conn.u32(setup.root);
        conn.u16(1);
        conn.u16(0);
        conn.u16(ALL_MASTER_DEVICES);
        conn.u16(1);
        conn.u32(GESTURE_MASK);
        let mut value = Self {
            conn,
            setup,
            opcode,
            escape: [false; 256],
            revision: 0,
            held: false,
            cancelled: true,
            consumed: true,
        };
        value.mapping().await?;
        Ok(value)
    }

    async fn mapping(&mut self) -> Result<()> {
        let keymap = load_keymap(
            &mut self.conn,
            self.setup.min_keycode,
            self.setup.max_keycode,
        )
        .await?;
        self.escape.fill(false);
        for code in self.setup.min_keycode..=self.setup.max_keycode {
            self.escape[usize::from(code)] = (0..usize::from(keymap.per))
                .any(|level| keymap.keysym(code, level) == ESCAPE);
        }
        Ok(())
    }

    pub async fn update(&mut self) -> Result<()> {
        for event in events(&mut self.conn).await? {
            if event[0] & 0x7f == 34 {
                self.cancelled = true;
                self.mapping().await?;
            } else if event[0] & 0x7f == 35 && event[1] == self.opcode {
                let detail = u32_at(&event, 16);
                match u16_at(&event, 8) {
                    13 if self.escape.get(detail as usize) == Some(&true) => {
                        self.cancelled = true
                    }
                    15 => {
                        self.revision = self.revision.wrapping_add(1);
                        self.held = detail == 1;
                        self.cancelled = !self.held;
                        self.consumed = !self.held;
                    }
                    16 if detail == 1 => self.held = false,
                    _ => (),
                }
            }
        }
        Ok(())
    }

    pub async fn take(&mut self) -> Result<Option<u64>> {
        self.update().await?;
        if self.held || self.cancelled || self.consumed {
            return Ok(None);
        }
        self.consumed = true;
        Ok(Some(self.revision))
    }

    pub async fn current(&mut self, revision: u64) -> Result<bool> {
        self.update().await?;
        Ok(revision == self.revision && !self.held && !self.cancelled)
    }

    pub async fn close(self) {
        self.conn.close().await;
    }
}
