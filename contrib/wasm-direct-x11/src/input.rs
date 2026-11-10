//! Native keyboard and pointer requests use the existing eDMA X11 transport.
extern crate alloc;

use alloc::vec::Vec;

use wasm_direct_core::{error::ErrorKind, result::Result};

use crate::{
    consts::input::*,
    desktop::connect,
    display::Display,
    keysym::{Keymap, RETURN, SHIFT_L, TAB},
    session::load_keymap,
    wire::{Conn, Setup, pad4},
};

pub struct Input {
    conn: Conn,
    setup: Setup,
    opcode: u8,
    keymap: Keymap,
    mappings: Vec<(u8, Vec<u32>)>,
}

impl Input {
    // 교시: "xtest 같은 소리하네"
    // 교시: "wasm-direct-x11 는 장식이냐?"
    // The X server receives native protocol requests through Conn's eDMA
    // socket. This owner loads no native client library or helper process.
    pub async fn open(display: &Display) -> Result<Self> {
        let (conn, setup) = connect(display).await?;
        let fd = conn.raw_fd();
        match Self::create(conn, setup).await {
            Ok(input) => Ok(input),
            Err(error) => {
                crate::wire::close_socket(fd).await;
                Err(error)
            }
        }
    }

    async fn create(mut conn: Conn, setup: Setup) -> Result<Self> {
        conn.begin(98, 0, 8 + EXTENSION.len() + pad4(EXTENSION.len()));
        conn.u16(EXTENSION.len() as u16);
        conn.u16(0);
        conn.bytes(EXTENSION.as_bytes());
        conn.pad();
        let extension = conn.reply(conn.seq).await?;
        if extension[8] == 0 {
            return Err(ErrorKind::NotFound.into());
        }
        let opcode = extension[9];
        conn.begin(opcode, 0, 8);
        conn.u8(VERSION.0);
        conn.u8(0);
        conn.u16(VERSION.1);
        conn.reply(conn.seq).await?;
        let keymap =
            load_keymap(&mut conn, setup.min_keycode, setup.max_keycode)
                .await?;
        Ok(Self {
            conn,
            setup,
            opcode,
            keymap,
            mappings: Vec::new(),
        })
    }

    fn event(&mut self, kind: u8, detail: u8, root: u32, x: i16, y: i16) {
        self.conn.begin(self.opcode, 2, 36);
        self.conn.u8(kind);
        self.conn.u8(detail);
        self.conn.u16(0);
        self.conn.u32(0);
        self.conn.u32(root);
        self.conn.u32(0);
        self.conn.u32(0);
        self.conn.i16(x);
        self.conn.i16(y);
        self.conn.u32(0);
        self.conn.u32(0);
    }

    async fn sync(&mut self) -> Result<()> {
        self.conn.begin(43, 0, 4);
        self.conn.reply(self.conn.seq).await?;
        if self.conn.errors != 0 {
            return Err(ErrorKind::InvalidData.into());
        }
        if core::mem::take(&mut self.conn.events)
            .iter()
            .any(|event| event[0] & 0x7f == 34)
        {
            self.keymap = load_keymap(
                &mut self.conn,
                self.setup.min_keycode,
                self.setup.max_keycode,
            )
            .await?;
        }
        Ok(())
    }

    pub async fn pointer(
        &mut self,
        x: i32,
        y: i32,
        relative: bool,
    ) -> Result<()> {
        let x = x.try_into().map_err(|_| ErrorKind::InvalidInput)?;
        let y = y.try_into().map_err(|_| ErrorKind::InvalidInput)?;
        self.event(
            MOTION,
            u8::from(relative),
            if relative { 0 } else { self.setup.root },
            x,
            y,
        );
        self.sync().await
    }

    pub async fn button(&mut self, button: u8, down: bool) -> Result<()> {
        let button = *BUTTONS
            .get(usize::from(button))
            .ok_or(ErrorKind::InvalidInput)?;
        self.event(
            if down { BUTTON_PRESS } else { BUTTON_RELEASE },
            button,
            0,
            0,
            0,
        );
        self.sync().await
    }

    pub async fn key(&mut self, symbol: u32, down: bool) -> Result<()> {
        let width = usize::from(self.keymap.per);
        if width == 0 {
            return Err(ErrorKind::InvalidData.into());
        }
        let index = self
            .keymap
            .syms
            .chunks_exact(width)
            .position(|symbols| symbols.contains(&symbol))
            .ok_or(ErrorKind::NotFound)?;
        let code = self
            .keymap
            .min
            .checked_add(index as u8)
            .ok_or(ErrorKind::InvalidData)?;
        self.event(if down { KEY_PRESS } else { KEY_RELEASE }, code, 0, 0, 0);
        self.sync().await
    }

    fn mapping(&mut self, code: u8, symbols: &[u32]) {
        self.conn.begin(100, 1, 8 + symbols.len() * 4);
        self.conn.u8(code);
        self.conn.u8(symbols.len() as u8);
        self.conn.u16(0);
        for symbol in symbols {
            self.conn.u32(*symbol);
        }
    }

    pub async fn text(&mut self, text: &str) -> Result<()> {
        // 교시: "모든 기능이 바로 수행되고"
        // Keep each symbol's mapping for this input owner's lifetime. X11
        // clients fetch their keymap asynchronously after MappingNotify.
        // Reusing one keycode before that fetch loses preceding characters.
        self.keymap = load_keymap(
            &mut self.conn,
            self.setup.min_keycode,
            self.setup.max_keycode,
        )
        .await?;
        let width = usize::from(self.keymap.per);
        if width == 0 {
            return Err(ErrorKind::InvalidData.into());
        }
        let mut keys = Vec::new();
        for character in text.chars() {
            let symbol = match character {
                '\n' | '\r' => RETURN,
                '\t' => TAB,
                character if u32::from(character) <= LATIN1_MAX => {
                    u32::from(character)
                }
                character => UNICODE | u32::from(character),
            };
            let mapped =
                self.keymap.syms.chunks_exact(width).enumerate().find_map(
                    |(index, symbols)| {
                        symbols
                            .iter()
                            .take(TEXT_LEVELS)
                            .position(|value| *value == symbol)
                            .map(|level| (index, level != 0))
                    },
                );
            let (index, shifted) = match mapped {
                Some(value) => value,
                None => {
                    let index = self
                        .keymap
                        .syms
                        .chunks_exact(width)
                        .position(|symbols| {
                            symbols.iter().all(|symbol| *symbol == 0)
                        })
                        .ok_or(ErrorKind::OutOfMemory)?;
                    let code = self.keymap.min + index as u8;
                    let range = index * width..(index + 1) * width;
                    let original = self.keymap.syms[range.clone()].to_vec();
                    self.keymap.syms[range.clone()].fill(symbol);
                    let symbols = self.keymap.syms[range].to_vec();
                    self.mapping(code, &symbols);
                    self.mappings.push((code, original));
                    (index, false)
                }
            };
            keys.push((self.keymap.min + index as u8, shifted));
        }
        self.sync().await?;
        for (code, shifted) in keys {
            if shifted {
                self.key(SHIFT_L, true).await?;
            }
            self.event(KEY_PRESS, code, 0, 0, 0);
            self.event(KEY_RELEASE, code, 0, 0, 0);
            if shifted {
                self.key(SHIFT_L, false).await?;
            }
        }
        self.sync().await
    }

    pub async fn scroll(&mut self, x: i32, y: i32) -> Result<()> {
        for (amount, negative, positive) in [(y, 4, 5), (x, 6, 7)] {
            let button = if amount < 0 { negative } else { positive };
            for _ in 0..amount.unsigned_abs() {
                self.event(BUTTON_PRESS, button, 0, 0, 0);
                self.event(BUTTON_RELEASE, button, 0, 0, 0);
            }
        }
        self.sync().await
    }

    pub async fn close(mut self) {
        for (code, symbols) in core::mem::take(&mut self.mappings) {
            self.mapping(code, &symbols);
        }
        if let Err(error) = self.sync().await {
            ::wasm_direct_core::tracing::warn!(
                "failed to sync the input state: {error}"
            );
        }
        self.conn.close().await;
    }
}
