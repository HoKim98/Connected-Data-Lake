//! A native XEMBED tray and its small menu, owned by one eDMA task.
extern crate alloc;

use alloc::{format, string::String, vec::Vec};

use wasm_direct_core::{
    error::{ErrorKind, bail},
    fd::RawFd,
    result::Result,
};

use crate::{
    consts::{session::*, tray::*},
    desktop::{atom, connect, property, property_u32},
    display::Display,
    wire::{
        Conn, ERROR, Setup, Visual, describe_error, i16_at, pad4, u16_at,
        u32_at,
    },
};

/// Tray pixels and labels supplied by its application.
pub struct TraySpec<'a> {
    pub title: &'a str,
    pub labels: &'a [&'a str],
    pub pixels: &'a [u8],
    pub width: u16,
    pub height: u16,
}

/// X11 resources remain on the connection owned by the caller's task.
pub struct Tray {
    conn: Conn,
    setup: Setup,
    icon: u32,
    icon_gc: u32,
    visual: Visual,
    size: (u16, u16),
    image_size: (u16, u16),
    pixels: Vec<u8>,
    menu: u32,
    menu_gc: u32,
    labels: Vec<String>,
    menu_visible: bool,
    selected: Option<usize>,
    about: u32,
    about_gc: u32,
    about_lines: Vec<String>,
    close_label: String,
    wm_delete: u32,
    selection: u32,
    opcode: u32,
    manager: u32,
    shape: Option<u8>,
}

impl Tray {
    // 교시: "wasm-direct-x11 는 장식이냐?"
    // 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱
    // 환경에서는 트레이 아이콘을 가져야 한다."
    pub async fn open(display: &Display, spec: &TraySpec<'_>) -> Result<Self> {
        let (conn, setup) = connect(display).await?;
        let fd = conn.raw_fd();
        match Self::create(conn, setup, display, spec).await {
            Ok(tray) => Ok(tray),
            Err(error) => {
                crate::wire::close_socket(fd).await;
                Err(error)
            }
        }
    }

    async fn create(
        mut conn: Conn,
        setup: Setup,
        display: &Display,
        spec: &TraySpec<'_>,
    ) -> Result<Self> {
        if spec.width == 0
            || spec.height == 0
            || spec.pixels.len()
                != usize::from(spec.width) * usize::from(spec.height) * 4
        {
            return Err(ErrorKind::InvalidInput.into());
        }
        let selection = atom(
            &mut conn,
            &format!("{TRAY_SELECTION}{}", display.name.screen),
        )
        .await?;
        let opcode = atom(&mut conn, TRAY_OPCODE).await?;
        let manager = atom(&mut conn, MANAGER).await?;
        let visual_atom = atom(&mut conn, TRAY_VISUAL).await?;
        let xembed = atom(&mut conn, XEMBED_INFO).await?;
        let protocols = atom(&mut conn, WM_PROTOCOLS).await?;
        let wm_delete = atom(&mut conn, WM_DELETE).await?;
        let owner = selection_owner(&mut conn, selection).await?;
        let preferred = match owner {
            0 => None,
            owner => property_u32(&mut conn, owner, visual_atom).await?,
        }
        .unwrap_or(setup.root_visual);
        let visual = setup
            .visuals
            .iter()
            .find(|visual| visual.id == preferred)
            .copied()
            .ok_or(ErrorKind::InvalidData)?;
        let root_visual = setup
            .visuals
            .iter()
            .find(|visual| visual.id == setup.root_visual)
            .copied()
            .ok_or(ErrorKind::InvalidData)?;
        let shape = if visual.depth < 32 {
            extension(&mut conn, "SHAPE").await?
        } else {
            None
        };
        let colormap = if visual.id == setup.root_visual {
            setup.colormap
        } else {
            let id = conn.id();
            conn.begin(78, 0, 16);
            conn.u32(id);
            conn.u32(setup.root);
            conn.u32(visual.id);
            id
        };
        let icon = window(
            &mut conn,
            &setup,
            visual,
            colormap,
            (ICON_SIZE, ICON_SIZE),
            false,
            true,
        );
        property(
            &mut conn,
            icon,
            xembed,
            xembed,
            32,
            &[0, 0, 0, 0, 1, 0, 0, 0],
        );
        property(
            &mut conn,
            icon,
            ATOM_WM_NAME,
            ATOM_STRING,
            8,
            spec.title.as_bytes(),
        );
        // 교시: "데스크톱 환경에서는 트레이 아이콘을 가져야 한다."
        // XEMBED panels size the plug from its native window hints.
        let mut hints = [0u32; SIZE_HINT_WORDS];
        hints[0] = SIZE_HINT_FLAGS;
        for value in &mut hints[3..7] {
            *value = u32::from(ICON_SIZE);
        }
        let hints: Vec<u8> =
            hints.iter().flat_map(|value| value.to_le_bytes()).collect();
        property(
            &mut conn,
            icon,
            ATOM_WM_NORMAL_HINTS,
            ATOM_WM_SIZE_HINTS,
            32,
            &hints,
        );
        let class = format!("{}\0{}\0", spec.title, spec.title);
        property(
            &mut conn,
            icon,
            ATOM_WM_CLASS,
            ATOM_STRING,
            8,
            class.as_bytes(),
        );
        let menu = window(
            &mut conn,
            &setup,
            root_visual,
            setup.colormap,
            (MENU_WIDTH, MENU_ROW * spec.labels.len() as u16),
            true,
            false,
        );
        let about = window(
            &mut conn,
            &setup,
            root_visual,
            setup.colormap,
            (ABOUT_WIDTH, ABOUT_HEIGHT),
            false,
            false,
        );
        property(
            &mut conn,
            about,
            protocols,
            ATOM_ATOM,
            32,
            &wm_delete.to_le_bytes(),
        );
        let font = conn.id();
        conn.begin(45, 0, 12 + FONT.len() + pad4(FONT.len()));
        conn.u32(font);
        conn.u16(FONT.len() as u16);
        conn.u16(0);
        conn.bytes(FONT);
        conn.pad();
        let icon_gc = graphics(&mut conn, icon, font);
        let menu_gc = graphics(&mut conn, menu, font);
        let about_gc = graphics(&mut conn, about, font);
        conn.begin(2, 0, 16);
        conn.u32(setup.root);
        conn.u32(0x800);
        conn.u32(MASK_STRUCTURE_NOTIFY);
        let mut tray = Self {
            conn,
            setup,
            icon,
            icon_gc,
            visual,
            size: (ICON_SIZE, ICON_SIZE),
            image_size: (spec.width, spec.height),
            pixels: spec.pixels.to_vec(),
            menu,
            menu_gc,
            labels: spec
                .labels
                .iter()
                .map(|label| String::from(*label))
                .collect(),
            menu_visible: false,
            selected: None,
            about,
            about_gc,
            about_lines: Vec::new(),
            close_label: String::new(),
            wm_delete,
            selection,
            opcode,
            manager,
            shape,
        };
        // 교시: "데스크톱 환경에서는 트레이 아이콘을 가져야 한다."
        // A panel that starts after the controller announces MANAGER on the
        // root window, and dispatch docks the icon there.
        if owner != 0 {
            tray.dock(owner);
        }
        tray.sync().await?;
        Ok(tray)
    }

    fn dock(&mut self, owner: u32) {
        let conn = &mut self.conn;
        conn.begin(25, 0, 44);
        conn.u32(owner);
        conn.u32(0);
        conn.u8(CLIENT_MESSAGE);
        conn.u8(32);
        conn.u16(0);
        conn.u32(owner);
        conn.u32(self.opcode);
        conn.u32(0);
        conn.u32(0);
        conn.u32(self.icon);
        conn.u32(0);
        conn.u32(0);
    }

    async fn sync(&mut self) -> Result<()> {
        self.conn.begin(43, 0, 4);
        self.conn.reply(self.conn.seq).await?;
        if self.conn.errors != 0 {
            bail!(InvalidData, "X11 tray: {}", self.conn.notes.join("; "));
        }
        Ok(())
    }

    /// Answers the tray connection's socket descriptor, for a shutdown that
    /// wakes [`Tray::wait`] from its owner's stop.
    #[inline]
    pub fn raw_fd(&self) -> RawFd {
        self.conn.raw_fd()
    }

    // 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고"
    /// Awaits the next native packet of the tray connection through its eDMA
    /// receive, so an idle panel and pointer leave the owning task asleep.
    pub async fn wait(&mut self) -> Result<()> {
        if !self.conn.events.is_empty() {
            return Ok(());
        }
        self.conn.flush().await?;
        let packet = self.conn.packet().await?;
        if packet[0] == ERROR {
            self.conn.errors += 1;
            if self.conn.errors <= 8 {
                self.conn.notes.push(describe_error(&packet));
            }
        } else {
            let mut event = [0u8; 32];
            event.copy_from_slice(&packet[..32]);
            self.conn.events.push(event);
        }
        Ok(())
    }

    /// Dispatches queued native events and returns a chosen menu index.
    pub async fn dispatch(&mut self) -> Result<Option<usize>> {
        self.sync().await?;
        let mut chosen = None;
        for event in core::mem::take(&mut self.conn.events) {
            match event[0] & 0x7f {
                EXPOSE => match u32_at(&event, 4) {
                    window if window == self.icon => self.draw_icon()?,
                    window if window == self.menu => self.draw_menu(),
                    window if window == self.about => self.draw_about(),
                    _ => (),
                },
                CONFIGURE_NOTIFY if u32_at(&event, 8) == self.icon => {
                    self.size = (u16_at(&event, 20), u16_at(&event, 22));
                    self.draw_icon()?;
                }
                // 교시: "데스크톱 환경에서는 트레이 아이콘을 가져야 한다."
                // Publish the icon after the panel has embedded its window.
                REPARENT_NOTIFY
                    if u32_at(&event, 8) == self.icon
                        && u32_at(&event, 12) != self.setup.root =>
                {
                    map(&mut self.conn, self.icon, true);
                    self.draw_icon()?;
                }
                BUTTON_RELEASE if u32_at(&event, 12) == self.icon => {
                    self.show_menu(i16_at(&event, 20), i16_at(&event, 22))
                        .await?;
                }
                MOTION_NOTIFY if u32_at(&event, 12) == self.menu => {
                    let selected = self.menu_index(&event);
                    if self.selected != selected {
                        self.selected = selected;
                        self.draw_menu();
                    }
                }
                BUTTON_RELEASE
                    if u32_at(&event, 12) == self.menu && self.menu_visible =>
                {
                    chosen = self.menu_index(&event);
                    self.hide_menu();
                }
                BUTTON_RELEASE if u32_at(&event, 12) == self.about => {
                    let x = i16_at(&event, 24);
                    let y = i16_at(&event, 26);
                    let left = ((ABOUT_WIDTH - CLOSE_WIDTH) / 2) as i16;
                    if x >= left
                        && x < left + CLOSE_WIDTH as i16
                        && y >= CLOSE_TOP
                        && y < CLOSE_TOP + MENU_ROW as i16
                    {
                        self.hide_about();
                    }
                }
                CLIENT_MESSAGE
                    if u32_at(&event, 4) == self.about
                        && u32_at(&event, 12) == self.wm_delete =>
                {
                    self.hide_about()
                }
                CLIENT_MESSAGE
                    if u32_at(&event, 8) == self.manager
                        && u32_at(&event, 16) == self.selection =>
                {
                    self.dock(u32_at(&event, 20));
                }
                _ => (),
            }
        }
        self.conn.flush().await?;
        Ok(chosen)
    }

    fn menu_index(&self, event: &[u8]) -> Option<usize> {
        let x = i16_at(event, 24);
        let y = i16_at(event, 26);
        (x >= 0 && x < MENU_WIDTH as i16 && y >= 0)
            .then(|| y as usize / usize::from(MENU_ROW))
            .filter(|index| *index < self.labels.len())
    }

    async fn show_menu(&mut self, x: i16, y: i16) -> Result<()> {
        let height = MENU_ROW * self.labels.len() as u16;
        let x = i32::from(x)
            .clamp(0, i32::from(self.setup.width.saturating_sub(MENU_WIDTH)));
        let y = i32::from(y)
            .clamp(0, i32::from(self.setup.height.saturating_sub(height)));
        position(&mut self.conn, self.menu, x, y);
        map(&mut self.conn, self.menu, true);
        self.menu_visible = true;
        self.selected = None;
        self.draw_menu();
        self.conn.begin(26, 0, 24);
        self.conn.u32(self.menu);
        self.conn.u16(POINTER_EVENTS);
        self.conn.u8(1);
        self.conn.u8(1);
        self.conn.u32(0);
        self.conn.u32(0);
        self.conn.u32(0);
        self.conn.reply(self.conn.seq).await?;
        Ok(())
    }

    fn hide_menu(&mut self) {
        self.conn.begin(27, 0, 8);
        self.conn.u32(0);
        map(&mut self.conn, self.menu, false);
        self.menu_visible = false;
    }

    /// Displays the application's English About content in a native window.
    pub async fn show_message(
        &mut self,
        title: &str,
        lines: &[&str],
        close: &str,
    ) -> Result<()> {
        self.about_lines =
            lines.iter().map(|line| String::from(*line)).collect();
        self.close_label = String::from(close);
        property(
            &mut self.conn,
            self.about,
            ATOM_WM_NAME,
            ATOM_STRING,
            8,
            title.as_bytes(),
        );
        position(
            &mut self.conn,
            self.about,
            i32::from(self.setup.width.saturating_sub(ABOUT_WIDTH) / 2),
            i32::from(self.setup.height.saturating_sub(ABOUT_HEIGHT) / 2),
        );
        map(&mut self.conn, self.about, true);
        self.draw_about();
        self.conn.flush().await
    }

    fn hide_about(&mut self) {
        map(&mut self.conn, self.about, false);
    }

    fn draw_menu(&mut self) {
        for (index, label) in self.labels.iter().enumerate() {
            let y = index as i16 * MENU_ROW as i16;
            let color = if self.selected == Some(index) {
                SELECTED
            } else {
                BACKGROUND
            };
            rectangle(
                &mut self.conn,
                self.menu,
                self.menu_gc,
                color,
                (0, y, MENU_WIDTH, MENU_ROW),
            );
            text(
                &mut self.conn,
                self.menu,
                self.menu_gc,
                (TEXT_INSET, y + TEXT_BASELINE),
                label,
            );
        }
    }

    fn draw_about(&mut self) {
        rectangle(
            &mut self.conn,
            self.about,
            self.about_gc,
            BACKGROUND,
            (0, 0, ABOUT_WIDTH, ABOUT_HEIGHT),
        );
        for (index, line) in self.about_lines.iter().enumerate() {
            let x = (ABOUT_WIDTH as i16 - line.len() as i16 * TEXT_CELL) / 2;
            text(
                &mut self.conn,
                self.about,
                self.about_gc,
                (x, ABOUT_TOP + index as i16 * ABOUT_LINE),
                line,
            );
        }
        let x = ((ABOUT_WIDTH - CLOSE_WIDTH) / 2) as i16;
        rectangle(
            &mut self.conn,
            self.about,
            self.about_gc,
            SELECTED,
            (x, CLOSE_TOP, CLOSE_WIDTH, MENU_ROW),
        );
        let x = (ABOUT_WIDTH as i16
            - self.close_label.len() as i16 * TEXT_CELL)
            / 2;
        text(
            &mut self.conn,
            self.about,
            self.about_gc,
            (x, CLOSE_TOP + TEXT_BASELINE),
            &self.close_label,
        );
    }

    fn draw_icon(&mut self) -> Result<()> {
        let (width, height) = self.size;
        if width == 0 || height == 0 {
            return Ok(());
        }
        let format = self
            .setup
            .formats
            .iter()
            .find(|format| format.depth == self.visual.depth)
            .ok_or(ErrorKind::InvalidData)?;
        let bpp = usize::from(format.bpp / 8);
        let stride = (usize::from(width) * usize::from(format.bpp))
            .div_ceil(usize::from(format.pad))
            * usize::from(format.pad / 8);
        let mut bytes = alloc::vec![0; stride * usize::from(height)];
        let mut rectangles = Vec::<(u16, u16, u16)>::new();
        for y in 0..height {
            let sy = usize::from(y) * usize::from(self.image_size.1)
                / usize::from(height);
            let mut run = None;
            for x in 0..width {
                let sx = usize::from(x) * usize::from(self.image_size.0)
                    / usize::from(width);
                let at = (sy * usize::from(self.image_size.0) + sx) * 4;
                let rgba = &self.pixels[at..at + 4];
                let alpha = u32::from(rgba[3]);
                if alpha > 0 {
                    run.get_or_insert(x);
                } else if let Some(start) = run.take() {
                    rectangles.push((start, y, x - start));
                }
                let mut pixel = 0;
                for (value, mask) in rgba.iter().zip([
                    self.visual.red,
                    self.visual.green,
                    self.visual.blue,
                ]) {
                    let value = if self.visual.depth == 32 {
                        u32::from(*value) * alpha / 255
                    } else {
                        u32::from(*value)
                    };
                    pixel |= channel(value, mask);
                }
                if self.visual.depth == 32 {
                    pixel |= channel(
                        alpha,
                        !(self.visual.red
                            | self.visual.green
                            | self.visual.blue),
                    );
                }
                let pixel = if self.setup.msb_first {
                    pixel.to_be_bytes()
                } else {
                    pixel.to_le_bytes()
                };
                let at = usize::from(y) * stride + usize::from(x) * bpp;
                let start = if self.setup.msb_first { 4 - bpp } else { 0 };
                bytes[at..at + bpp].copy_from_slice(&pixel[start..start + bpp]);
            }
            if let Some(start) = run {
                rectangles.push((start, y, width - start));
            }
        }
        if let Some(shape) = self.shape {
            self.conn.begin(shape, 1, 16 + rectangles.len() * 8);
            self.conn.u8(0);
            self.conn.u8(0);
            self.conn.u8(3);
            self.conn.u8(0);
            self.conn.u32(self.icon);
            self.conn.i16(0);
            self.conn.i16(0);
            for (x, y, width) in rectangles {
                self.conn.u16(x);
                self.conn.u16(y);
                self.conn.u16(width);
                self.conn.u16(1);
            }
        }
        self.conn.begin(72, 2, 24 + bytes.len() + pad4(bytes.len()));
        self.conn.u32(self.icon);
        self.conn.u32(self.icon_gc);
        self.conn.u16(width);
        self.conn.u16(height);
        self.conn.i16(0);
        self.conn.i16(0);
        self.conn.u8(0);
        self.conn.u8(self.visual.depth);
        self.conn.u16(0);
        self.conn.bytes(&bytes);
        self.conn.pad();
        Ok(())
    }

    /// Releases all native windows through their eDMA connection.
    pub async fn close(self) {
        self.conn.close().await;
    }
}

fn channel(value: u32, mask: u32) -> u32 {
    if mask == 0 {
        return 0;
    }
    let shift = mask.trailing_zeros();
    let maximum = mask >> shift;
    ((value * maximum / 255) << shift) & mask
}

async fn selection_owner(conn: &mut Conn, selection: u32) -> Result<u32> {
    conn.begin(23, 0, 8);
    conn.u32(selection);
    Ok(u32_at(&conn.reply(conn.seq).await?, 8))
}

async fn extension(conn: &mut Conn, name: &str) -> Result<Option<u8>> {
    conn.begin(98, 0, 8 + name.len() + pad4(name.len()));
    conn.u16(name.len() as u16);
    conn.u16(0);
    conn.bytes(name.as_bytes());
    conn.pad();
    let reply = conn.reply(conn.seq).await?;
    Ok((reply[8] != 0).then_some(reply[9]))
}

fn window(
    conn: &mut Conn,
    setup: &Setup,
    visual: Visual,
    colormap: u32,
    size: (u16, u16),
    override_redirect: bool,
    transparent: bool,
) -> u32 {
    let id = conn.id();
    let parent_background = transparent && visual.depth == setup.root_depth;
    conn.begin(1, visual.depth, 52);
    conn.u32(id);
    conn.u32(setup.root);
    conn.i16(0);
    conn.i16(0);
    conn.u16(size.0);
    conn.u16(size.1);
    conn.u16(0);
    conn.u16(1);
    conn.u32(visual.id);
    conn.u32(
        (if parent_background { 1 } else { 2 }) | 8 | 0x200 | 0x800 | 0x2000,
    );
    conn.u32(if parent_background {
        1
    } else if transparent {
        0
    } else {
        BACKGROUND
    });
    conn.u32(0);
    conn.u32(u32::from(override_redirect));
    conn.u32(WINDOW_EVENTS);
    conn.u32(colormap);
    id
}

fn graphics(conn: &mut Conn, window: u32, font: u32) -> u32 {
    let id = conn.id();
    conn.begin(55, 0, 32);
    conn.u32(id);
    conn.u32(window);
    conn.u32(4 | 8 | 0x4000 | 0x10000);
    conn.u32(FOREGROUND);
    conn.u32(BACKGROUND);
    conn.u32(font);
    conn.u32(0);
    id
}

fn position(conn: &mut Conn, window: u32, x: i32, y: i32) {
    conn.begin(12, 0, 20);
    conn.u32(window);
    conn.u16(3);
    conn.u16(0);
    conn.u32(x as u32);
    conn.u32(y as u32);
}

fn map(conn: &mut Conn, window: u32, visible: bool) {
    conn.begin(if visible { 8 } else { 10 }, 0, 8);
    conn.u32(window);
}

fn rectangle(
    conn: &mut Conn,
    window: u32,
    gc: u32,
    color: u32,
    rect: (i16, i16, u16, u16),
) {
    conn.begin(56, 0, 16);
    conn.u32(gc);
    conn.u32(4);
    conn.u32(color);
    conn.begin(70, 0, 20);
    conn.u32(window);
    conn.u32(gc);
    conn.i16(rect.0);
    conn.i16(rect.1);
    conn.u16(rect.2);
    conn.u16(rect.3);
}

fn text(conn: &mut Conn, window: u32, gc: u32, at: (i16, i16), text: &str) {
    conn.begin(56, 0, 16);
    conn.u32(gc);
    conn.u32(4);
    conn.u32(FOREGROUND);
    conn.begin(76, text.len() as u8, 16 + text.len() + pad4(text.len()));
    conn.u32(window);
    conn.u32(gc);
    conn.i16(at.0);
    conn.i16(at.1);
    conn.bytes(text.as_bytes());
    conn.pad();
}
