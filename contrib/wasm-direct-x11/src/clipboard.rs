//! ICCCM clipboard data and incremental transfers on one eDMA connection.
extern crate alloc;

use alloc::{collections::BTreeMap, string::String, vec::Vec};

use wasm_direct_core::{error::ErrorKind, result::Result};

use crate::{
    consts::{clipboard::*, session::ATOM_ATOM},
    desktop::{atom, connect, property},
    display::Display,
    observe::events,
    wire::{Conn, ERROR, Setup, u32_at},
};

struct Transfer {
    window: u32,
    property: u32,
    target: u32,
    data: Vec<u8>,
    offset: usize,
}

pub struct Clipboard {
    pub(crate) conn: Conn,
    pub(crate) window: u32,
    pub(crate) root: u32,
    selection: u32,
    targets: u32,
    incr: u32,
    data: u32,
    chunk: usize,
    owned: BTreeMap<u32, Vec<u8>>,
    transfers: Vec<Transfer>,
}

impl Clipboard {
    // 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능하고,
    // 예외는 없다."
    // 교시: "wasm-direct-x11 는 장식이냐?"
    pub async fn open(display: &Display) -> Result<Self> {
        Self::open_selection(display, SELECTION).await
    }

    pub(crate) async fn open_selection(
        display: &Display,
        name: &str,
    ) -> Result<Self> {
        let (conn, setup) = connect(display).await?;
        let fd = conn.raw_fd();
        match Self::create(conn, setup, name).await {
            Ok(value) => Ok(value),
            Err(error) => {
                crate::wire::close_socket(fd).await;
                Err(error)
            }
        }
    }

    async fn create(mut conn: Conn, setup: Setup, name: &str) -> Result<Self> {
        let selection = atom(&mut conn, name).await?;
        let targets = atom(&mut conn, TARGETS).await?;
        let incr = atom(&mut conn, INCR).await?;
        let data = atom(&mut conn, DATA).await?;
        let window = conn.id();
        conn.begin(1, 0, 36);
        conn.u32(window);
        conn.u32(setup.root);
        conn.i16(0);
        conn.i16(0);
        conn.u16(1);
        conn.u16(1);
        conn.u16(0);
        conn.u16(2);
        conn.u32(0);
        conn.u32(0x800);
        conn.u32(PROPERTY_CHANGE);
        events(&mut conn).await?;
        Ok(Self {
            conn,
            window,
            root: setup.root,
            selection,
            targets,
            incr,
            data,
            chunk: CHUNK_BYTES.min(setup.max_request.saturating_sub(24)),
            owned: BTreeMap::new(),
            transfers: Vec::new(),
        })
    }

    pub fn serving(&self) -> bool {
        !self.owned.is_empty() || !self.transfers.is_empty()
    }

    /// Answers the selection window, the destination that wakes
    /// [`Clipboard::wait`] through another connection.
    #[inline]
    pub fn window(&self) -> u32 {
        self.window
    }

    // 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고"
    /// Awaits the next native packet of the clipboard connection through its
    /// eDMA receive, so a served selection leaves the owning task asleep.
    pub async fn wait(&mut self) -> Result<()> {
        if !self.conn.events.is_empty() {
            return Ok(());
        }
        self.conn.flush().await?;
        let packet = self.conn.packet().await?;
        if packet[0] == ERROR {
            self.conn.errors += 1;
        } else {
            let mut event = [0u8; 32];
            event.copy_from_slice(&packet[..32]);
            self.conn.events.push(event);
        }
        Ok(())
    }

    pub async fn dispatch(&mut self) -> Result<()> {
        for event in events(&mut self.conn).await? {
            self.event(&event)?;
        }
        self.conn.flush().await
    }

    pub(crate) fn event(&mut self, event: &[u8]) -> Result<()> {
        match event[0] & 0x7f {
            SELECTION_CLEAR if u32_at(event, 8) == self.window => {
                self.owned.clear()
            }
            SELECTION_REQUEST if u32_at(event, 8) == self.window => {
                self.request(event)?
            }
            PROPERTY_NOTIFY if event[16] == 1 => {
                if let Some(index) =
                    self.transfers.iter().position(|transfer| {
                        transfer.window == u32_at(event, 4)
                            && transfer.property == u32_at(event, 8)
                    })
                {
                    let transfer = &mut self.transfers[index];
                    let end =
                        (transfer.offset + self.chunk).min(transfer.data.len());
                    property(
                        &mut self.conn,
                        transfer.window,
                        transfer.property,
                        transfer.target,
                        8,
                        &transfer.data[transfer.offset..end],
                    );
                    if end == transfer.offset {
                        self.transfers.remove(index);
                    } else {
                        transfer.offset = end;
                    }
                }
            }
            _ => (),
        }
        Ok(())
    }

    fn request(&mut self, event: &[u8]) -> Result<()> {
        let window = u32_at(event, 12);
        let target = u32_at(event, 20);
        let requested = u32_at(event, 24);
        let mut name = if requested == 0 { target } else { requested };
        if target == self.targets {
            let data = core::iter::once(self.targets)
                .chain(self.owned.keys().copied())
                .flat_map(u32::to_le_bytes)
                .collect::<Vec<_>>();
            property(&mut self.conn, window, name, ATOM_ATOM, 32, &data);
        } else if let Some(data) = self.owned.get(&target) {
            if data.len() <= self.chunk {
                property(&mut self.conn, window, name, target, 8, data);
            } else {
                self.conn.begin(2, 0, 16);
                self.conn.u32(window);
                self.conn.u32(0x800);
                self.conn.u32(PROPERTY_CHANGE);
                property(
                    &mut self.conn,
                    window,
                    name,
                    self.incr,
                    32,
                    &(data.len() as u32).to_le_bytes(),
                );
                self.transfers.push(Transfer {
                    window,
                    property: name,
                    target,
                    data: data.clone(),
                    offset: 0,
                });
            }
        } else {
            name = 0;
        }
        self.conn.begin(25, 0, 44);
        self.conn.u32(window);
        self.conn.u32(0);
        self.conn.u8(SELECTION_NOTIFY);
        self.conn.u8(0);
        self.conn.u16(0);
        self.conn.u32(u32_at(event, 4));
        self.conn.u32(window);
        self.conn.u32(self.selection);
        self.conn.u32(target);
        self.conn.u32(name);
        self.conn.u32(0);
        self.conn.u32(0);
        Ok(())
    }

    pub async fn write(&mut self, formats: &[(&str, &[u8])]) -> Result<()> {
        let mut values = BTreeMap::new();
        for (name, data) in formats {
            if data.len() > MAX_BYTES {
                return Err(ErrorKind::InvalidInput.into());
            }
            let name = atom(&mut self.conn, name).await?;
            values.insert(name, data.to_vec());
        }
        self.dispatch().await?;
        self.owned = values;
        self.conn.begin(22, 0, 16);
        self.conn.u32(self.window);
        self.conn.u32(self.selection);
        self.conn.u32(0);
        self.dispatch().await
    }

    pub async fn read(
        &mut self,
        targets: &[&str],
    ) -> Result<Option<(String, Vec<u8>)>> {
        self.dispatch().await?;
        self.conn.begin(23, 0, 8);
        self.conn.u32(self.selection);
        let owner = u32_at(&self.conn.reply(self.conn.seq).await?, 8);
        if owner == 0 {
            return Ok(None);
        }
        if owner == self.window {
            for name in targets {
                let atom = atom(&mut self.conn, name).await?;
                if let Some(data) = self.owned.get(&atom) {
                    return Ok(Some((String::from(*name), data.clone())));
                }
            }
            return Ok(None);
        }
        let offered = self.convert(self.targets).await?;
        let offered = offered
            .chunks_exact(4)
            .map(|word| u32::from_le_bytes(word.try_into().unwrap_or_default()))
            .collect::<Vec<_>>();
        for name in targets {
            let atom = atom(&mut self.conn, name).await?;
            if offered.contains(&atom) {
                return Ok(Some((
                    String::from(*name),
                    self.convert(atom).await?,
                )));
            }
        }
        Ok(None)
    }

    pub(crate) async fn next(&mut self) -> Result<Vec<u8>> {
        if !self.conn.events.is_empty() {
            return Ok(self.conn.events.remove(0).to_vec());
        }
        self.conn.flush().await?;
        self.conn.packet().await
    }

    async fn convert(&mut self, target: u32) -> Result<Vec<u8>> {
        self.conn.begin(24, 0, 24);
        self.conn.u32(self.window);
        self.conn.u32(self.selection);
        self.conn.u32(target);
        self.conn.u32(self.data);
        self.conn.u32(0);
        loop {
            let event = self.next().await?;
            if event[0] & 0x7f == SELECTION_NOTIFY
                && u32_at(&event, 8) == self.window
                && u32_at(&event, 16) == target
            {
                if u32_at(&event, 20) == 0 {
                    return Err(ErrorKind::NotFound.into());
                }
                break;
            }
            self.event(&event)?;
        }
        let (kind, data) = self.read_property().await?;
        if kind != self.incr {
            return Ok(data);
        }
        let mut result = Vec::new();
        loop {
            let event = self.next().await?;
            if event[0] & 0x7f == PROPERTY_NOTIFY
                && u32_at(&event, 4) == self.window
                && u32_at(&event, 8) == self.data
                && event[16] == 0
            {
                let (_, bytes) = self.read_property().await?;
                if bytes.is_empty() {
                    return Ok(result);
                }
                if result.len() + bytes.len() > MAX_BYTES {
                    return Err(ErrorKind::InvalidData.into());
                }
                result.extend_from_slice(&bytes);
            } else {
                self.event(&event)?;
            }
        }
    }

    async fn read_property(&mut self) -> Result<(u32, Vec<u8>)> {
        self.conn.begin(20, 1, 24);
        self.conn.u32(self.window);
        self.conn.u32(self.data);
        self.conn.u32(0);
        self.conn.u32(0);
        self.conn.u32((MAX_BYTES / 4) as u32);
        let reply = self.conn.reply(self.conn.seq).await?;
        let size = u32_at(&reply, 16) as usize * usize::from(reply[1] / 8);
        if u32_at(&reply, 12) != 0 || size > MAX_BYTES {
            return Err(ErrorKind::InvalidData.into());
        }
        Ok((
            u32_at(&reply, 8),
            reply
                .get(32..32 + size)
                .ok_or(ErrorKind::InvalidData)?
                .to_vec(),
        ))
    }

    pub async fn close(self) {
        self.conn.close().await;
    }
}
