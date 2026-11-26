//! XDND file offers and selection data share the eDMA X11 connection.
use core::pin::pin;

use wasm_direct_core::{
    builtins::time,
    error::ErrorKind,
    futures::future::{Either, select},
    result::Result,
};

use crate::{
    clipboard::Clipboard,
    consts::drag::*,
    desktop::{atom, property_u32},
    display::Display,
    wire::{Conn, u32_at},
};

// 교시: "wasm-direct-x11 는 장식이냐?"
pub async fn files(
    display: &Display,
    uris: &[u8],
    x: i32,
    y: i32,
) -> Result<()> {
    let mut selection = Clipboard::open_selection(display, SELECTION).await?;
    // A target that never finishes, such as xfdesktop behind its own error
    // dialog without a file manager service, answers `TimedOut` after
    // `TRANSFER`, and the selection closes all the same.
    let answer = {
        let transfer = pin!(transfer(&mut selection, uris, x, y));
        let slept = pin!(time::sleep(TRANSFER));
        match select(transfer, slept).await {
            Either::Left((answer, _)) => answer,
            Either::Right(_) => Err(ErrorKind::TimedOut.into()),
        }
    };
    selection.close().await;
    answer
}

async fn transfer(
    selection: &mut Clipboard,
    uris: &[u8],
    x: i32,
    y: i32,
) -> Result<()> {
    let aware = atom(&mut selection.conn, AWARE).await?;
    let proxy = atom(&mut selection.conn, PROXY).await?;
    let enter = atom(&mut selection.conn, ENTER).await?;
    let position = atom(&mut selection.conn, POSITION).await?;
    let status = atom(&mut selection.conn, STATUS).await?;
    let drop = atom(&mut selection.conn, DROP).await?;
    let finished = atom(&mut selection.conn, FINISHED).await?;
    let copy = atom(&mut selection.conn, COPY).await?;
    let uri = atom(&mut selection.conn, URI_LIST).await?;
    let x: i16 = x.try_into().map_err(|_| ErrorKind::InvalidInput)?;
    let y: i16 = y.try_into().map_err(|_| ErrorKind::InvalidInput)?;
    let mut window = selection.root;
    let mut target = None;
    for _ in 0..WINDOW_DEPTH {
        if let Some(version) =
            property_u32(&mut selection.conn, window, aware).await?
        {
            target = Some((window, version.min(VERSION)));
        }
        selection.conn.begin(40, 0, 16);
        selection.conn.u32(selection.root);
        selection.conn.u32(window);
        selection.conn.i16(x);
        selection.conn.i16(y);
        let next = u32_at(&selection.conn.reply(selection.conn.seq).await?, 8);
        if next == 0 {
            break;
        }
        window = next;
    }
    let (window, version) = target.ok_or(ErrorKind::NotFound)?;
    let mut destination = window;
    if let Some(value) =
        property_u32(&mut selection.conn, window, proxy).await?
    {
        if property_u32(&mut selection.conn, value, proxy).await? == Some(value)
        {
            destination = value;
        }
    }
    selection.write(&[(URI_LIST, uris)]).await?;
    let source = selection.window;
    message(
        &mut selection.conn,
        destination,
        window,
        enter,
        [source, version << 24, uri, 0, 0],
    );
    // A target such as xfdesktop asks for the data first and answers the
    // position it holds no data for yet with a refusal, then accepts once
    // the data arrives, so the position goes again on each refusal
    // (XDND: the source sends XdndPosition at each change).
    let mut accepted = false;
    for _ in 0..POSITIONS {
        message(
            &mut selection.conn,
            destination,
            window,
            position,
            [
                source,
                0,
                (u32::from(x as u16) << 16) | u32::from(y as u16),
                0,
                copy,
            ],
        );
        if wait(selection, status, window).await? {
            accepted = true;
            break;
        }
    }
    if !accepted {
        return Err(ErrorKind::InvalidData.into());
    }
    message(
        &mut selection.conn,
        destination,
        window,
        drop,
        [source, 0, 0, 0, 0],
    );
    match wait(selection, finished, window).await? {
        true => Ok(()),
        false => Err(ErrorKind::InvalidData.into()),
    }
}

async fn wait(
    selection: &mut Clipboard,
    kind: u32,
    target: u32,
) -> Result<bool> {
    loop {
        let event = selection.next().await?;
        if event[0] & 0x7f == 33
            && u32_at(&event, 4) == selection.window
            && u32_at(&event, 8) == kind
            && u32_at(&event, 12) == target
        {
            return Ok(u32_at(&event, 16) & 1 != 0);
        }
        selection.event(&event)?;
    }
}

fn message(
    conn: &mut Conn,
    destination: u32,
    window: u32,
    kind: u32,
    data: [u32; 5],
) {
    conn.begin(25, 0, 44);
    conn.u32(destination);
    conn.u32(0);
    conn.u8(33);
    conn.u8(32);
    conn.u16(0);
    conn.u32(window);
    conn.u32(kind);
    for word in data {
        conn.u32(word);
    }
}
