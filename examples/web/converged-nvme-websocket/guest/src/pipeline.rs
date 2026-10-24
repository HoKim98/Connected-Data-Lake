//! Bounded direct requests with ordered responses and dependent I/O ordering.

use alloc::{boxed::Box, collections::VecDeque, vec::Vec};
use core::{
    future::poll_fn,
    pin::{Pin, pin},
    task::Poll,
};

use wasm_direct_core::{
    error::Error,
    primitive::{Primitive, U64Primitive},
    result::Result,
};

use crate::{
    FrameReader, Incoming, close,
    direct::{Direct, Packet},
    frame,
    protocol::*,
    receive, receive_masked, send, trace,
};

type Receive =
    Pin<Box<dyn Future<Output = (FrameReader, Packet, Result<Incoming>)>>>;
type Execute<'a> = Pin<Box<dyn Future<Output = (Packet, Reply)> + 'a>>;
type Send<'a> =
    Pin<Box<dyn Future<Output = (Packet, Result<Option<u32>>)> + 'a>>;
type Piece<'a> = (usize, usize, &'a mut [u8], Result<()>);
type PieceWork<'a> = Pin<Box<dyn Future<Output = Piece<'a>> + 'a>>;

enum Reply {
    Failed(Error),
    Binary {
        length: usize,
        id: u32,
    },
    ReadStream {
        request: Request,
        count: usize,
        span: usize,
        ranges: usize,
    },
    Control {
        opcode: u8,
        length: usize,
        closing: bool,
    },
    Close(u16),
}

struct Entry<'a> {
    request: Option<Request>,
    waiting: Option<(Packet, usize)>,
    active: Option<Execute<'a>>,
    ready: Option<(Packet, Reply)>,
    write_mask: Option<[u8; 4]>,
}

impl Entry<'_> {
    fn ready(packet: Packet, reply: Reply) -> Self {
        Self {
            request: None,
            waiting: None,
            active: None,
            ready: Some((packet, reply)),
            write_mask: None,
        }
    }

    fn unfinished(&self) -> bool {
        self.waiting.is_some()
            || self.active.is_some()
            || self.ready.as_ref().is_some_and(|(_, reply)| {
                matches!(reply, Reply::ReadStream { .. })
            })
    }
}

fn depends_on(request: Request, previous: Request) -> bool {
    request.op == FLUSH
        || previous.op == FLUSH
        || ((request.op == WRITE || previous.op == WRITE)
            && request.lba < previous.lba + u64::from(previous.blocks)
            && previous.lba < request.lba + u64::from(request.blocks))
}

/// One request a connection serves: the devices it reaches, its socket, its
/// connection number and the request.
#[derive(Copy, Clone)]
struct Served<'a> {
    direct: &'a Direct,
    fd: i32,
    conn: u32,
    request: Request,
}

/// The bytes and ranges each direction streams on one connection.
#[derive(Copy, Clone)]
pub(crate) struct Streams {
    pub(crate) read_bytes: usize,
    pub(crate) read_ranges: usize,
    pub(crate) write_bytes: usize,
    pub(crate) write_ranges: usize,
}

/// What one connection serves: its namespace geometry, its reply policy and
/// its streams.
pub(crate) struct Settings {
    pub(crate) capacity: u64,
    pub(crate) block_size: u32,
    pub(crate) nsid: u32,
    pub(crate) readonly: bool,
    pub(crate) ready_replies: bool,
    pub(crate) reuse_write_packet: bool,
    pub(crate) streams: Streams,
}

fn execute(
    served: Served<'_>,
    count: usize,
    mut packet: Packet,
    write_mask: Option<[u8; 4]>,
    streams: Streams,
) -> Execute<'_> {
    let Served {
        direct,
        conn,
        request,
        ..
    } = served;
    let Streams {
        read_bytes: read_stream_bytes,
        read_ranges: read_stream_ranges,
        write_bytes: write_stream_bytes,
        write_ranges: write_stream_ranges,
    } = streams;
    Box::pin(async move {
        if let Some(mask) = write_mask {
            trace(conn, request.id, "guest-device-submit");
            let result = write_ring(
                served,
                packet.payload_mut(count),
                mask,
                write_stream_bytes,
                write_stream_ranges,
            )
            .await;
            if let Err(error) = result {
                return (packet, Reply::Failed(error));
            }
            trace(conn, request.id, "guest-device-complete");
            packet.completion(request, OK, 0);
            return (
                packet,
                Reply::Binary {
                    length: HEADER,
                    id: request.id,
                },
            );
        }
        if request.op == READ && read_stream_bytes > 0 {
            return (
                packet,
                Reply::ReadStream {
                    request,
                    count,
                    span: read_stream_bytes,
                    ranges: read_stream_ranges,
                },
            );
        }
        trace(conn, request.id, "guest-device-submit");
        let (status, length) =
            match direct.execute(request, count, &mut packet).await {
                Ok(length) => (OK, length),
                Err(error) => {
                    ::wasm_direct_core::tracing::warn!(
                        connection = conn, id = request.id, %error,
                        "direct guest request failed"
                    );
                    (IO_ERROR, 0)
                }
            };
        trace(conn, request.id, "guest-device-complete");
        packet.completion(request, status, length);
        (
            packet,
            Reply::Binary {
                length: HEADER + length,
                id: request.id,
            },
        )
    })
}

/// Consumes a rejected WRITE body before its ordinary CNV1 response.
fn reject_write(
    fd: i32,
    request: Request,
    count: usize,
    status: u8,
    mut packet: Packet,
) -> Execute<'static> {
    Box::pin(async move {
        if let Err(error) = receive(fd, packet.payload_mut(count)).await {
            return (packet, Reply::Failed(error));
        }
        packet.completion(request, status, 0);
        (
            packet,
            Reply::Binary {
                length: HEADER,
                id: request.id,
            },
        )
    })
}

/// Receives and unmasks each range at the address retained by its device write.
async fn write_ring(
    served: Served<'_>,
    payload: &mut [u8],
    mask: [u8; 4],
    span: usize,
    ranges: usize,
) -> Result<()> {
    let Served {
        direct,
        fd,
        conn,
        request,
    } = served;
    let count = payload.len();
    let mut free: VecDeque<_> = payload.chunks_mut(span).take(ranges).collect();
    let mut active: Vec<PieceWork<'_>> = Vec::with_capacity(ranges);
    let mut receiving: Option<PieceWork<'_>> = None;
    let mut planned = 0;
    let mut completed = 0;
    let mut terminal = None;
    let mut body_complete = false;

    poll_fn(|cx| {
        let mut progressed = false;
        let mut index = 0;
        while index < active.len() {
            match active[index].as_mut().poll(cx) {
                Poll::Ready((_, length, data, result)) => {
                    drop(active.swap_remove(index));
                    free.push_back(data);
                    match result {
                        Ok(()) => completed += length,
                        Err(error) => terminal = Some(error),
                    }
                    progressed = true;
                }
                Poll::Pending => index += 1,
            }
        }
        if let Some(work) = receiving.as_mut()
            && let Poll::Ready((offset, length, data, result)) =
                work.as_mut().poll(cx)
        {
            receiving = None;
            match result {
                Err(error) => {
                    free.push_back(data);
                    terminal = Some(error);
                }
                Ok(()) if terminal.is_some() => free.push_back(data),
                Ok(()) => {
                    let mut next_request = request;
                    next_request.lba += (offset / IO_ALIGNMENT).to_u64();
                    next_request.blocks =
                        u32::from_usize_or_max(length / IO_ALIGNMENT);
                    let mut work: PieceWork<'_> = Box::pin(async move {
                        let result = direct
                            .transfer(next_request, &mut data[..length])
                            .await;
                        (offset, length, data, result)
                    });
                    match work.as_mut().poll(cx) {
                        Poll::Ready((_, length, data, result)) => {
                            free.push_back(data);
                            match result {
                                Ok(()) => completed += length,
                                Err(error) => terminal = Some(error),
                            }
                        }
                        Poll::Pending => active.push(work),
                    }
                }
            }
            progressed = true;
        }
        if terminal.is_some() {
            if active.is_empty() && receiving.is_none() {
                return Poll::Ready(Err(terminal.take().unwrap()));
            }
        } else {
            if planned == count && receiving.is_none() && !body_complete {
                trace(conn, request.id, "websocket-receive");
                body_complete = true;
            }
            if completed == count {
                return Poll::Ready(Ok(()));
            }
            if receiving.is_none()
                && planned < count
                && let Some(data) = free.pop_front()
            {
                let offset = planned;
                let length = span.min(count - offset);
                planned += length;
                let mut work: PieceWork<'_> = Box::pin(async move {
                    let result = receive_masked(
                        fd,
                        &mut data[..length],
                        mask,
                        true,
                        span,
                    )
                    .await;
                    (offset, length, data, result)
                });
                if let Poll::Ready(output) = work.as_mut().poll(cx) {
                    work = Box::pin(core::future::ready(output));
                }
                receiving = Some(work);
                progressed = true;
            }
        }
        if progressed {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    })
    .await
}

/// Completes both borrowed operations before releasing either payload range.
async fn together(
    first: impl Future<Output = Result<()>>,
    second: impl Future<Output = Result<()>>,
) -> Result<()> {
    let mut first = pin!(first);
    let mut second = pin!(second);
    let mut first_result = None;
    let mut second_result = None;
    let (first_result, second_result) = poll_fn(|cx| {
        if first_result.is_none()
            && let Poll::Ready(result) = first.as_mut().poll(cx)
        {
            first_result = Some(result);
        }
        if second_result.is_none()
            && let Poll::Ready(result) = second.as_mut().poll(cx)
        {
            second_result = Some(result);
        }
        if first_result.is_some() && second_result.is_some() {
            Poll::Ready((
                first_result.take().unwrap(),
                second_result.take().unwrap(),
            ))
        } else {
            Poll::Pending
        }
    })
    .await;
    first_result?;
    second_result
}

/// Reuses two separate guest ranges while preserving one complete WS frame.
async fn read_stream(
    served: Served<'_>,
    count: usize,
    span: usize,
    ranges: usize,
    packet: &mut Packet,
) -> Result<()> {
    let Served {
        direct,
        fd,
        conn,
        request,
    } = served;
    let first_length = count.min(span);
    trace(conn, request.id, "guest-device-submit");
    if let Err(error) = direct
        .transfer(request, packet.payload_mut(first_length))
        .await
    {
        ::wasm_direct_core::tracing::warn!(
            connection = conn, id = request.id, %error,
            "direct guest request failed"
        );
        trace(conn, request.id, "guest-device-complete");
        packet.completion(request, IO_ERROR, 0);
        return send(fd, packet.response_frame(HEADER)).await;
    }
    packet.completion(request, OK, count);
    if first_length == count {
        trace(conn, request.id, "guest-device-complete");
        send(fd, packet.response_frame(HEADER + count)).await?;
        trace(conn, request.id, "websocket-send");
        return Ok(());
    }
    let (header, payload) = packet.response_parts(count);
    if ranges > 2 {
        return read_ring(served, header, payload, span, ranges).await;
    }
    let (mut current, remainder) = payload.split_at_mut(first_length);
    let spare_length = first_length.min(remainder.len());
    let mut spare = &mut remainder[..spare_length];
    let mut completed = 0;
    let mut length = first_length;
    loop {
        let prefix = if completed == 0 { header } else { &[] };
        if completed + length == count {
            trace(conn, request.id, "guest-device-complete");
            if !prefix.is_empty() {
                send(fd, prefix).await?;
            }
            send(fd, &current[..length]).await?;
            trace(conn, request.id, "websocket-send");
            return Ok(());
        }
        let next_length = span.min(count - completed - length);
        let mut next_request = request;
        next_request.lba += ((completed + length) / IO_ALIGNMENT).to_u64();
        next_request.blocks =
            u32::from_usize_or_max(next_length / IO_ALIGNMENT);
        together(
            async {
                if !prefix.is_empty() {
                    send(fd, prefix).await?;
                }
                send(fd, &current[..length]).await
            },
            direct.transfer(next_request, &mut spare[..next_length]),
        )
        .await?;
        completed += length;
        length = next_length;
        core::mem::swap(&mut current, &mut spare);
    }
}

/// Keeps several independent device reads in flight and sends their ranges
/// in logical byte order through one socket writer.
async fn read_ring(
    served: Served<'_>,
    header: &[u8],
    payload: &mut [u8],
    span: usize,
    ranges: usize,
) -> Result<()> {
    let Served {
        direct,
        fd,
        conn,
        request,
    } = served;
    let count = payload.len();
    let mut free: VecDeque<_> = payload.chunks_mut(span).take(ranges).collect();
    let first = free.pop_front().unwrap();
    let first_length = first.len();
    let mut ready = Vec::with_capacity(ranges);
    ready.push((0, first_length, first));
    let mut active: Vec<PieceWork<'_>> = Vec::with_capacity(ranges);
    let mut sending: Option<PieceWork<'_>> = None;
    let mut planned = first_length;
    let mut sent = 0;
    let mut terminal = None;
    let mut device_complete = false;

    poll_fn(|cx| {
        let mut progressed = false;
        if let Some(work) = sending.as_mut()
            && let Poll::Ready((_, length, data, result)) =
                work.as_mut().poll(cx)
        {
            sending = None;
            free.push_back(data);
            match result {
                Ok(()) => sent += length,
                Err(error) => terminal = Some(error),
            }
            progressed = true;
        }
        let mut index = 0;
        while index < active.len() {
            match active[index].as_mut().poll(cx) {
                Poll::Ready((offset, length, data, result)) => {
                    drop(active.swap_remove(index));
                    match result {
                        Ok(()) => ready.push((offset, length, data)),
                        Err(error) => {
                            free.push_back(data);
                            terminal = Some(error);
                        }
                    }
                    progressed = true;
                }
                Poll::Pending => index += 1,
            }
        }
        if terminal.is_none() {
            while planned < count && !free.is_empty() {
                let data = free.pop_front().unwrap();
                let offset = planned;
                let length = span.min(count - offset);
                planned += length;
                let mut next_request = request;
                next_request.lba += (offset / IO_ALIGNMENT).to_u64();
                next_request.blocks =
                    u32::from_usize_or_max(length / IO_ALIGNMENT);
                let mut work: PieceWork<'_> = Box::pin(async move {
                    let result = direct
                        .transfer(next_request, &mut data[..length])
                        .await;
                    (offset, length, data, result)
                });
                match work.as_mut().poll(cx) {
                    Poll::Ready((offset, length, data, result)) => match result
                    {
                        Ok(()) => ready.push((offset, length, data)),
                        Err(error) => {
                            free.push_back(data);
                            terminal = Some(error);
                            break;
                        }
                    },
                    Poll::Pending => active.push(work),
                }
                progressed = true;
            }
        }
        if terminal.is_some() {
            if active.is_empty() && sending.is_none() {
                return Poll::Ready(Err(terminal.take().unwrap()));
            }
        } else {
            if planned == count && active.is_empty() && !device_complete {
                trace(conn, request.id, "guest-device-complete");
                device_complete = true;
            }
            if sent == count {
                trace(conn, request.id, "websocket-send");
                return Poll::Ready(Ok(()));
            }
            if sending.is_none()
                && let Some(index) =
                    ready.iter().position(|(offset, _, _)| *offset == sent)
            {
                let (offset, length, data) = ready.swap_remove(index);
                let prefix = if offset == 0 { header } else { &[] };
                let mut work: PieceWork<'_> = Box::pin(async move {
                    let result = async {
                        if !prefix.is_empty() {
                            send(fd, prefix).await?;
                        }
                        send(fd, &data[..length]).await
                    }
                    .await;
                    (offset, length, data, result)
                });
                if let Poll::Ready(output) = work.as_mut().poll(cx) {
                    work = Box::pin(core::future::ready(output));
                }
                sending = Some(work);
                progressed = true;
            }
        }
        if progressed {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    })
    .await
}

fn send_reply(
    direct: &Direct,
    fd: i32,
    conn: u32,
    mut packet: Packet,
    reply: Reply,
) -> Send<'_> {
    Box::pin(async move {
        let result = match reply {
            Reply::Failed(error) => Err(error),
            Reply::Binary { length, id } => {
                let data = packet.response_frame(length);
                let result = send(fd, data).await;
                if result.is_ok() {
                    trace(conn, id, "websocket-send");
                }
                result.map(|()| None)
            }
            Reply::ReadStream {
                request,
                count,
                span,
                ranges,
            } => read_stream(
                Served {
                    direct,
                    fd,
                    conn,
                    request,
                },
                count,
                span,
                ranges,
                &mut packet,
            )
            .await
            .map(|()| None),
            Reply::Control {
                opcode,
                length,
                closing,
            } => frame(fd, opcode, packet.message(length))
                .await
                .map(|()| closing.then_some(0)),
            Reply::Close(code) => close(fd, code).await.map(Some),
        };
        (packet, result)
    })
}

/// Owns exactly `depth` aligned packets across reception, I/O and transmission.
pub(crate) async fn serve(
    fd: i32,
    conn: u32,
    direct: &Direct,
    mut free: Vec<Packet>,
    reader: FrameReader,
    settings: Settings,
) -> Result<u32> {
    let Settings {
        capacity,
        block_size,
        nsid,
        readonly,
        ready_replies,
        reuse_write_packet,
        streams,
    } = settings;
    let read_stream_bytes = streams.read_bytes;
    let depth = free.len();
    let mut reader = Some(reader);
    let mut receiving: Option<Receive> = None;
    let mut sending: Option<Send<'_>> = None;
    let mut sending_request: Option<Request> = None;
    let mut sending_read_stream = false;
    let mut entries: VecDeque<Entry<'_>> = VecDeque::with_capacity(depth);
    let mut last_id = 0;
    let mut stopping = false;
    let mut terminal = None;

    poll_fn(|cx| {
        let mut progressed = false;
        if let Some(receive) = receiving.as_mut()
            && let Poll::Ready((next_reader, mut packet, incoming)) =
                receive.as_mut().poll(cx)
        {
            receiving = None;
            reader = Some(next_reader);
            progressed = true;
            if terminal.is_some() {
                free.push(packet);
            } else {
                match incoming {
                    Ok(Incoming::Request(request, length, write_mask)) => {
                        trace(
                            conn,
                            request.id,
                            if write_mask.is_some() {
                                "websocket-header"
                            } else {
                                "websocket-receive"
                            },
                        );
                        let admitted = if request.id <= last_id {
                            Err(BAD_ID)
                        } else {
                            last_id = request.id;
                            request.admit(
                                length, capacity, block_size, nsid, readonly,
                            )
                        };
                        match admitted {
                            Ok(count) => {
                                trace(conn, request.id, "guest-admit");
                                entries.push_back(Entry {
                                    request: Some(request),
                                    waiting: Some((packet, count)),
                                    active: None,
                                    ready: None,
                                    write_mask,
                                });
                            }
                            Err(status) => {
                                trace(conn, request.id, "guest-reject");
                                if write_mask.is_some() {
                                    entries.push_back(Entry {
                                        request: None,
                                        waiting: None,
                                        active: Some(reject_write(
                                            fd,
                                            request,
                                            length - HEADER,
                                            status,
                                            packet,
                                        )),
                                        ready: None,
                                        write_mask,
                                    });
                                } else {
                                    packet.completion(request, status, 0);
                                    entries.push_back(Entry::ready(
                                        packet,
                                        Reply::Binary {
                                            length: HEADER,
                                            id: request.id,
                                        },
                                    ));
                                }
                            }
                        }
                    }
                    Ok(Incoming::Control {
                        opcode,
                        length,
                        closing,
                    }) => {
                        stopping |= closing;
                        entries.push_back(Entry::ready(
                            packet,
                            Reply::Control {
                                opcode,
                                length,
                                closing,
                            },
                        ));
                    }
                    Ok(Incoming::Close(code)) => {
                        stopping = true;
                        entries.push_back(Entry::ready(
                            packet,
                            Reply::Close(code),
                        ));
                    }
                    Ok(Incoming::Ignore) => free.push(packet),
                    Err(error) => {
                        stopping = true;
                        terminal = Some(Err(error));
                        free.push(packet);
                    }
                }
            }
        }

        for index in 0..entries.len() {
            let start = terminal.is_none()
                && entries[index].waiting.is_some()
                && entries[index].request.is_some_and(|request| {
                    sending_request
                        .is_none_or(|previous| !depends_on(request, previous))
                        && entries.iter().take(index).all(|previous| {
                            !previous.unfinished()
                                || previous
                                    .request
                                    .is_none_or(|p| !depends_on(request, p))
                        })
                });
            let entry = &mut entries[index];
            if start {
                let (packet, count) = entry.waiting.take().unwrap();
                entry.active = Some(execute(
                    Served {
                        direct,
                        fd,
                        conn,
                        request: entry.request.unwrap(),
                    },
                    count,
                    packet,
                    entry.write_mask,
                    streams,
                ));
                progressed = true;
            }
            if let Some(active) = entry.active.as_mut()
                && let Poll::Ready(response) = active.as_mut().poll(cx)
            {
                entry.active = None;
                entry.ready = Some(response);
                progressed = true;
            }
        }

        if let Some(future) = sending.as_mut()
            && let Poll::Ready((packet, result)) = future.as_mut().poll(cx)
        {
            sending = None;
            sending_request = None;
            sending_read_stream = false;
            free.push(packet);
            progressed = true;
            match result {
                Ok(Some(code)) => terminal = Some(Ok(code)),
                Err(error) => terminal = Some(Err(error)),
                Ok(None) => {}
            }
        }

        if terminal.is_some() {
            stopping = true;
            // Every submitted disk operation retains its packet through its
            // completion, including a connection that ends with an error.
            entries.retain(|entry| entry.active.is_some());
            if entries.is_empty() && receiving.is_none() && sending.is_none() {
                return Poll::Ready(terminal.take().unwrap());
            }
        } else if sending.is_none() {
            let mut selected = None;
            for (index, entry) in entries.iter().enumerate() {
                let barrier =
                    entry.request.is_none_or(|request| request.op == FLUSH);
                if index > 0 && (!ready_replies || barrier) {
                    break;
                }
                if entry.ready.is_some() {
                    selected = Some(index);
                    break;
                }
                if barrier {
                    break;
                }
            }
            if let Some(index) = selected {
                let entry = entries.remove(index).unwrap();
                let response = entry.ready.unwrap();
                stopping |= matches!(&response.1, Reply::Failed(_));
                sending_request = entry.request;
                sending_read_stream =
                    matches!(&response.1, Reply::ReadStream { .. });
                let mut next =
                    send_reply(direct, fd, conn, response.0, response.1);
                if let Poll::Ready(output) = next.as_mut().poll(cx) {
                    next = Box::pin(core::future::ready(output));
                }
                sending = Some(next);
                progressed = true;
            }
        }

        let read_owns_input = read_stream_bytes > 0
            && (sending_read_stream
                || entries.iter().any(|entry| {
                    entry.request.is_some_and(|request| request.op == READ)
                }));
        let reuse_owns_input = reuse_write_packet
            && (sending_request.is_some_and(|request| request.op == WRITE)
                || entries.iter().any(|entry| {
                    entry.request.is_some_and(|request| request.op == WRITE)
                }));
        let write_owns_input = reuse_owns_input
            || entries.iter().any(|entry| {
                entry.write_mask.is_some() && entry.unfinished()
                    || entry.ready.as_ref().is_some_and(|(_, reply)| {
                        matches!(reply, Reply::Failed(_))
                    })
            });
        if !stopping
            && !read_owns_input
            && !write_owns_input
            && receiving.is_none()
            && !free.is_empty()
        {
            let mut next_reader = reader.take().unwrap();
            let mut packet = free.pop().unwrap();
            let mut next: Receive = Box::pin(async move {
                let incoming = next_reader.read(fd, &mut packet).await;
                (next_reader, packet, incoming)
            });
            if let Poll::Ready(output) = next.as_mut().poll(cx) {
                next = Box::pin(core::future::ready(output));
            }
            receiving = Some(next);
            progressed = true;
        }
        if progressed {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    })
    .await
}
