//! Both ends of the link of [`crate::protocol`]: one unix-domain stream
//! socket between the game and its presenter.
//!
//! The game connects ([`Link::connect`]) and calls [`Link::step`] once per
//! loop step: one message out, the presenter's input words back into the
//! mailbox ring. A `-polydoom-watch` presenter listens ([`Link::accept`]),
//! takes each message with [`Link::take`] and answers it with
//! [`Link::answer`]. Every path closes the socket with [`Link::close`].

use alloc::vec::Vec;

use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::{AsRawFd, IntoRawFd, RawFd},
    path::PathBuf,
    primitive::{ShortPrimitive, SplitPrimitive, U64Primitive},
    result::Result,
};

use crate::{
    consts::link::{BACKLOG, COUNT_BYTES, WORD_BYTES},
    mailbox::{INPUT_SLOTS, Mailbox},
    protocol::FRAME_BYTES,
};

/// One end of a link, held as a raw descriptor.
pub struct Link {
    fd: RawFd,
    /// The outgoing message or answer.
    out: Vec<u8>,
    /// The incoming input words.
    words: Vec<u8>,
}

impl Link {
    /// A link over the open socket `fd`.
    #[inline]
    fn new(fd: RawFd) -> Self {
        Self {
            fd,
            out: Vec::with_capacity(COUNT_BYTES + FRAME_BYTES),
            words: Vec::new(),
        }
    }

    /// The game's end: connects to the presenter listening at `path`.
    pub async fn connect(path: &str) -> Result<Self> {
        let path = PathBuf::try_from(path)?;
        let fd = builtins::socket::connect_unix(&path).await?;
        Ok(Self::new(fd.into_raw_fd()))
    }

    /// The presenter's end: listens at `path`, takes the game's connection
    /// and closes the listening socket.
    pub async fn accept(path: &str) -> Result<Self> {
        let path = PathBuf::try_from(path)?;
        let listener = builtins::socket::bind_unix(&path).await?;
        let accepted =
            match builtins::socket::listen(listener.as_raw_fd(), BACKLOG).await
            {
                Ok(()) => builtins::socket::accept(listener.as_raw_fd()).await,
                Err(error) => Err(error),
            };
        let closed = listener.close().await;
        let fd = accepted?;
        closed?;
        Ok(Self::new(fd.into_raw_fd()))
    }

    /// One step of the game: sends the mailbox frame image when `fresh`
    /// (an empty message otherwise), then appends the presenter's answer
    /// to the mailbox input ring.
    pub async fn step(
        &mut self,
        mailbox: &mut Mailbox,
        fresh: bool,
    ) -> Result<()> {
        let image = if fresh { mailbox.frame_image() } else { &[] };
        self.out.clear();
        self.out
            .extend_from_slice(&image.len().to_u64().low_half().to_le_bytes());
        self.out.extend_from_slice(image);
        builtins::socket::send_exact(&self.out[..], self.fd).await?;

        let mut count = [0; COUNT_BYTES];
        builtins::socket::recv_buf_exact(self.fd, &mut count).await?;
        self.words.clear();
        self.words
            .resize(u32::from_le_bytes(count).to_usize() * WORD_BYTES, 0);
        builtins::socket::recv_buf_exact(self.fd, &mut self.words).await?;
        for word in self.words.as_chunks::<WORD_BYTES>().0 {
            let at = mailbox.input_write.to_usize() % INPUT_SLOTS;
            mailbox.input_ring[at] = u16::from_le_bytes(*word);
            mailbox.input_write = mailbox.input_write.wrapping_add(1);
        }
        Ok(())
    }

    /// The game's next message: `Some(true)` with its frame image in the
    /// mailbox, `Some(false)` for a frameless step, `None` once the
    /// game closed the link.
    pub async fn take(
        &mut self,
        mailbox: &mut Mailbox,
    ) -> Result<Option<bool>> {
        let mut length = [0; COUNT_BYTES];
        match builtins::socket::recv_buf_exact(self.fd, &mut length).await {
            Ok(()) => {}
            Err(error) if *error.kind() == ErrorKind::UnexpectedEof => {
                return Ok(None);
            }
            Err(error) => return Err(error),
        }
        match u32::from_le_bytes(length).to_usize() {
            0 => Ok(Some(false)),
            FRAME_BYTES => {
                builtins::socket::recv_buf_exact(
                    self.fd,
                    mailbox.frame_image_mut(),
                )
                .await?;
                Ok(Some(true))
            }
            _ => Err(ErrorKind::InvalidData.into()),
        }
    }

    /// Answers the game's message with the input words `words`.
    pub async fn answer(&mut self, words: &[u16]) -> Result<()> {
        self.out.clear();
        self.out
            .extend_from_slice(&words.len().to_u64().low_half().to_le_bytes());
        for word in words {
            self.out.extend_from_slice(&word.to_le_bytes());
        }
        builtins::socket::send_exact(&self.out[..], self.fd).await
    }

    /// Closes the socket; the other end reads the end of the stream.
    pub async fn close(self) {
        if let Err(error) = builtins::pipe::close(self.fd).await {
            ::wasm_direct_core::tracing::warn!(
                "failed to close the link socket: {error}"
            );
        }
    }
}
