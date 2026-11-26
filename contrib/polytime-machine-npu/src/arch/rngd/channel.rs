//! The channel command set: the transfers between node memory and card
//! memory the local and the remote channel devices of a card take.
//!
//! A submission entry carries the operation code of its command and the
//! 16-byte command body at byte 48: the count of channel descriptors and the
//! node address of the first. Each channel descriptor names one region by its
//! source address, its destination address and its length.

use ::alloc::vec::Vec;

use crate::consts::{
    CHANNEL_BODY, CHANNEL_CARD_COPY, CHANNEL_CARD_TO_NODE, CHANNEL_DESCRIPTOR,
    CHANNEL_EXPORTED_FIRST, CHANNEL_EXPORTED_SECOND, CHANNEL_NODE_TO_CARD,
    CHANNEL_REQUEST_BOOT, CHANNEL_REQUEST_CARD_TO_NODE,
    CHANNEL_REQUEST_NODE_TO_CARD, CHANNEL_REQUEST_TRANSLATION,
};

/// The operation code of a submission entry of a local channel device.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u32)]
#[expect(
    dead_code,
    reason = "the command set stands whole, each entry for the stage rows that take it"
)]
pub(crate) enum Operation {
    CardToNode = CHANNEL_CARD_TO_NODE,
    NodeToCard = CHANNEL_NODE_TO_CARD,
    CardCopy = CHANNEL_CARD_COPY,
    ExportedFirst = CHANNEL_EXPORTED_FIRST,
    ExportedSecond = CHANNEL_EXPORTED_SECOND,
}

/// The request number of a control request of a channel device.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u32)]
#[expect(
    dead_code,
    reason = "the command set stands whole, each entry for the stage rows that take it"
)]
pub(crate) enum Request {
    TranslationSelect = CHANNEL_REQUEST_TRANSLATION,
    NodeToCardCopy = CHANNEL_REQUEST_NODE_TO_CARD,
    CardToNodeCopy = CHANNEL_REQUEST_CARD_TO_NODE,
    BootImageUpload = CHANNEL_REQUEST_BOOT,
}

/// One region of a channel transfer: the source address, the destination
/// address and the length in bytes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(C)]
pub(crate) struct Region {
    pub(crate) source: u64,
    pub(crate) destination: u64,
    pub(crate) length: u64,
}

impl Operation {
    /// Answers the command body over the `count` channel descriptors at
    /// `list` in node memory.
    pub(crate) fn body(count: u64, list: u64) -> [u8; CHANNEL_BODY] {
        let mut body = [0; CHANNEL_BODY];
        body[..8].copy_from_slice(&count.to_le_bytes());
        body[8..].copy_from_slice(&list.to_le_bytes());
        body
    }

    /// Answers the command body of an exported buffer command over the
    /// buffer `handle` and the `count` channel descriptors at `list`.
    #[expect(
        dead_code,
        reason = "the command set stands whole, each entry for the stage rows that take it"
    )]
    pub(crate) fn exported(
        handle: u32,
        count: u32,
        list: u64,
    ) -> [u8; CHANNEL_BODY] {
        let mut body = [0; CHANNEL_BODY];
        body[..4].copy_from_slice(&handle.to_le_bytes());
        body[4..8].copy_from_slice(&count.to_le_bytes());
        body[8..].copy_from_slice(&list.to_le_bytes());
        body
    }
}

impl Region {
    /// Answers the 24 bytes of the channel descriptor of the region.
    pub(crate) fn encode(self) -> [u8; CHANNEL_DESCRIPTOR] {
        let mut bytes = [0; CHANNEL_DESCRIPTOR];
        bytes[..8].copy_from_slice(&self.source.to_le_bytes());
        bytes[8..16].copy_from_slice(&self.destination.to_le_bytes());
        bytes[16..].copy_from_slice(&self.length.to_le_bytes());
        bytes
    }

    /// Answers the regions of up to `part` bytes each that carry the region
    /// in order.
    pub(crate) fn parts(self, part: u64) -> Vec<Self> {
        let mut parts = Vec::new();
        let mut done = 0;
        while done < self.length {
            let length = part.min(self.length - done);
            parts.push(Self {
                source: self.source + done,
                destination: self.destination + done,
                length,
            });
            done += length;
        }
        parts
    }
}
