//! The management command set: the commands the driver submits to the
//! management queue of a card, the command entry and the completion entry
//! one control request of the management device carries, and the window
//! descriptor of a Set Element Window request.
//!
//! A command entry holds the Command Word, the Payload Count and up to 29
//! payload double words; its completion entry holds the Status beside the
//! Command Identifier, the Payload Count and the response words.

use ::alloc::vec::Vec;

use ::polytime_core::Result;
use ::wasm_direct_core::error::bail;

use crate::consts::{
    MANAGEMENT_CONFIGURATION, MANAGEMENT_DEFAULT, MANAGEMENT_ENTRY,
    MANAGEMENT_GET_LIMIT, MANAGEMENT_GOVERNOR, MANAGEMENT_HEALTH,
    MANAGEMENT_IDENTIFY, MANAGEMENT_NUMBER, MANAGEMENT_PAYLOAD,
    MANAGEMENT_PEER_WINDOW, MANAGEMENT_READ, MANAGEMENT_REGION,
    MANAGEMENT_REGISTER, MANAGEMENT_RELEASE, MANAGEMENT_SET_LIMIT,
    MANAGEMENT_START, MANAGEMENT_STATUS_SHIFT, MANAGEMENT_STOP,
    MANAGEMENT_WINDOW, MANAGEMENT_WINDOW_BYTES, MANAGEMENT_WRITE,
    WINDOW_ELEMENT,
};

/// One management command, by its command identifier.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u16)]
#[expect(
    dead_code,
    reason = "the command set stands whole, each entry for the stage rows that take it"
)]
pub(crate) enum Command {
    SetElementWindow = MANAGEMENT_WINDOW,
    RegisterCompletionQueue = MANAGEMENT_REGISTER,
    SetPeerWindow = MANAGEMENT_PEER_WINDOW,
    SetDefaultWindow = MANAGEMENT_DEFAULT,
    ReadWord = MANAGEMENT_READ,
    WriteWord = MANAGEMENT_WRITE,
    StartGroup = MANAGEMENT_START,
    StopGroup = MANAGEMENT_STOP,
    GetCardHealth = MANAGEMENT_HEALTH,
    IdentifyCard = MANAGEMENT_IDENTIFY,
    IdentifyFirmwareRelease = MANAGEMENT_RELEASE,
    IdentifyCardNumber = MANAGEMENT_NUMBER,
    GetElementConfiguration = MANAGEMENT_CONFIGURATION,
    GetSharedRegion = MANAGEMENT_REGION,
    SetFrequencyLimit = MANAGEMENT_SET_LIMIT,
    GetFrequencyLimit = MANAGEMENT_GET_LIMIT,
    GetElementGovernor = MANAGEMENT_GOVERNOR,
}

/// The kinds of a window descriptor.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Window {
    /// The window of the processing elements over usable card memory.
    Element = WINDOW_ELEMENT,
}

/// The command entry and the completion entry of one control request, side
/// by side.
pub(crate) type Request = [u32; 2 * MANAGEMENT_ENTRY];

impl Command {
    /// Answers the control request of the command with `payload`: the
    /// Command Word and the Payload Count ahead of the payload words, and a
    /// zero completion entry after them.
    pub(crate) fn entry(self, payload: &[u32]) -> Result<Request> {
        if payload.len() > MANAGEMENT_PAYLOAD {
            bail!(InvalidInput, "{self:?} carries past 29 payload words")
        }
        let mut words = [0; 2 * MANAGEMENT_ENTRY];
        words[0] = self as u32;
        words[1] = payload.len() as u32;
        words[2..2 + payload.len()].copy_from_slice(payload);
        Ok(words)
    }

    /// Answers the response words of the completion entry of `request`, or
    /// the error of its Status, of a different Command Identifier or of a
    /// Payload Count past 29.
    pub(crate) fn completion(self, request: &Request) -> Result<Vec<u32>> {
        let completion = &request[MANAGEMENT_ENTRY..];
        let (word, count) = (completion[0], completion[1] as usize);
        let status = (word >> MANAGEMENT_STATUS_SHIFT) as u16 as i16;
        if word as u16 != self as u16 || count > MANAGEMENT_PAYLOAD {
            bail!(InvalidData, "{self:?} completes as {word:#x} of {count}")
        }
        if status != 0 {
            bail!(Other, "{self:?} completes with the status {status}")
        }
        Ok(completion[2..2 + count].to_vec())
    }
}

impl Window {
    /// Answers the window descriptor of the elements of `mask` over `size`
    /// bytes of card memory from `base`.
    pub(crate) fn descriptor(
        self,
        mask: u8,
        base: u64,
        size: u64,
    ) -> [u8; MANAGEMENT_WINDOW_BYTES] {
        let mut packed = [0; MANAGEMENT_WINDOW_BYTES];
        packed[0] = self as u8;
        packed[1] = mask;
        packed[2..10].copy_from_slice(&base.to_le_bytes());
        packed[10..18].copy_from_slice(&size.to_le_bytes());
        packed
    }
}
