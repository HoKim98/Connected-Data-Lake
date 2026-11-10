// SPDX-License-Identifier: GPL-2.0
//! PE-triggered linear DMA owns its channel and peer IOVAs across CQ polls.

use kernel::prelude::*;

use crate::consts::peer_pdma::{BUSY, DMA_WAIT_NS, TIMEOUT};

unsafe extern "C" {
    fn ktime_get_mono_fast_ns() -> u64;
}

pub(crate) struct PendingPeerDma {
    pub(crate) id: u32,
    pub(crate) next: Option<KBox<PendingPeerDma>>,
    chip: u32,
    pe: usize,
    words: [u64; 3],
    deadline: u64,
    mapping: Option<crate::peer::PeerMapLease>,
    channel: Option<crate::admin::BridgeLease>,
    submitted: bool,
    result: Option<i64>,
}

impl PendingPeerDma {
    pub(crate) fn new(
        chip: u32,
        pe: usize,
        id: u32,
        words: [u64; 3],
    ) -> Result<KBox<Self>, i32> {
        let deadline =
            unsafe { ktime_get_mono_fast_ns() }.saturating_add(DMA_WAIT_NS);
        KBox::new(
            Self {
                id,
                next: None,
                chip,
                pe,
                words,
                deadline,
                mapping: None,
                channel: None,
                submitted: false,
                result: None,
            },
            GFP_KERNEL,
        )
        .map_err(|_| -12)
    }

    pub(crate) fn result(&self) -> Option<i64> {
        self.result
    }

    /// Ends the task. A transfer that ended acknowledged its latch in the
    /// poll that saw the end; every other ending stops the channel first.
    fn complete(&mut self, result: i32) -> Result<(), i32> {
        if self.submitted && result != 0 {
            if let Some(lease) = self.channel.as_ref() {
                unsafe { lease.bridge().finish_peer_linear(lease.channel())? };
            }
        }
        self.submitted = false;
        self.channel = None;
        self.mapping = None;
        self.result = Some(i64::from(result));
        Ok(())
    }

    /// Advances admission, one hardware status read, or terminal completion.
    pub(crate) fn advance(&mut self) -> Result<(), i32> {
        if self.result.is_some() {
            return Ok(());
        }
        if unsafe { ktime_get_mono_fast_ns() } >= self.deadline {
            return self.complete(TIMEOUT);
        }
        if self.mapping.is_none() {
            match crate::peer::lease_transfer(self.chip, self.pe, &self.words) {
                Ok(mapping) => self.mapping = Some(mapping),
                Err(BUSY) => return Ok(()),
                Err(code) => return self.complete(code),
            }
        }
        if self.channel.is_none() {
            match crate::admin::try_bridge(self.chip) {
                Ok(Some(channel)) => self.channel = Some(channel),
                Ok(None) => return Ok(()),
                Err(code) => return self.complete(code),
            }
        }
        let mapping = self.mapping.as_ref().ok_or(-5)?;
        let lease = self.channel.as_ref().ok_or(-5)?;
        if !self.submitted {
            // START reaches the controller before a posted read returns.
            self.submitted = true;
            let started = unsafe {
                lease.bridge().start_peer_linear(
                    lease.channel(),
                    mapping.source,
                    mapping.destination,
                    mapping.size,
                )
            };
            if let Err(code) = started {
                return self.complete(code);
            }
            return Ok(());
        }
        match unsafe { lease.bridge().poll_peer_linear(lease.channel()) } {
            Ok(false) => Ok(()),
            Ok(true) => self.complete(0),
            Err(code) => self.complete(code),
        }
    }

    pub(crate) fn cancel(&mut self) -> Result<(), i32> {
        self.complete(-125)
    }
}
