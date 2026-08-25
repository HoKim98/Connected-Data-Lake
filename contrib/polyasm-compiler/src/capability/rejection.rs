extern crate alloc;

use alloc::vec::Vec;

use crate::graph::BlockId;

use crate::capability::{Capability, Rejection, RejectionReason};

#[derive(Default)]
pub(super) struct RejectionCollector {
    global: Vec<(Capability, RejectionReason)>,
    items: Vec<Rejection>,
}

impl RejectionCollector {
    #[inline]
    pub(super) fn into_vec(self) -> Vec<Rejection> {
        self.items
    }

    pub(super) fn reject(
        &mut self,
        capability: Capability,
        reason: RejectionReason,
        block: Option<BlockId>,
        instruction: Option<u32>,
    ) {
        let rejection = Rejection {
            capability,
            reason,
            block,
            instruction,
        };
        if block.is_some() || instruction.is_some() {
            self.items.push(rejection);
            return;
        }
        if !self.global.contains(&(capability, reason)) {
            self.global.push((capability, reason));
            self.items.push(rejection);
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::capability::rejection::RejectionCollector;
    use crate::capability::{Capability, RejectionReason};

    #[test]
    fn deduplicates_global_but_preserves_located_rejections() {
        let mut collector = RejectionCollector::default();
        for _ in 0..2 {
            collector.reject(
                Capability::Ebpf,
                RejectionReason::UnsupportedInstruction,
                None,
                None,
            );
            collector.reject(
                Capability::Ebpf,
                RejectionReason::UnsupportedInstruction,
                Some(1),
                Some(2),
            );
        }
        let rejections = collector.into_vec();
        assert_eq!(rejections.len(), 3);
        assert_eq!(rejections[0].block, None);
        assert_eq!(rejections[1].block, Some(1));
        assert_eq!(rejections[2].instruction, Some(2));
    }
}
