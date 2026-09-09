//! Reuse planning capacity that proven phi sharing leaves unoccupied.

use super::*;

impl Lowering<'_, '_> {
    /// Keep the sharing decision that paid for these additional values.
    ///
    /// Recomputing it after promotion could choose a different edge for a
    /// phi. The retained map contains only edges that `blocks` can actually
    /// share in allocation order, so each credit is one allocation omitted.
    pub(super) fn reclaim_coalesced_seats(
        &mut self,
        candidates: &[Candidate],
    ) -> HashMap<usize, usize> {
        let proposed = self.coalescing();
        let mut available = HashSet::new();
        let mut sharing = HashMap::new();
        let mut regular = 0_usize;
        let mut volatile = 0_usize;
        for &(key, spread) in &self.held {
            if spread != 1 {
                continue;
            }
            if let Some(phi) = proposed.get(&key).copied()
                && available.contains(&phi)
                && (!self.spared.contains(&phi)
                    || self.unreached_by_a_call(key))
            {
                sharing.insert(key, phi);
                if self.spared.contains(&key) {
                    volatile += 1;
                } else {
                    regular += 1;
                }
            }
            available.insert(key);
        }

        // A narrowing retry deliberately reserves more working registers.
        // Sharing still applies, while its released capacity remains scratch.
        if self.narrowing != 0 {
            return sharing;
        }
        let mut promoted = 0_usize;
        for candidate in candidates {
            if regular == 0 && volatile == 0 {
                break;
            }
            if candidate.spread != 1
                || candidate.width > 64
                || candidate.bank == Bank::Vector
                || !self.spilled.contains_key(&candidate.key)
            {
                continue;
            }
            // A register below the saved bank cannot hold a value across a
            // call. Credits retain the original allocation's kind of seat.
            let spared =
                volatile != 0 && self.unreached_by_a_call(candidate.key);
            if spared {
                volatile -= 1;
                self.spared.insert(candidate.key);
            } else if regular != 0 {
                regular -= 1;
                self.spared.remove(&candidate.key);
            } else {
                continue;
            }
            self.spilled.remove(&candidate.key);
            self.held.push((candidate.key, 1));
            promoted += 1;
        }
        #[cfg(feature = "tracing")]
        ::tracing::trace!(
            "reclaimedseats\t{}\t{}\t{}",
            self.function.get_name().to_string_lossy(),
            sharing.len(),
            promoted,
        );
        let _ = promoted;
        sharing
    }
}
