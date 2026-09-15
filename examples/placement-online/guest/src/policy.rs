//! Byte-cost decisions use only previous query outcomes and committed metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Path {
    Pull,
    Offload,
    Sync,
}
#[derive(Default)]
pub struct Credit {
    pub saved_rent: u64,
}
impl Credit {
    pub fn select(&self, remote: u64, refresh: u64, cached: bool) -> Path {
        if remote >= refresh || (!cached && self.saved_rent >= refresh) {
            Path::Sync
        } else {
            Path::Offload
        }
    }

    pub fn observe(&mut self, path: Path, remote: u64, incremental: u64) {
        if path == Path::Offload {
            self.saved_rent = self
                .saved_rent
                .saturating_add(remote.saturating_sub(incremental));
        } else {
            self.saved_rent = 0;
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn repeated_small_returns_pay_for_bootstrap() {
        let mut c = Credit::default();
        for _ in 0..10 {
            assert_eq!(c.select(11, 100, false), Path::Offload);
            c.observe(Path::Offload, 11, 1);
        }
        assert_eq!(c.select(11, 100, false), Path::Sync);
        c.observe(Path::Sync, 11, 1);
        assert_eq!(c.saved_rent, 0);
    }
    #[test]
    fn cached_stale_replica_uses_refresh_price() {
        let c = Credit { saved_rent: 1000 };
        assert_eq!(c.select(10, 100, true), Path::Offload);
        assert_eq!(c.select(10, 5, true), Path::Sync);
    }
    #[test]
    fn arithmetic_saturates_and_decreasing_cost_has_no_credit() {
        let mut c = Credit {
            saved_rent: u64::MAX,
        };
        c.observe(Path::Offload, 10, 1);
        assert_eq!(c.saved_rent, u64::MAX);
        c.observe(Path::Sync, 0, 0);
        c.observe(Path::Offload, 1, 10);
        assert_eq!(c.saved_rent, 0);
    }
}
