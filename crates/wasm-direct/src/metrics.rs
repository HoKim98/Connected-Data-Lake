use std::sync::atomic;

pub(crate) type Weight = usize;

#[derive(Debug, Default)]
pub(crate) struct Metrics {
    remaining: atomic::AtomicUsize,
}

impl Metrics {
    /// Complete a task.
    ///
    pub(crate) fn dequeue(&self) {
        self.remaining.fetch_sub(1, atomic::Ordering::Release);
    }

    /// Register a task.
    ///
    pub(crate) fn enqueue(&self) {
        self.remaining.fetch_add(1, atomic::Ordering::Release);
    }

    /// Return the weight of the corresponding worker.
    ///
    pub(crate) fn weight(&self) -> Weight {
        self.remaining.load(atomic::Ordering::Acquire)
    }
}
