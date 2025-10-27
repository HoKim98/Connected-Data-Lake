use core::fmt;
use std::io;

#[derive(Copy, Clone, Debug)]
pub(super) enum FileFilterPhase {
    Done { remaining: u64 },
    More { min: u64 },
    Range { start: u64, end: u64 },
}

#[derive(Copy, Clone, Debug)]
pub struct FileFilterState {
    pub(super) consumed: u64,
    pub(super) phase: FileFilterPhase,
}

impl FileFilterState {
    #[inline]
    pub const fn done(remaining: u64) -> Self {
        Self {
            consumed: u64::MAX,
            phase: FileFilterPhase::Done { remaining },
        }
    }

    #[inline]
    pub const fn more(min: u64) -> Self {
        Self {
            consumed: 0,
            phase: FileFilterPhase::More { min },
        }
    }

    #[inline]
    pub const fn range(start: u64, end: u64) -> Self {
        Self {
            consumed: end,
            phase: FileFilterPhase::Range { start, end },
        }
    }
}

pub trait FileFilter
where
    Self: fmt::Debug + Send,
{
    /// Convert the given data.
    ///
    fn forward<'a, 'b>(&'a mut self, buf: &'b [u8]) -> io::Result<FileFilterState>
    where
        'b: 'a;
}
