use zerocopy::{Immutable, KnownLayout};

use super::work_id::WorkId;

mod sealed {
    use bitflags::bitflags;
    use zerocopy::{Immutable, KnownLayout};

    #[derive(Copy, Debug, KnownLayout, Immutable)]
    #[derive_const(Clone, Default)]
    #[repr(transparent)]
    pub struct ContextRegister(u8);

    bitflags! {
        impl ContextRegister: u8 {
            #[cfg(feature = "alloc")]
            const OwnedHandle = 1 << 0;

            const Queued = 1 << 1;
            const Spawned = 1 << 2;
            const Terminated = 1 << 3;
        }
    }

    #[derive(Copy, Debug, KnownLayout, Immutable)]
    #[derive_const(Clone, Default)]
    #[repr(transparent)]
    pub struct StateRegister(u8);

    bitflags! {
        impl StateRegister: u8 {
            const WillAbort = 1 << 0;
            const WillWake = 1 << 1;
        }
    }
}
use self::sealed::{ContextRegister, StateRegister};

#[derive(Copy, Debug, KnownLayout, Immutable)]
#[derive_const(Clone, Default)]
#[repr(C)]
pub(super) struct ContextRegisterBar {
    work_id: WorkId,
    data: ContextRegister,
}

impl ContextRegisterBar {
    /// Creates a new [`ContextRegisterBar`] for an owned work.
    #[cfg(feature = "alloc")]
    #[inline]
    pub(super) const fn new_owned() -> Self {
        Self {
            data: ContextRegister::OwnedHandle,
            ..Default::default()
        }
    }

    /// Creates a new [`ContextRegisterBar`] for a static work.
    #[inline]
    pub(super) const fn new_static() -> Self {
        Self::default()
    }

    /// Aborts the work.
    #[inline]
    pub(super) fn abort(&mut self) {
        self.data.insert(ContextRegister::Terminated)
    }

    #[inline]
    pub(super) fn forget(&mut self) {
        self.data.remove(ContextRegister::Queued)
    }

    #[inline]
    pub(super) const fn is_handle_owned(&self) -> bool {
        cfg_select! {
            feature = "alloc" => {
                self.data.contains(ContextRegister::OwnedHandle)
            },
            _ => false,
        }
    }

    #[inline]
    pub(super) const fn is_spawned(&self) -> bool {
        self.data.contains(ContextRegister::Spawned)
    }

    #[inline]
    pub(super) const fn is_queued(&self) -> bool {
        self.data.contains(ContextRegister::Queued)
    }

    #[inline]
    pub(super) const fn is_terminated(&self) -> bool {
        self.data.contains(ContextRegister::Terminated)
    }

    #[inline]
    pub(super) fn reset(&mut self) {
        self.data.remove(ContextRegister::Queued);
        self.data.remove(ContextRegister::Terminated);
    }

    #[inline]
    pub(super) fn set_spawned(&mut self) {
        self.data.insert(ContextRegister::Spawned)
    }

    #[inline]
    pub(super) const fn set_work_id(&mut self, id: WorkId) {
        self.work_id = id
    }

    #[inline]
    pub(super) fn wake(&mut self) {
        self.data.insert(ContextRegister::Queued)
    }

    #[inline]
    pub(super) const fn work_id(&self) -> WorkId {
        self.work_id
    }
}

#[derive(Copy, Debug, KnownLayout, Immutable)]
#[derive_const(Clone, Default)]
#[repr(C)]
pub(super) struct StateRegisterBar {
    data: StateRegister,
}

impl StateRegisterBar {
    #[inline]
    pub(super) fn abort(&mut self) {
        self.data.insert(StateRegister::WillAbort)
    }

    #[inline]
    pub(super) fn wake(&mut self) {
        self.data.insert(StateRegister::WillWake)
    }

    #[inline]
    pub(super) const fn will_abort(&self) -> bool {
        self.data.contains(StateRegister::WillAbort)
    }

    #[inline]
    pub(super) const fn will_wake(&self) -> bool {
        self.data.contains(StateRegister::WillWake)
    }
}

#[derive(Copy, Debug, KnownLayout, Immutable)]
#[derive_const(Clone, Default)]
#[repr(C)]
pub(super) struct GuestRegisterBar {
    pub(super) context: ContextRegisterBar,
    pub(super) state: StateRegisterBar,
}

impl GuestRegisterBar {
    #[inline]
    pub(super) const fn set(&mut self, context: ContextRegisterBar) {
        *self = Self {
            context,
            state: StateRegisterBar::default(),
        }
    }
}
