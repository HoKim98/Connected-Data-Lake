#[doc(hidden)]
pub extern crate core;

use core::{cell::UnsafeCell, mem};

use zerocopy::{Immutable, KnownLayout};

use crate::{error::bail, result::Result, runtime::WorkId};

#[repr(C)]
struct LinkInner<T>
where
    T: ?Sized,
{
    id: WorkId,
    link: mem::MaybeUninit<*const T>,
}

const impl<T> Default for LinkInner<T>
where
    T: ?Sized,
{
    #[inline]
    fn default() -> Self {
        Self {
            link: mem::MaybeUninit::uninit(),
            id: WorkId::NIL,
        }
    }
}

/// An eDMA link.
pub struct Link<T>(UnsafeCell<LinkInner<T>>)
where
    T: ?Sized;

const impl<T> Default for Link<T>
where
    T: ?Sized,
{
    #[inline]
    fn default() -> Self {
        Self(UnsafeCell::new(Default::default()))
    }
}

impl<T> Link<T>
where
    T: ?Sized,
{
    /// Links the given module.
    pub fn link(&self, id: WorkId, module: *const T) -> Result<LinkGuard<T>> {
        #[cfg(feature = "runtime")]
        crate::runtime::assert_running();

        // SAFETY: The mutable reference itself is safe.
        let this = unsafe { self.0.as_mut_unchecked() };

        // Do nothing if another link is activated.
        if !this.id.is_nil() {
            bail!(AlreadyExists, "another module is running")
        }

        // Link
        *this = LinkInner {
            link: mem::MaybeUninit::new(module),
            id,
        };

        // Complete
        Ok(LinkGuard { link: self })
    }

    /// Unlinks a module.
    #[inline]
    fn unlink(&self) {
        // SAFETY: The mutable reference itself is safe.
        let this = unsafe { self.0.as_mut_unchecked() };

        // Do nothing if there is no link activated.
        if this.id.is_nil() {
            return;
        }

        // Unlink
        *this = Default::default();

        // Complete
    }

    /// Accesses to the inner linked data if exists.
    #[inline]
    pub fn with<F, R>(&self, f: F) -> R
    where
        F: FnOnce(Option<&'static T>) -> R,
        R: 'static,
        T: 'static,
    {
        // SAFETY: The reference itself is safe.
        let this = unsafe { self.0.as_ref_unchecked() };

        // Do nothing if there is no link activated.
        if this.id.is_nil() {
            return f(None);
        }

        // Enter
        // SAFETY: The link must be set.
        let link = unsafe { this.link.assume_init().as_ref_unchecked() };

        // Access
        f(Some(link))
    }
}

/// An eDMA link guard.
pub struct LinkGuard<T>
where
    T: ?Sized,
{
    link: *const Link<T>,
}

impl<T> Drop for LinkGuard<T>
where
    T: ?Sized,
{
    #[inline]
    fn drop(&mut self) {
        // SAFETY: The link must be alive and activated.
        unsafe { self.link.as_ref_unchecked().unlink() }
    }
}

/// An available link options.
#[derive(Copy, Hash, KnownLayout, Immutable)]
#[derive_const(Clone, Default, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct LinkOptions(u8);

impl LinkOptions {
    /// Returns `true` whether to block the target module future.
    #[inline]
    pub const fn force_blocking(&self) -> bool {
        self.contains(Self::FORCE_BLOCKING)
    }

    /// Returns `true` whether to block the target module future.
    #[inline]
    pub const fn poll_once(&self) -> bool {
        self.contains(Self::POLL_ONCE)
    }
}

::bitflags::bitflags! {
    impl LinkOptions: u8 {
        /// Whether to block the target module future.
        const FORCE_BLOCKING = 1 << 0;

        /// Whether to poll once before spawning. The future should be `Unpin`.
        const POLL_ONCE = 1 << 1;
    }
}

/// Links the builtin modules to the given upper module.
#[macro_export]
macro_rules! link_builtins {
    { $vis:vis struct $ident:ident : $base:ty {
        $( $(#[$meta:meta])* $mod_vis:vis $mod:ident : $module:ident ),* $(,)?
    } } => {
        $(
            $(#[$meta])*
            $mod_vis mod $mod;
        )*

        #[doc = concat!(
            "A link set of supported modules that [`",
            stringify!($base),
            "`] offers",
        )]
        #[derive_const(Default)]
        #[non_exhaustive]
        $vis struct $ident { $(
            $(#[$meta])*
            $mod: $crate::edma::link::core::option::Option<
                $crate::edma::link::LinkGuard<
                    dyn $crate::builtins::$mod::$module
                >
            >
        ),* }

        impl $crate::edma::link::core::fmt::Debug for $ident {
            #[inline]
            fn fmt(
                &self,
                f: &mut $crate::edma::link::core::fmt::Formatter<'_>,
            ) -> $crate::edma::link::core::fmt::Result {
                let mut f = f.debug_list();
                $(
                    $(#[$meta])*
                    {
                        f.entry(&stringify!($mod));
                    }
                )*
                f.finish_non_exhaustive()
            }
        }

        impl $ident {
            /// Links the given module.
            ///
            /// Both arguments reach the per-module link calls the repetition
            /// below writes. A build that enables none of those modules
            /// leaves the repetition empty and the two arguments untouched,
            /// which is what the suppression covers: the signature is the
            /// linker's and stays the same whichever modules a build carries.
            #[allow(
                unused_variables,
                reason = "an empty module repetition reaches neither argument"
            )]
            $vis fn link(
                &mut self,
                id: $crate::runtime::WorkId,
                module: *const $base,
            ) -> $crate::result::Result<()> {
                $(
                    $(#[$meta])*
                    unsafe {
                        let guard = $crate::builtins::$mod::__link_runtime(id, module)?;
                        self.$mod = Some(guard)
                    }
                )*
                $crate::result::Result::Ok(())
            }
        }
    };
}
