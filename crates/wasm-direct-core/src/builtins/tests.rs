use crate::result::Result;

#[::wasm_direct_bindgen::attribute_interface_internal]
pub trait Tests {
    async fn add(&self, a: i32, b: i32) -> Result<i32>;

    async fn add_inlined(&self, a: i32, b: i32) -> Result<i32>;

    #[inline]
    async fn add_native(&self, a: i32, b: i32) -> Result<i32> {
        Ok(a.wrapping_add(b))
    }
}

/// A default implementation of [`Tests`] module.
#[cfg(feature = "runtime")]
mod default_module {
    use core::{
        pin::Pin,
        task::{Context, Poll},
    };

    use crate::{
        edma::link::{LinkGuard, LinkOptions},
        runtime::{WorkHandle, WorkId, WorkModule},
    };

    use super::*;

    #[derive_const(Default)]
    pub struct DefaultTestsModule {
        guard: Option<LinkGuard<dyn TestsModule>>,
    }

    impl WorkHandle for DefaultTestsModule {}

    impl WorkModule for DefaultTestsModule {
        fn start(&mut self, id: WorkId) -> Result<()> {
            unsafe {
                let guard = __link_runtime(id, self)?;
                self.guard = Some(guard)
            }
            Ok(())
        }
    }

    impl Future for DefaultTestsModule {
        type Output = ();

        fn poll(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Self::Output> {
            Poll::Pending // no-op
        }
    }

    impl Tests for DefaultTestsModule {
        const __ADD_INLINED_OPTIONS: LinkOptions = LinkOptions::FORCE_BLOCKING;

        const __ADD_NATIVE_OPTIONS: LinkOptions = LinkOptions::FORCE_BLOCKING;

        #[inline]
        async fn add(&self, a: i32, b: i32) -> Result<i32> {
            self.add_native(a, b).await
        }

        #[inline]
        async fn add_inlined(&self, a: i32, b: i32) -> Result<i32> {
            self.add_native(a, b).await
        }
    }
}
#[cfg(feature = "runtime")]
pub use self::default_module::DefaultTestsModule;
