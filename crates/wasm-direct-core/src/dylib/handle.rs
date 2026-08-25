use core::{
    ffi::{CStr, c_void},
    marker::{PhantomData, Tuple},
    ops,
    pin::Pin,
    ptr, slice,
    task::{Context, Poll},
};

use pin_project::pin_project;

use crate::{edma::result::Return, result::Result};

use super::abi::{GuestFutureLayout, GuestPoll};

#[cfg(any(
    feature = "dylib-wasm-wasmer",
    feature = "dylib-wasm-wasmer",
    feature = "dylib-wasm-wasmtime",
))]
pub(super) unsafe fn write_err_unchecked(ptr: *mut Return<()>) {
    unsafe {
        ptr.as_mut_unchecked()
            .write_err(crate::error::ErrorKind::Other)
    }
}

/// A generic guest work handle.
pub trait GuestWorkHandle {
    fn layout(&self) -> &GuestFutureLayout;

    fn params(&mut self) -> *mut c_void;

    fn ret(&self) -> *const c_void;

    fn start(&mut self) -> GuestPoll;

    fn poll(&mut self) -> GuestPoll;

    #[inline]
    fn manifest_str(&mut self) -> Option<&CStr> {
        // Do nothing if there is no manifest.
        let ptr = self.manifest_ptr();
        if ptr.is_null() {
            return None;
        }

        // Do nothing if the length is invalid.
        let len = self.manifest_len();
        if len == 0 {
            return None;
        }

        // SAFETY: Valid boundary
        let bytes = unsafe { slice::from_raw_parts(ptr, len) };
        CStr::from_bytes_until_nul(bytes).ok()
    }

    #[inline]
    fn manifest_ptr(&mut self) -> *const u8 {
        ptr::null()
    }

    #[inline]
    fn manifest_len(&mut self) -> usize {
        0
    }

    /// Reports why the last [`Self::start`] or [`Self::poll`] answered
    /// [`GuestPoll::Trap`].
    ///
    /// `Trap` is a bare state carrying no cause, so an engine that discards
    /// the failure producing it leaves the caller nothing to report. An
    /// engine that keeps that failure returns it here and the trapped call
    /// resolves to it instead of aborting the process.
    #[inline]
    fn trap_reason(&mut self) -> Option<crate::error::Error> {
        None
    }
}

impl<T: GuestWorkHandle> GuestWorkHandle for &mut T {
    #[inline]
    fn layout(&self) -> &GuestFutureLayout {
        <T as GuestWorkHandle>::layout(*self)
    }

    #[inline]
    fn params(&mut self) -> *mut c_void {
        <T as GuestWorkHandle>::params(*self)
    }

    #[inline]
    fn ret(&self) -> *const c_void {
        <T as GuestWorkHandle>::ret(*self)
    }

    #[inline]
    fn start(&mut self) -> GuestPoll {
        <T as GuestWorkHandle>::start(*self)
    }

    #[inline]
    fn poll(&mut self) -> GuestPoll {
        <T as GuestWorkHandle>::poll(*self)
    }

    #[inline]
    fn manifest_str(&mut self) -> Option<&CStr> {
        <T as GuestWorkHandle>::manifest_str(*self)
    }

    #[inline]
    fn manifest_ptr(&mut self) -> *const u8 {
        <T as GuestWorkHandle>::manifest_ptr(*self)
    }

    #[inline]
    fn manifest_len(&mut self) -> usize {
        <T as GuestWorkHandle>::manifest_len(*self)
    }

    #[inline]
    fn trap_reason(&mut self) -> Option<crate::error::Error> {
        <T as GuestWorkHandle>::trap_reason(*self)
    }
}

/// An auto-derived trait for guest work handles.
pub trait GuestWorkHandleExt: GuestWorkHandle {
    /// Decodes the work manifest.
    #[cfg(feature = "serde-json")]
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(self),
        err(Display, level = tracing::Level::WARN),
    ))]
    #[inline]
    fn manifest<T>(&mut self) -> Result<T>
    where
        T: ::serde::de::DeserializeOwned,
    {
        let s = self.manifest_str().ok_or_else(|| {
            crate::error::error!(InvalidData, "missing manifest")
        })?;
        let v = s.to_bytes();
        ::serde_json::from_slice(v).map_err(|error| {
            crate::error::error!(InvalidData, "invalid manifest: {error}")
        })
    }

    fn typed<Params, Results>(
        self,
    ) -> Result<TypedGuestWork<Params, Results, Self>>
    where
        Results: Copy,
        Self: Sized,
    {
        // Validate
        let layout = self.layout();
        layout.validate_typed::<Params, Return<Results>>()?;

        // Complete
        Ok(TypedGuestWork {
            params: PhantomData,
            results: PhantomData,
            handle: self,
        })
    }
}

impl<T: GuestWorkHandle> GuestWorkHandleExt for T {}

/// A typed guest work.
pub struct TypedGuestWork<Params, Results, H> {
    params: PhantomData<Params>,
    results: PhantomData<Results>,
    handle: H,
}

const impl<Params, Results, H> ops::Deref
    for TypedGuestWork<Params, Results, H>
{
    type Target = H;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.handle
    }
}

const impl<Params, Results, H> ops::DerefMut
    for TypedGuestWork<Params, Results, H>
{
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.handle
    }
}

#[pin_project]
pub struct TypedGuestWorkCall<Params, Results, H> {
    params: PhantomData<Params>,
    results: PhantomData<Results>,
    handle: H,
}

impl<Params, Results, H> Future for TypedGuestWorkCall<Params, Results, H>
where
    H: GuestWorkHandle,
    Results: Copy,
{
    type Output = Result<Results>;

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        match this.handle.poll() {
            GuestPoll::Pending => Poll::Pending,
            GuestPoll::Ready => {
                // SAFETY: The work was completed.
                // SAFETY: The `Results` type was already checked.
                // SAFETY: The `Results` type implements `Copy`, so it can be
                // read more than once.
                let output = unsafe {
                    let ptr = this.handle.ret().cast::<Return<Results>>();
                    (*ptr).take()
                };
                Poll::Ready(output)
            }
            GuestPoll::Trap => match this.handle.trap_reason() {
                Some(error) => Poll::Ready(Err(error)),
                None => panic!("guest work has been trapped"),
            },
        }
    }
}

impl<Params, Results, H> AsyncFnOnce<Params>
    for TypedGuestWork<Params, Results, H>
where
    H: GuestWorkHandle,
    Params: Tuple,
    Results: Copy,
{
    type CallOnceFuture = TypedGuestWorkCall<Params, Results, H>;
    type Output = Result<Results>;

    #[inline]
    extern "rust-call" fn async_call_once(
        mut self,
        args: Params,
    ) -> Self::CallOnceFuture {
        // SAFETY: The `Parameters` type was already checked.
        unsafe { self.handle.params().cast::<Params>().write(args) };

        // Start
        self.handle.start();
        TypedGuestWorkCall {
            params: PhantomData,
            results: PhantomData,
            handle: self.handle,
        }
    }
}

impl<Params, Results, H> AsyncFnMut<Params>
    for TypedGuestWork<Params, Results, H>
where
    H: GuestWorkHandle,
    for<'a> &'a mut H: GuestWorkHandle,
    Params: Tuple,
    Results: Copy,
{
    type CallRefFuture<'a>
        = TypedGuestWorkCall<Params, Results, &'a mut H>
    where
        Self: 'a;

    #[inline]
    extern "rust-call" fn async_call_mut(
        &mut self,
        args: Params,
    ) -> Self::CallRefFuture<'_> {
        // SAFETY: The `Parameters` type was already checked.
        unsafe { self.handle.params().cast::<Params>().write(args) };

        // Start
        self.handle.start();
        TypedGuestWorkCall {
            params: PhantomData,
            results: PhantomData,
            handle: &mut self.handle,
        }
    }
}
