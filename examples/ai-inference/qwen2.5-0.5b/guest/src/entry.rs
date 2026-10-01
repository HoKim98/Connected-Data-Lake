//! The HTTP work `wasm-direct gateway` enters: the `rpc::http` lifecycle
//! records and route manifest over the plain [`crate::handle`] function.

use alloc::boxed::Box;
use core::{alloc::Layout, future::Future, mem::MaybeUninit, pin::Pin, task::Poll};
use wasm_direct_core::{dylib::abi::{GuestFutureLayout, GuestPoll}, edma::result::IntoReturn,
    future::poll_once, result::Result};
use wasm_direct_http::LazyHttpHandle;

type Running = Pin<Box<dyn Future<Output = Result<()>>>>;

#[repr(C)]
struct Params {
    handle: *mut LazyHttpHandle,
}

impl Clone for Params {
    fn clone(&self) -> Self { *self }
}

impl Copy for Params {}

#[repr(C)]
struct State {
    future: MaybeUninit<Running>,
    params: MaybeUninit<Params>,
    ret: IntoReturn<Result<()>>,
}

const FUTURE_LAYOUT: GuestFutureLayout = GuestFutureLayout::new(Layout::new::<Running>(),
    Layout::new::<Params>(), Layout::new::<IntoReturn<Result<()>>>());

#[unsafe(export_name = "wasm-direct::guest::rpc::http::manifest")]
static MANIFEST: [u8; 75] =
    *b"{\"method\":\"POST\",\"protocol\":[\"L7/http\"],\"path\":\"^/v1/chat/completions/?$\"}\0";

#[unsafe(export_name = "wasm-direct::guest::rpc::http::manifest-ptr")]
extern "C" fn manifest_ptr() -> *const u8 { MANIFEST.as_ptr() }

#[unsafe(export_name = "wasm-direct::guest::rpc::http::manifest-len")]
extern "C" fn manifest_len() -> usize { MANIFEST.len() }

async fn serve(handle: *mut LazyHttpHandle) -> Result<()> {
    // SAFETY: the host initializes the handle before it starts the work.
    let open = move || unsafe { handle.as_mut_unchecked().assume_init() };
    if let Err(error) = crate::handle(open()).await {
        open().handle_error(error).await;
    }
    Ok(())
}

#[unsafe(export_name = "wasm-direct::guest::rpc::http::alloc")]
extern "C" fn allocate(layout: &mut MaybeUninit<GuestFutureLayout>) -> *mut u8 {
    layout.write(FUTURE_LAYOUT);
    // SAFETY: `State` has a nonzero size.
    unsafe { alloc::alloc::alloc(Layout::new::<State>()) }
}

#[unsafe(export_name = "wasm-direct::guest::rpc::http::dealloc")]
extern "C" fn deallocate(state: *mut u8) {
    // SAFETY: `state` came from `allocate` with this layout.
    unsafe { alloc::alloc::dealloc(state, Layout::new::<State>()) }
}

#[unsafe(export_name = "wasm-direct::guest::rpc::http::start")]
extern "C" fn start(state: &'static mut State) -> GuestPoll {
    // SAFETY: the host writes the parameters before it starts the work.
    let Params { handle } = unsafe { state.params.assume_init() };
    state.future.write(Box::pin(serve(handle)));
    poll(state)
}

#[unsafe(export_name = "wasm-direct::guest::rpc::http::poll")]
extern "C" fn poll(state: &'static mut State) -> GuestPoll {
    // SAFETY: `start` wrote the future, and a ready future is polled no more.
    unsafe {
        match poll_once(state.future.assume_init_mut().as_mut()) {
            Poll::Pending => GuestPoll::Pending,
            Poll::Ready(output) => {
                state.future.assume_init_drop();
                state.ret.write(output);
                GuestPoll::Ready
            }
        }
    }
}

#[unsafe(export_name = "wasm-direct::guest::rpc::http::drop")]
extern "C" fn release(state: &'static mut State) {
    // SAFETY: the host drops a started work that it polls no more.
    unsafe { state.future.assume_init_drop() }
}
