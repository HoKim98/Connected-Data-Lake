use std::{
    cell::UnsafeCell, collections::HashMap, io, marker::PhantomPinned, mem, ops, path::PathBuf,
    pin::Pin, sync::Arc,
};

use wasm_direct_bindgen_abi_wasmtime::bindings::{Abi, AbiPre, proto};
use wasm_direct_fs_sdk::file::FileIO;
use wasmtime::Store;

use crate::{
    proto as host,
    route::HttpRoutePattern,
    state::{State, StateBuilder, StateMap},
};

pub trait ServiceKey {
    fn to_key(&self) -> String;
}

impl<T> ServiceKey for &T
where
    T: ServiceKey,
{
    #[inline]
    fn to_key(&self) -> String {
        T::to_key(*self)
    }
}

impl ServiceKey for PathBuf {
    fn to_key(&self) -> String {
        self.to_string_lossy().into()
    }
}

#[derive(Debug)]
pub enum ServiceProtocol {
    Http(proto::http_metadata::Metadata),
}

pub struct Service<S>
where
    S: StateMap,
{
    pub(crate) abi: AbiPre<State<S>>,
    // pub metadata: metadata::Metadata,
    pub(crate) route: Option<HttpRoutePattern>,
    // pub(crate) proto: ServiceProtocol,
}

#[derive(Default)]
pub(crate) struct ServiceCtx {
    trapped: bool,
}

impl ServiceCtx {
    #[inline]
    pub(crate) fn trap(&mut self) {
        self.trapped = true
    }
}

pub struct ServiceStore<S>
where
    S: StateMap,
{
    abi: Abi,
    ctx: ServiceCtx,
    store: Store<State<S>>,
}

impl<S> ServiceStore<S>
where
    S: StateMap,
{
    #[inline]
    pub(crate) fn new(abi: Abi, store: Store<State<S>>) -> Self {
        let ctx = ServiceCtx::default();
        Self { abi, ctx, store }
    }

    pub(crate) async fn with<'a, 'b, F, Fut>(&'a mut self, f: F) -> Fut::Output
    where
        F: FnOnce(&'a Abi, Pin<&'a mut Store<State<S>>>, Pin<&'b mut ServiceCtx>) -> Fut,
        Fut: Future,
    {
        let Self { abi, ctx, store } = self;
        let result = {
            // SAFETY: The store should be alive.
            let store = Pin::new(unsafe {
                type Src<'a, S> = &'a mut Store<State<S>>;
                type Dst<'a, S> = &'a mut Store<State<S>>;
                mem::transmute::<Src<S>, Dst<S>>(&mut *store)
            });
            let ctx = Pin::new(unsafe {
                type Src<'a> = &'a mut ServiceCtx;
                type Dst<'a> = &'a mut ServiceCtx;
                mem::transmute::<Src, Dst>(&mut *ctx)
            });
            f(abi, store, ctx).await
        };
        store.data_mut().clear();
        result
    }

    /// Handle a HTTP request.
    ///
    pub async fn http<I, O>(&mut self, request: I, response: O) -> io::Result<Option<O>>
    where
        I: FileIO,
        O: FileIO,
    {
        // Read the header
        let ctx = match host::http::Context::<_, _, S>::parse(request, response).await? {
            Some(ctx) => ctx,
            None => return Ok(None),
        };

        // Handle the HTTP request
        let response = ctx.handle(self).await?;
        Ok(Some(response))
    }
}

pub(crate) struct ServicePoolGuard<'a, S>
where
    S: StateMap,
{
    pool: &'a mut Vec<ServiceStore<S>>,
    store: Option<ServiceStore<S>>,
}

impl<S> ops::Deref for ServicePoolGuard<'_, S>
where
    S: StateMap,
{
    type Target = ServiceStore<S>;

    #[inline]
    fn deref(&self) -> &Self::Target {
        // SAFETY: The store should be exist.
        unsafe { self.store.as_ref().unwrap_unchecked() }
    }
}

impl<S> ops::DerefMut for ServicePoolGuard<'_, S>
where
    S: StateMap,
{
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: The store should be exist.
        unsafe { self.store.as_mut().unwrap_unchecked() }
    }
}

impl<S> Drop for ServicePoolGuard<'_, S>
where
    S: StateMap,
{
    fn drop(&mut self) {
        let Self { pool, store } = self;
        // SAFETY: The store should be exist.
        let store = unsafe { store.take().unwrap_unchecked() };
        if !store.ctx.trapped {
            pool.push(store)
        }
    }
}

pub(crate) struct ServicePool<S>
where
    S: StateMap,
{
    _pin: PhantomPinned,
    map: UnsafeCell<HashMap<usize, Vec<ServiceStore<S>>>>,
    state: Arc<StateBuilder<S>>,
}

unsafe impl<S> Sync for ServicePool<S> where S: StateMap {}

impl<S> ServicePool<S>
where
    S: StateMap,
{
    #[inline]
    pub(super) fn new(state: Arc<StateBuilder<S>>) -> Self {
        Self {
            _pin: PhantomPinned,
            map: Default::default(),
            state,
        }
    }

    /// Get an empty service store.
    /// Create a new one if the pool is empty.
    /// This method's cost is cheap if the pool is not empty.
    ///
    pub(crate) async fn get<'a>(&'a self, svc: &Arc<Service<S>>) -> ServicePoolGuard<'a, S> {
        let key = Arc::as_ptr(svc) as usize;
        // SAFETY: This pool is not thread-safe.
        let pool = unsafe { self.map.as_mut_unchecked().entry(key).or_default() };
        let store = match pool.pop() {
            Some(store) => store,
            None => {
                // Create a new store
                let engine = svc.abi.engine();
                let data = StateBuilder::clone(&*self.state)
                    .build()
                    .await
                    .expect("Failed to create a state");
                let mut store = Store::new(engine, data);

                // Instantiate the service ABI
                // SAFETY: Instantiation is succeeded once in the engine.
                let abi = svc.abi.instantiate_async(&mut store).await.unwrap();
                ServiceStore::new(abi, store)
            }
        };
        ServicePoolGuard {
            pool,
            store: Some(store),
        }
    }
}

pub trait RpcContext<I, O, S>
where
    S: StateMap,
{
    async fn parse(request: I, response: O) -> io::Result<Option<Self>>
    where
        Self: Sized,
        I: FileIO,
        O: FileIO;

    async fn handle(self, store: &mut ServiceStore<S>) -> io::Result<O>
    where
        Self: Sized,
        O: FileIO;
}
