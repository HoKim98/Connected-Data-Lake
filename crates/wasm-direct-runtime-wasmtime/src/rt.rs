use std::{
    cell::UnsafeCell,
    collections::{BTreeMap, HashMap},
    fmt, io,
    rc::Rc,
    sync::Arc,
};

use async_lock::RwLock;
use wasm_direct_async_runtime::dma::rt::Runtime as AsyncRuntime;
use wasm_direct_fs_sdk::file::FileIO;

use crate::{
    engine::{Engine, EngineBuilder},
    proto,
    service::{RpcContext, Service, ServiceKey, ServicePool},
    state::{StateBuilder, StateMap},
};

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
struct ServicePtr<S>(*const Service<S>)
where
    S: StateMap;

unsafe impl<S> Send for ServicePtr<S> where S: StateMap {}
unsafe impl<S> Sync for ServicePtr<S> where S: StateMap {}

impl<S> ServicePtr<S>
where
    S: StateMap,
{
    #[inline]
    fn new(value: &Arc<Service<S>>) -> Self {
        Self(Arc::as_ptr(value))
    }
}

#[derive(Default)]
struct LocalRuntimeStoreInner<S>(HashMap<ServicePtr<S>, Arc<Service<S>>>)
where
    S: StateMap;

/// # Safety
///
/// It **should not** take a reference of the inner data across the polling.
///
#[derive(Default)]
struct LocalRuntimeStore<S>(UnsafeCell<LocalRuntimeStoreInner<S>>)
where
    S: StateMap;

unsafe impl<S> Sync for LocalRuntimeStore<S> where S: StateMap {}

impl<S> LocalRuntimeStore<S>
where
    S: StateMap,
{
    #[inline]
    fn find<P>(&self, predicate: P) -> Option<Arc<Service<S>>>
    where
        P: Fn(&Service<S>) -> bool,
    {
        // SAFETY: It does not hold any reference.
        let store = unsafe { self.0.as_ref_unchecked() };
        store.0.values().find(|&svc| predicate(svc)).cloned()
    }

    #[inline]
    fn insert(&self, ptr: ServicePtr<S>, value: Arc<Service<S>>) {
        // SAFETY: It does not hold any reference.
        let store = unsafe { self.0.as_mut_unchecked() };
        store.0.insert(ptr, value);
    }

    #[inline]
    fn remove(&self, ptr: ServicePtr<S>) {
        // SAFETY: It does not hold any reference.
        let store = unsafe { self.0.as_mut_unchecked() };
        store.0.remove(&ptr);
    }
}

struct RuntimeInner<S>
where
    S: StateMap,
{
    pool: ServicePool<S>,
    store: LocalRuntimeStore<S>,
}

impl<S> RuntimeInner<S>
where
    S: StateMap,
{
    #[inline]
    fn new(state: Arc<StateBuilder<S>>) -> Self {
        Self {
            pool: ServicePool::new(state),
            store: Default::default(),
        }
    }
}

/// A thread-local immutable runtime.
///
#[derive(Clone)]
pub struct Runtime<S>(Rc<RuntimeInner<S>>)
where
    S: StateMap;

unsafe impl<S> Send for Runtime<S> where S: StateMap {}
unsafe impl<S> Sync for Runtime<S> where S: StateMap {}

impl<S> fmt::Debug for Runtime<S>
where
    S: StateMap,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Runtime").finish()
    }
}

impl<S> Runtime<S>
where
    S: StateMap,
{
    /// Handle a HTTP request.
    ///
    pub async fn http<I, O>(&self, request: I, response: O) -> io::Result<Option<O>>
    where
        I: FileIO,
        O: FileIO,
    {
        let RuntimeInner { pool, store } = self.0.as_ref();

        // Read the header
        let ctx = match proto::http::Context::<_, _, S>::parse(request, response).await? {
            Some(ctx) => ctx,
            None => return Ok(None),
        };

        // Find a feasible service
        let svc = {
            let route = ctx.route();
            match store.find(|s| s.route.as_ref().is_some_and(|p| p.contains(&route))) {
                Some(svc) => svc,
                None => {
                    // Return 404 not found
                    let data = b"HTTP/1.1 404\r\nContent-Length: 0\r\n\r\n";
                    let (_, mut response) = ctx.into_inner();
                    response.write(data).await?;
                    return Ok(Some(O::downcast(response).await));
                }
            }
        };

        // Fetch a service store
        let mut store = pool.get(&svc).await;

        // Handle the HTTP request
        let response = ctx.handle(&mut store).await?;
        Ok(Some(response))
    }
}

/// A runtime event.
///
#[derive(Copy, Clone, Debug)]
pub enum RuntimeEvent<S>
where
    S: StateMap,
{
    Register(RegisterEvent<S>),
    Unregister(UnregisterEvent<S>),
}

#[derive(Copy, Clone, Debug)]
#[doc(hidden)]
pub struct RegisterEvent<S>
where
    S: StateMap,
{
    last: Option<ServicePtr<S>>,
    new: ServicePtr<S>,
}

#[derive(Copy, Clone, Debug)]
#[doc(hidden)]
pub struct UnregisterEvent<S>
where
    S: StateMap,
{
    ptr: ServicePtr<S>,
}

/// # Safety
///
/// This event's pointer just acts as a key.
///
unsafe impl<S> Send for RuntimeEvent<S> where S: StateMap {}

#[derive(Default)]
struct GlobalRuntimeStoreInner<S>
where
    S: StateMap,
{
    keys: BTreeMap<String, ServicePtr<S>>,
    values: BTreeMap<ServicePtr<S>, Arc<Service<S>>>,
}

#[derive(Clone, Default)]
struct GlobalRuntimeStore<S>(Arc<RwLock<GlobalRuntimeStoreInner<S>>>)
where
    S: StateMap;

impl<S> GlobalRuntimeStore<S>
where
    S: StateMap,
{
    async fn get(&self, ptr: ServicePtr<S>) -> Option<Arc<Service<S>>> {
        let store = self.0.read_arc().await;
        store.values.get(&ptr).cloned()
    }

    async fn insert(&self, key: String, value: Arc<Service<S>>) -> RuntimeEvent<S> {
        let new = ServicePtr::new(&value);
        let mut store = self.0.write_arc().await;
        let last = store.keys.insert(key, new);
        store.values.insert(new, value);
        RuntimeEvent::Register(RegisterEvent { last, new })
    }

    async fn remove(&self, key: &str) -> Option<RuntimeEvent<S>> {
        let mut store = self.0.write_arc().await;
        match store.keys.remove(key) {
            Some(ptr) => {
                store.values.remove(&ptr);
                Some(RuntimeEvent::Unregister(UnregisterEvent { ptr }))
            }
            None => None,
        }
    }
}

/// A thread-local mutable runtime.
///
pub struct RuntimeState<S>
where
    S: StateMap,
{
    inner: Runtime<S>,
    store: GlobalRuntimeStore<S>,
}

unsafe impl<S> Sync for RuntimeState<S> where S: StateMap {}

impl<S> fmt::Debug for RuntimeState<S>
where
    S: StateMap,
{
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.inner.fmt(f)
    }
}

impl<S> RuntimeState<S>
where
    S: StateMap,
{
    /// Detach an event store from the runtime.
    ///
    #[inline]
    pub fn detach(&self) -> Runtime<S> {
        self.inner.clone()
    }

    /// Accept an runtime event from a controller.
    ///
    #[inline]
    pub async fn handle(&self, event: RuntimeEvent<S>) {
        match event {
            RuntimeEvent::Register(RegisterEvent { last, new }) => {
                // Evict the entry if exists
                if let Some(ptr) = last {
                    self.inner.0.store.remove(ptr)
                }
                // Store the entry if exists
                if let Some(value) = self.store.get(new).await {
                    self.inner.0.store.insert(new, value)
                }
            }
            // Evict the entry if exists
            RuntimeEvent::Unregister(UnregisterEvent { ptr }) => self.inner.0.store.remove(ptr),
        }
    }
}

#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(::clap::Parser))]
#[cfg_attr(feature = "clap", group(skip))]
pub struct GlobalRuntimeBuilder<S>
where
    S: StateMap,
{
    #[cfg_attr(feature = "clap", command(flatten))]
    pub engine: EngineBuilder<S>,
}

impl<S> GlobalRuntimeBuilder<S>
where
    S: StateMap,
{
    /// Create a new [GlobalRuntime] instance.
    ///
    pub fn build(self) -> io::Result<(GlobalRuntime<S>, AsyncRuntime)> {
        let Self { engine } = self;

        // Create a new engine
        let (engine, async_rt) = engine.build()?;

        // Create a new controller
        let controller = GlobalRuntime {
            engine,
            store: Default::default(),
        };

        Ok((controller, async_rt))
    }
}

/// A global runtime instance.
///
pub struct GlobalRuntime<S>
where
    S: StateMap,
{
    engine: Engine<S>,
    store: GlobalRuntimeStore<S>,
}

impl<S> fmt::Debug for GlobalRuntime<S>
where
    S: StateMap,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuntimeController").finish()
    }
}

impl<S> GlobalRuntime<S>
where
    S: StateMap,
{
    /// Create a thread-local mutable runtime instance.
    ///
    #[inline]
    pub fn detach(&mut self) -> RuntimeState<S> {
        RuntimeState {
            inner: Runtime(Rc::new(RuntimeInner::new(self.engine.state().clone()))),
            store: self.store.clone(),
        }
    }

    /// Register a new [Service] with given key and component binary.
    ///
    pub async fn register_component_from_bytes<K>(
        &self,
        key: K,
        binary: &[u8],
    ) -> io::Result<RuntimeEvent<S>>
    where
        K: ServiceKey,
    {
        let (svc, _) = self.engine.compile_component_from_bytes(binary).await?;

        // Store the compiled service
        let key = key.to_key();
        let service = Arc::new(svc);
        Ok(self.store.insert(key, service).await)
    }

    /// Unregister a [Service] with given key.
    ///
    pub async fn unregister_component<K>(&self, key: K) -> Option<RuntimeEvent<S>>
    where
        K: ServiceKey,
    {
        let key = key.to_key();

        // Evict the registered service
        self.store.remove(&key).await
    }
}
