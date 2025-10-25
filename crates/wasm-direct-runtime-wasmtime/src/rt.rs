use std::{
    cell::UnsafeCell,
    cmp,
    collections::{BTreeMap, HashMap},
    fmt,
    hash::{Hash, Hasher},
    io,
    rc::Rc,
    sync::Arc,
};

use async_lock::RwLock;
use wasm_direct_async_runtime::dma::rt::Runtime as AsyncRuntime;
use wasm_direct_plugin_sdk::{Plugin, PluginBuilder, fs::file::FileIO};

use crate::{
    engine::{Engine, EngineBuilder},
    proto,
    service::{RpcContext, Service, ServiceKey, ServicePool},
    state::StateBuilder,
};

#[derive(Debug)]
#[repr(transparent)]
struct ServicePtr<P>(*const Service<P>)
where
    P: Plugin;

impl<P> Copy for ServicePtr<P> where P: Plugin {}

impl<P> Clone for ServicePtr<P>
where
    P: Plugin,
{
    #[inline]
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<P> PartialEq for ServicePtr<P>
where
    P: Plugin,
{
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.0.eq(&other.0)
    }
}

impl<P> Eq for ServicePtr<P> where P: Plugin {}

impl<P> PartialOrd for ServicePtr<P>
where
    P: Plugin,
{
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<cmp::Ordering> {
        self.0.partial_cmp(&other.0)
    }
}

impl<P> Ord for ServicePtr<P>
where
    P: Plugin,
{
    #[inline]
    fn cmp(&self, other: &Self) -> cmp::Ordering {
        self.0.cmp(&other.0)
    }
}

impl<P> Hash for ServicePtr<P>
where
    P: Plugin,
{
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.hash(state)
    }
}

unsafe impl<P> Send for ServicePtr<P> where P: Plugin {}
unsafe impl<P> Sync for ServicePtr<P> where P: Plugin {}

impl<P> ServicePtr<P>
where
    P: Plugin,
{
    #[inline]
    fn new(value: &Arc<Service<P>>) -> Self {
        Self(Arc::as_ptr(value))
    }
}

struct LocalRuntimeStoreInner<P>(HashMap<ServicePtr<P>, Arc<Service<P>>>)
where
    P: Plugin;

impl<P> Default for LocalRuntimeStoreInner<P>
where
    P: Plugin,
{
    #[inline]
    fn default() -> Self {
        Self(Default::default())
    }
}

/// # Safety
///
/// It **should not** take a reference of the inner data across the polling.
///
struct LocalRuntimeStore<P>(UnsafeCell<LocalRuntimeStoreInner<P>>)
where
    P: Plugin;

impl<P> Default for LocalRuntimeStore<P>
where
    P: Plugin,
{
    #[inline]
    fn default() -> Self {
        Self(Default::default())
    }
}

unsafe impl<P> Sync for LocalRuntimeStore<P> where P: Plugin {}

impl<P> LocalRuntimeStore<P>
where
    P: Plugin,
{
    #[inline]
    fn find<F>(&self, predicate: F) -> Option<Arc<Service<P>>>
    where
        F: Fn(&Service<P>) -> bool,
    {
        // SAFETY: It does not hold any reference.
        let store = unsafe { self.0.as_ref_unchecked() };
        store.0.values().find(|&svc| predicate(svc)).cloned()
    }

    #[inline]
    fn insert(&self, ptr: ServicePtr<P>, value: Arc<Service<P>>) {
        // SAFETY: It does not hold any reference.
        let store = unsafe { self.0.as_mut_unchecked() };
        store.0.insert(ptr, value);
    }

    #[inline]
    fn remove(&self, ptr: ServicePtr<P>) {
        // SAFETY: It does not hold any reference.
        let store = unsafe { self.0.as_mut_unchecked() };
        store.0.remove(&ptr);
    }
}

struct RuntimeInner<P>
where
    P: Plugin,
{
    pool: ServicePool<P>,
    store: LocalRuntimeStore<P>,
}

impl<P> RuntimeInner<P>
where
    P: Plugin,
{
    #[inline]
    fn new(plugin: Arc<P>, state: Arc<StateBuilder>) -> Self {
        Self {
            pool: ServicePool::new(plugin, state),
            store: Default::default(),
        }
    }
}

/// A thread-local immutable runtime.
///
pub struct Runtime<P>(Rc<RuntimeInner<P>>)
where
    P: Plugin;

impl<P> Clone for Runtime<P>
where
    P: Plugin,
{
    #[inline]
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

unsafe impl<P> Send for Runtime<P> where P: Plugin {}
unsafe impl<P> Sync for Runtime<P> where P: Plugin {}

impl<P> fmt::Debug for Runtime<P>
where
    P: Plugin,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Runtime").finish()
    }
}

impl<P> Runtime<P>
where
    P: Plugin,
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
        let ctx = match proto::http::Context::<_, _, P>::parse(request, response).await? {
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
#[derive(Debug)]
pub enum RuntimeEvent<P>
where
    P: Plugin,
{
    Register(RegisterEvent<P>),
    Unregister(UnregisterEvent<P>),
}

impl<P> Copy for RuntimeEvent<P> where P: Plugin {}

impl<P> Clone for RuntimeEvent<P>
where
    P: Plugin,
{
    fn clone(&self) -> Self {
        match self {
            Self::Register(e) => Self::Register(e.clone()),
            Self::Unregister(e) => Self::Unregister(e.clone()),
        }
    }
}

#[derive(Debug)]
#[doc(hidden)]
pub struct RegisterEvent<P>
where
    P: Plugin,
{
    last: Option<ServicePtr<P>>,
    new: ServicePtr<P>,
}

impl<P> Copy for RegisterEvent<P> where P: Plugin {}

impl<P> Clone for RegisterEvent<P>
where
    P: Plugin,
{
    #[inline]
    fn clone(&self) -> Self {
        Self {
            last: self.last,
            new: self.new,
        }
    }
}

#[derive(Debug)]
#[doc(hidden)]
pub struct UnregisterEvent<P>
where
    P: Plugin,
{
    ptr: ServicePtr<P>,
}

impl<P> Copy for UnregisterEvent<P> where P: Plugin {}

impl<P> Clone for UnregisterEvent<P>
where
    P: Plugin,
{
    #[inline]
    fn clone(&self) -> Self {
        Self { ptr: self.ptr }
    }
}

/// # Safety
///
/// This event's pointer just acts as a key.
///
unsafe impl<P> Send for RuntimeEvent<P> where P: Plugin {}

struct GlobalRuntimeStoreInner<P>
where
    P: Plugin,
{
    keys: BTreeMap<String, ServicePtr<P>>,
    values: BTreeMap<ServicePtr<P>, Arc<Service<P>>>,
}

impl<P> Default for GlobalRuntimeStoreInner<P>
where
    P: Plugin,
{
    fn default() -> Self {
        Self {
            keys: Default::default(),
            values: Default::default(),
        }
    }
}

struct GlobalRuntimeStore<P>(Arc<RwLock<GlobalRuntimeStoreInner<P>>>)
where
    P: Plugin;

impl<P> Clone for GlobalRuntimeStore<P>
where
    P: Plugin,
{
    #[inline]
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<P> Default for GlobalRuntimeStore<P>
where
    P: Plugin,
{
    #[inline]
    fn default() -> Self {
        Self(Default::default())
    }
}

impl<P> GlobalRuntimeStore<P>
where
    P: Plugin,
{
    async fn get(&self, ptr: ServicePtr<P>) -> Option<Arc<Service<P>>> {
        let store = self.0.read_arc().await;
        store.values.get(&ptr).cloned()
    }

    async fn insert(&self, key: String, value: Arc<Service<P>>) -> RuntimeEvent<P> {
        let new = ServicePtr::new(&value);
        let mut store = self.0.write_arc().await;
        let last = store.keys.insert(key, new);
        store.values.insert(new, value);
        RuntimeEvent::Register(RegisterEvent { last, new })
    }

    async fn remove(&self, key: &str) -> Option<RuntimeEvent<P>> {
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
pub struct RuntimeState<P>
where
    P: Plugin,
{
    inner: Runtime<P>,
    store: GlobalRuntimeStore<P>,
}

unsafe impl<P> Sync for RuntimeState<P> where P: Plugin {}

impl<P> fmt::Debug for RuntimeState<P>
where
    P: Plugin,
{
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.inner.fmt(f)
    }
}

impl<P> RuntimeState<P>
where
    P: Plugin,
{
    /// Detach an event store from the runtime.
    ///
    #[inline]
    pub fn detach(&self) -> Runtime<P> {
        self.inner.clone()
    }

    /// Accept an runtime event from a controller.
    ///
    #[inline]
    pub async fn handle(&self, event: RuntimeEvent<P>) {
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
pub struct GlobalRuntimeBuilder<P>
where
    P: PluginBuilder,
    P::Target: Plugin,
{
    #[cfg_attr(feature = "clap", command(flatten))]
    pub engine: EngineBuilder<P>,
}

impl<P> GlobalRuntimeBuilder<P>
where
    P: PluginBuilder,
    P::Target: Plugin,
{
    /// Create a new [GlobalRuntime] instance.
    ///
    pub fn build(self) -> io::Result<(GlobalRuntime<P::Target>, AsyncRuntime)> {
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
pub struct GlobalRuntime<P>
where
    P: Plugin,
{
    engine: Engine<P>,
    store: GlobalRuntimeStore<P>,
}

impl<P> fmt::Debug for GlobalRuntime<P>
where
    P: Plugin,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuntimeController").finish()
    }
}

impl<P> GlobalRuntime<P>
where
    P: Plugin,
{
    /// Create a thread-local mutable runtime instance.
    ///
    #[inline]
    pub fn detach(&mut self) -> RuntimeState<P> {
        let plugin = self.engine.plugin().clone();
        let state = self.engine.state().clone();
        RuntimeState {
            inner: Runtime(Rc::new(RuntimeInner::new(plugin, state))),
            store: self.store.clone(),
        }
    }

    /// Register a new [Service] with given key and component binary.
    ///
    pub async fn register_component_from_bytes<K>(
        &self,
        key: K,
        binary: &[u8],
    ) -> io::Result<RuntimeEvent<P>>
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
    pub async fn unregister_component<K>(&self, key: K) -> Option<RuntimeEvent<P>>
    where
        K: ServiceKey,
    {
        let key = key.to_key();

        // Evict the registered service
        self.store.remove(&key).await
    }
}
