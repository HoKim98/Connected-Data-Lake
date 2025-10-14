use std::{
    cell::UnsafeCell,
    collections::{BTreeMap, HashMap},
    fmt, io,
    rc::Rc,
    sync::Arc,
};

use async_lock::RwLock;
use wasm_direct_async_runtime::dma::rt::Runtime as AsyncRuntime;

use crate::{
    FileIO,
    engine::{Engine, EngineBuilder},
    proto,
    service::{RpcContext, Service, ServiceKey, ServicePool},
};

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
struct ServicePtr(*const Service);

unsafe impl Send for ServicePtr {}
unsafe impl Sync for ServicePtr {}

impl ServicePtr {
    #[inline]
    fn new(value: &Arc<Service>) -> Self {
        Self(Arc::as_ptr(value))
    }
}

#[derive(Default)]
struct LocalRuntimeStoreInner(HashMap<ServicePtr, Arc<Service>>);

/// # Safety
///
/// It **should not** take a reference of the inner data across the polling.
///
#[derive(Default)]
struct LocalRuntimeStore(UnsafeCell<LocalRuntimeStoreInner>);

unsafe impl Sync for LocalRuntimeStore {}

impl LocalRuntimeStore {
    #[inline]
    fn find<P>(&self, predicate: P) -> Option<Arc<Service>>
    where
        P: Fn(&Service) -> bool,
    {
        // SAFETY: It does not hold any reference.
        let store = unsafe { self.0.as_ref_unchecked() };
        store.0.values().find(|&svc| predicate(svc)).cloned()
    }

    #[inline]
    fn insert(&self, ptr: ServicePtr, value: Arc<Service>) {
        // SAFETY: It does not hold any reference.
        let store = unsafe { self.0.as_mut_unchecked() };
        store.0.insert(ptr, value);
    }

    #[inline]
    fn remove(&self, ptr: ServicePtr) {
        // SAFETY: It does not hold any reference.
        let store = unsafe { self.0.as_mut_unchecked() };
        store.0.remove(&ptr);
    }
}

#[derive(Default)]
struct RuntimeInner {
    pool: ServicePool,
    store: LocalRuntimeStore,
}

/// A thread-local immutable runtime.
///
#[derive(Clone)]
pub struct Runtime(Rc<RuntimeInner>);

unsafe impl Send for Runtime {}
unsafe impl Sync for Runtime {}

impl fmt::Debug for Runtime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Runtime").finish()
    }
}

impl Runtime {
    /// Handle a HTTP request.
    ///
    pub async fn http<I, O>(&self, request: I, response: O) -> io::Result<Option<O>>
    where
        I: FileIO,
        O: FileIO,
    {
        let RuntimeInner { pool, store } = self.0.as_ref();

        // Read the header
        let ctx = match proto::http::Context::parse(request, response).await? {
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
pub enum RuntimeEvent {
    Register(RegisterEvent),
    Unregister(UnregisterEvent),
}

#[derive(Copy, Clone, Debug)]
#[doc(hidden)]
pub struct RegisterEvent {
    last: Option<ServicePtr>,
    new: ServicePtr,
}

#[derive(Copy, Clone, Debug)]
#[doc(hidden)]
pub struct UnregisterEvent {
    ptr: ServicePtr,
}

/// # Safety
///
/// This event's pointer just acts as a key.
///
unsafe impl Send for RuntimeEvent {}

#[derive(Default)]
struct GlobalRuntimeStoreInner {
    keys: BTreeMap<String, ServicePtr>,
    values: BTreeMap<ServicePtr, Arc<Service>>,
}

#[derive(Clone, Default)]
struct GlobalRuntimeStore(Arc<RwLock<GlobalRuntimeStoreInner>>);

impl GlobalRuntimeStore {
    async fn get(&self, ptr: ServicePtr) -> Option<Arc<Service>> {
        let store = self.0.read_arc().await;
        store.values.get(&ptr).cloned()
    }

    async fn insert(&self, key: String, value: Arc<Service>) -> RuntimeEvent {
        let new = ServicePtr::new(&value);
        let mut store = self.0.write_arc().await;
        let last = store.keys.insert(key, new);
        store.values.insert(new, value);
        RuntimeEvent::Register(RegisterEvent { last, new })
    }

    async fn remove(&self, key: &str) -> Option<RuntimeEvent> {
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
pub struct RuntimeState {
    inner: Runtime,
    store: GlobalRuntimeStore,
}

unsafe impl Sync for RuntimeState {}

impl fmt::Debug for RuntimeState {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.inner.fmt(f)
    }
}

impl RuntimeState {
    /// Detach an event store from the runtime.
    ///
    #[inline]
    pub fn detach(&self) -> Runtime {
        self.inner.clone()
    }

    /// Accept an runtime event from a controller.
    ///
    #[inline]
    pub async fn handle(&self, event: RuntimeEvent) {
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

#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "clap", derive(::clap::Parser))]
#[cfg_attr(feature = "clap", group(skip))]
pub struct GlobalRuntimeBuilder {
    #[cfg_attr(feature = "clap", command(flatten))]
    pub engine: EngineBuilder,
}

impl GlobalRuntimeBuilder {
    /// Create a new [GlobalRuntime] instance.
    ///
    pub fn build(self) -> io::Result<(GlobalRuntime, AsyncRuntime)> {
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
pub struct GlobalRuntime {
    engine: Engine,
    store: GlobalRuntimeStore,
}

impl fmt::Debug for GlobalRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuntimeController").finish()
    }
}

impl GlobalRuntime {
    /// Create a thread-local mutable runtime instance.
    ///
    #[inline]
    pub fn detach(&mut self) -> RuntimeState {
        RuntimeState {
            inner: Runtime(Default::default()),
            store: self.store.clone(),
        }
    }

    /// Register a new [Service] with given key and component binary.
    ///
    pub async fn register_component_from_bytes<K>(
        &self,
        key: K,
        binary: &[u8],
    ) -> io::Result<RuntimeEvent>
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
    pub async fn unregister_component<K>(&self, key: K) -> Option<RuntimeEvent>
    where
        K: ServiceKey,
    {
        let key = key.to_key();

        // Evict the registered service
        self.store.remove(&key).await
    }
}
