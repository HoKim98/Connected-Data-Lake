extern crate alloc;

use alloc::{rc::Rc, string::String, sync::Arc, vec::Vec};
use core::{
    alloc::Layout, cell::UnsafeCell, ffi::c_void, fmt, mem, pin::Pin, ptr,
};
use pin_project::{pin_project, pinned_drop};
use wasmtime::{Instance, Memory, Module, Store, TypedFunc, WasmTy};

use crate::{primitive::ShortPrimitive, result::Result};

use super::super::{
    abi::{GuestFutureLayout, GuestPoll},
    handle::GuestWorkHandle,
};

/// A global WebAssembly work module.
#[derive(Clone)]
pub struct WasmWorkModule<T> {
    pub(super) engine: super::WasmtimeEngine,
    pub(super) module: Module,
    pub(super) linker: Arc<super::WasmLinker<T>>,
}

impl<T> fmt::Debug for WasmWorkModule<T> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WasmWorkModule")
            .field("engine", &self.engine)
            .field("module", &self.module)
            .field("linker", &self.linker)
            .finish()
    }
}

impl<T> WasmWorkModule<T> {
    /// Creates a new [`WasmWorkTemplate`].
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
        err(Display, level = tracing::Level::WARN),
    ))]
    #[inline]
    pub fn get(
        &self,
        namespace: String,
        name: String,
    ) -> Result<WasmWorkTemplate<T>>
    where
        T: Clone,
    {
        Ok(WasmWorkTemplate(Arc::new(WasmWorkTemplateInner {
            name,
            namespace,
            module: self.clone(),
            linker: self.linker.clone(),
        })))
    }

    /// Lists all available [`super::super::Symbol`]s.
    #[cfg(feature = "regex")]
    pub fn symbols(&self) -> impl Iterator<Item = super::super::Symbol<&str>> {
        let re = super::super::get_symbol_regex();
        self.module
            .exports()
            .filter(|symbol| {
                matches!(symbol.ty(), ::wasmtime::ExternType::Func(_))
            })
            .filter_map(move |symbol| {
                let haystack = symbol.name();
                let captures = re.captures(haystack)?;
                let namespace = captures.get(1)?;
                let name = captures.get(2)?;
                let kind = captures.get(3)?;
                if kind.as_str() != "start" {
                    return None;
                }
                Some(super::super::Symbol {
                    namespace: namespace.as_str(),
                    name: name.as_str(),
                })
            })
    }
}

/// A global WebAssembly work template.
#[derive(Clone, Debug)]
struct WasmWorkTemplateInner<T> {
    name: String,
    namespace: String,
    module: WasmWorkModule<T>,
    linker: Arc<super::WasmLinker<T>>,
}

/// A global WebAssembly work template.
#[derive(Clone)]
pub struct WasmWorkTemplate<T>(Arc<WasmWorkTemplateInner<T>>);

impl<T> fmt::Debug for WasmWorkTemplate<T> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WasmWorkTemplate")
            .field("name", &self.0.name)
            .field("namespace", &self.0.namespace)
            .field("module", &self.0.module)
            .field("linker", &self.0.linker)
            .finish()
    }
}

impl<T> WasmWorkTemplate<T> {
    /// Creates a new [`WasmWorkPool`] on the current thread.
    #[inline]
    pub fn create_pool(&self) -> WasmWorkPool<T>
    where
        T: ShortPrimitive + WasmTy,
    {
        WasmWorkPool {
            store: Default::default(),
            template: self.clone(),
        }
    }
}

impl WasmWorkTemplate<u32> {
    /// Creates a new [`WasmWorkPool`] from a `wasm32` module.
    #[inline]
    pub fn create_pool_wasm32(&self) -> WasmWorkPool<u32> {
        self.create_pool()
    }
}

impl WasmWorkTemplate<u64> {
    /// Creates a new [`WasmWorkPool`] from a `wasm64` module.
    #[inline]
    pub fn create_pool_wasm64(&self) -> WasmWorkPool<u64> {
        self.create_pool()
    }
}

impl<T> WasmWorkTemplate<T>
where
    T: ShortPrimitive + WasmTy + Sync,
{
    /// Creates a new [`WasmWork`].
    pub fn instantiate(&self) -> Result<WasmWork<T>>
    where
        T: Sync,
    {
        let engine = &self.0.module.engine.engine;
        let data = ();
        let mut store = Store::new(engine, data);
        let module = &self.0.module.module;

        // Instantiate
        let instance = self
            .0
            .linker
            .as_ref()
            .as_ref()
            .instantiate(&mut store, module)?;

        // Load the memory
        let memory = instance
            .get_memory(&mut store, "memory")
            .expect("missing `memory` export");

        // Allocate a temporary `memory layout` space
        let symbol_name = "wasm-direct::alloc::alloc";
        let func: TypedFunc<(T, T), T> =
            instance.get_typed_func(&mut store, symbol_name)?;

        // store.set_epoch_deadline(1);
        let guest_layout = Layout::new::<GuestFutureLayout<T>>();
        let params = (
            unsafe { T::from_usize_unchecked(guest_layout.size()) },
            unsafe { T::from_usize_unchecked(guest_layout.align()) },
        );
        let layout_ptr = func.call(&mut store, params)?;

        // Allocate
        let namespace = &self.0.namespace;
        let name = &self.0.name;
        let kind = "alloc";
        let symbol_name = super::super::get_symbol(namespace, name, kind);
        let func: TypedFunc<T, T> =
            instance.get_typed_func(&mut store, &symbol_name)?;

        // store.set_epoch_deadline(1);
        let ptr = func.call(&mut store, layout_ptr)?;
        let layout = unsafe {
            let base = memory.data_ptr(&store);
            let ptr = base
                .byte_add(layout_ptr.to_usize())
                .cast::<GuestFutureLayout<T>>();
            (*ptr).to_native()
        };

        // Deallocate the temporary `memory layout` space
        let symbol_name = "wasm-direct::alloc::dealloc";
        let func: TypedFunc<(T, T, T), ()> =
            instance.get_typed_func(&mut store, symbol_name)?;

        // store.set_epoch_deadline(1);
        let params = (
            layout_ptr,
            unsafe { T::from_usize_unchecked(guest_layout.size()) },
            unsafe { T::from_usize_unchecked(guest_layout.align()) },
        );
        func.call(&mut store, params)?;

        // Construct a vtable
        let vtable = WasmVTable {
            start: {
                let kind = "start";
                let symbol_name =
                    super::super::get_symbol(namespace, name, kind);
                instance.get_typed_func(&mut store, &symbol_name)?
            },
            poll: {
                let kind = "poll";
                let symbol_name =
                    super::super::get_symbol(namespace, name, kind);
                instance.get_typed_func(&mut store, &symbol_name)?
            },
            drop: {
                let kind = "drop";
                let symbol_name =
                    super::super::get_symbol(namespace, name, kind);
                instance.get_typed_func(&mut store, &symbol_name)?
            },
            dealloc: {
                let kind = "dealloc";
                let symbol_name =
                    super::super::get_symbol(namespace, name, kind);
                instance.get_typed_func(&mut store, &symbol_name)?
            },
            manifest_ptr: {
                let kind = "manifest-ptr";
                let symbol_name =
                    super::super::get_symbol(namespace, name, kind);
                instance.get_typed_func(&mut store, &symbol_name).ok()
            },
            manifest_len: {
                let kind = "manifest-len";
                let symbol_name =
                    super::super::get_symbol(namespace, name, kind);
                instance.get_typed_func(&mut store, &symbol_name).ok()
            },
        };

        // Complete
        Ok(WasmWork {
            instance,
            memory,
            ptr,
            state: GuestPoll::Ready,
            store,
            layout,
            vtable,
        })
    }
}

#[derive(Default)]
struct WasmWorkStore<T>
where
    T: ShortPrimitive + WasmTy,
{
    works: Vec<WasmWork<T>>,
}

/// A thread-local WebAssembly work pool.
pub struct WasmWorkPool<T>
where
    T: ShortPrimitive + WasmTy,
{
    store: Rc<UnsafeCell<WasmWorkStore<T>>>,
    template: WasmWorkTemplate<T>,
}

impl<T> WasmWorkPool<T>
where
    T: ShortPrimitive + WasmTy + Sync,
{
    /// Creates a new thread-local [`WasmWorkInstance`].
    pub fn instantiate(&mut self) -> Result<WasmWorkInstance<T>> {
        // SAFETY: The store is thread-local.
        let store = unsafe { self.store.as_mut_unchecked() };
        let work = match store.works.pop() {
            // Dequeue
            Some(work) => work,
            // Generate
            None => self.template.instantiate()?,
        };

        // Complete
        Ok(WasmWorkInstance {
            work: mem::MaybeUninit::new(work),
            store: self.store.clone(),
        })
    }
}

#[derive(Clone)]
struct WasmVTable<T> {
    start: TypedFunc<T, u32>,
    poll: TypedFunc<T, u32>,
    drop: TypedFunc<T, ()>,
    dealloc: TypedFunc<T, ()>,
    manifest_ptr: Option<TypedFunc<(), T>>,
    manifest_len: Option<TypedFunc<(), T>>,
}

/// A WebAssembly work instance.
pub struct WasmWork<T>
where
    T: ShortPrimitive + WasmTy,
{
    instance: Instance,
    memory: Memory,
    ptr: T,
    state: GuestPoll,
    store: Store<()>,
    layout: GuestFutureLayout,
    vtable: WasmVTable<T>,
}

impl<T> WasmWork<T>
where
    T: ShortPrimitive + WasmTy,
{
    /// Allocates a new box in the guest memory.
    #[inline]
    pub fn alloc<V>(&mut self, value: V) -> Result<(T, &'static mut V)>
    where
        T: const ShortPrimitive,
    {
        let (virt, phy) = self.alloc_uninit::<V>()?;
        let phy = unsafe {
            phy.write(value); // init
            phy.as_mut_unchecked()
        };
        Ok((virt, phy))
    }

    /// Allocates a new box with given memory layout in the guest memory.
    #[inline]
    pub fn alloc_raw(&mut self, size: T, align: T) -> Result<(T, *mut c_void)>
    where
        T: const ShortPrimitive,
    {
        // Allocate a temporary `memory layout` space
        let symbol_name = "wasm-direct::alloc::alloc";
        let func: TypedFunc<(T, T), T> =
            self.instance.get_typed_func(&mut self.store, symbol_name)?;

        let params = (size, align);
        let virt = func.call(&mut self.store, params)?;
        if virt.to_usize_or_max() == 0 {
            crate::error::bail!(OutOfMemory, "guest linear memory exhausted")
        }
        let phy = self.ptr_from(virt);
        Ok((virt, phy))
    }

    /// Allocates a new uninitialized box in the guest memory.
    #[inline]
    pub fn alloc_uninit<V>(&mut self) -> Result<(T, *mut V)>
    where
        T: const ShortPrimitive,
    {
        let size = unsafe { const { T::from_usize_unchecked(size_of::<V>()) } };
        let align =
            unsafe { const { T::from_usize_unchecked(align_of::<V>()) } };

        let (virt, phy) = self.alloc_raw(size, align)?;
        let phy = phy.cast::<V>();
        Ok((virt, phy))
    }
}

impl<T> WasmWork<T>
where
    T: ShortPrimitive + WasmTy,
{
    #[inline]
    fn abort(&mut self) {
        if matches!(self.state, GuestPoll::Pending) {
            let store = &mut self.store;
            // store.set_epoch_deadline(1);
            mem::drop(self.vtable.drop.call(store, self.ptr));
            self.state = GuestPoll::Pending
        }
    }

    #[inline]
    fn ptr(&self) -> *mut c_void {
        self.ptr_from(self.ptr)
    }

    #[inline]
    fn ptr_from(&self, ptr: T) -> *mut c_void {
        let base = self.memory.data_ptr(&self.store);
        unsafe { base.byte_add(ptr.to_usize()).cast::<c_void>() }
    }
}

impl<T> GuestWorkHandle for WasmWork<T>
where
    T: ShortPrimitive + WasmTy,
{
    #[inline]
    fn layout(&self) -> &GuestFutureLayout {
        &self.layout
    }

    #[inline]
    fn params(&mut self) -> *mut c_void {
        unsafe { self.layout.params_unchecked(self.ptr()) }
    }

    #[inline]
    fn ret(&self) -> *const c_void {
        unsafe { self.layout.ret_unchecked(self.ptr()) }
    }

    #[inline]
    fn start(&mut self) -> GuestPoll {
        let store = &mut self.store;
        // store.set_epoch_deadline(1);
        self.state = match self.vtable.start.call(store, self.ptr) {
            Ok(state) => state.into(),
            Err(error) => {
                cfg_select! {
                    feature = "tracing" => ::tracing::warn!(
                        "failed to start a wasm work: {error}"
                    ),
                    _ => crate::error::unsaid_error(error),
                }

                unsafe {
                    let ptr = self.layout.ret_unchecked(self.ptr());
                    super::super::handle::write_err_unchecked(ptr)
                }
                GuestPoll::Ready
            }
        };
        self.state
    }

    #[inline]
    fn poll(&mut self) -> GuestPoll {
        // Do nothing if the work is complete.
        if matches!(self.state, GuestPoll::Ready) {
            return GuestPoll::Ready;
        }

        let store = &mut self.store;
        // store.set_epoch_deadline(1);
        self.state = match self.vtable.poll.call(store, self.ptr) {
            Ok(state) => state.into(),
            Err(error) => {
                cfg_select! {
                    feature = "tracing" => ::tracing::warn!(
                        "failed to poll a wasm work: {error}"
                    ),
                    _ => crate::error::unsaid_error(error),
                }

                unsafe {
                    let ptr = self.layout.ret_unchecked(self.ptr());
                    super::super::handle::write_err_unchecked(ptr)
                }
                GuestPoll::Ready
            }
        };
        self.state
    }

    #[inline]
    fn manifest_ptr(&mut self) -> *const u8 {
        let func = match self.vtable.manifest_ptr.as_ref() {
            Some(f) => f,
            None => return ptr::null(),
        };

        let store = &mut self.store;
        // store.set_epoch_deadline(1);
        match func.call(store, ()) {
            Ok(output) => self.ptr_from(output).cast::<u8>().cast_const(),
            Err(error) => {
                cfg_select! {
                    feature = "tracing" => ::tracing::warn!(
                        "failed to query a wasm work manifest ptr: {error}"
                    ),
                    _ => crate::error::unsaid_error(error),
                }

                unsafe {
                    let ptr = self.layout.ret_unchecked(self.ptr());
                    super::super::handle::write_err_unchecked(ptr)
                }
                ptr::null()
            }
        }
    }

    #[inline]
    fn manifest_len(&mut self) -> usize {
        let func = match self.vtable.manifest_len.as_ref() {
            Some(f) => f,
            None => return 0,
        };

        let store = &mut self.store;
        // store.set_epoch_deadline(1);
        match func.call(store, ()) {
            Ok(output) => output.to_usize(),
            Err(error) => {
                cfg_select! {
                    feature = "tracing" => ::tracing::warn!(
                        "failed to query a wasm work manifest length: {error}"
                    ),
                    _ => crate::error::unsaid_error(error),
                }

                unsafe {
                    let ptr = self.layout.ret_unchecked(self.ptr());
                    super::super::handle::write_err_unchecked(ptr)
                }
                0
            }
        }
    }
}

impl<T> Drop for WasmWork<T>
where
    T: ShortPrimitive + WasmTy,
{
    #[inline]
    fn drop(&mut self) {
        // Abort
        self.abort();

        // Dealloc
        let store = &mut self.store;
        // store.set_epoch_deadline(1);
        mem::drop(self.vtable.dealloc.call(store, self.ptr));
    }
}

/// A thread-local WebAssembly work instance.
#[pin_project(PinnedDrop)]
pub struct WasmWorkInstance<T>
where
    T: ShortPrimitive + WasmTy,
{
    work: mem::MaybeUninit<WasmWork<T>>,
    store: Rc<UnsafeCell<WasmWorkStore<T>>>,
}

impl<T> GuestWorkHandle for WasmWorkInstance<T>
where
    T: ShortPrimitive + WasmTy,
{
    #[inline]
    fn layout(&self) -> &GuestFutureLayout {
        let work = unsafe { self.work.assume_init_ref() };
        work.layout()
    }

    #[inline]
    fn params(&mut self) -> *mut c_void {
        let work = unsafe { self.work.assume_init_mut() };
        work.params()
    }

    #[inline]
    fn ret(&self) -> *const c_void {
        let work = unsafe { self.work.assume_init_ref() };
        work.ret()
    }

    #[inline]
    fn start(&mut self) -> GuestPoll {
        let work = unsafe { self.work.assume_init_mut() };
        work.start()
    }

    #[inline]
    fn poll(&mut self) -> GuestPoll {
        let work = unsafe { self.work.assume_init_mut() };
        work.poll()
    }
}

#[pinned_drop]
impl<T> PinnedDrop for WasmWorkInstance<T>
where
    T: ShortPrimitive + WasmTy,
{
    #[inline]
    fn drop(self: Pin<&mut Self>) {
        // Abort
        let this = self.project();
        let mut work = unsafe { this.work.assume_init_read() };
        work.abort();

        // Enqueue
        // SAFETY: The store is thread-local.
        let store = unsafe { this.store.as_mut_unchecked() };
        store.works.push(work)
    }
}
