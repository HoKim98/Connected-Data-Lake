extern crate alloc;

use alloc::{rc::Rc, string::String, sync::Arc, vec::Vec};
use core::{cell::UnsafeCell, ffi::c_void, fmt, mem, pin::Pin, ptr};

use libloading::os::unix::Library;
use pin_project::{pin_project, pinned_drop};

use super::{
    abi::{GuestFutureLayout, GuestPoll},
    handle::GuestWorkHandle,
};
use crate::{
    error::{bail, error},
    path::Path,
    result::Result,
};

/// A global native work module.
#[derive(Clone)]
pub struct NativeWorkModule {
    lib: Arc<Library>,
    #[cfg(all(feature = "builtins-fs", feature = "object"))]
    path: Arc<crate::path::PathBuf>,
}

impl fmt::Debug for NativeWorkModule {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.lib.fmt(f)
    }
}

impl NativeWorkModule {
    /// Creates a new [`NativeWorkModule`] with given file.
    ///
    /// # Safety
    ///
    /// When a library is loaded, initialization routines contained within it
    /// are executed. For the purposes of safety, the execution of these
    /// routines is conceptually the same calling an unknown foreign
    /// function and may impose arbitrary requirements on the caller for the
    /// call to be sound.
    ///
    /// Additionally, the callers of this function must also ensure that
    /// execution of the termination routines contained within the library
    /// is safe as well. These routines can run when the library is
    /// unloaded.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
        err(Display, level = tracing::Level::WARN),
    ))]
    pub unsafe fn new(path: &Path) -> Result<Self> {
        let lib = match unsafe { Library::new(&**path) } {
            Ok(lib) => Arc::new(lib),
            Err(error) => {
                bail!(InvalidData, "invalid native module: {error:?}")
            }
        };
        Ok(Self {
            lib,
            #[cfg(all(feature = "builtins-fs", feature = "object"))]
            path: Arc::new(path.to_path_buf()),
        })
    }

    /// Creates a new [`NativeWorkTemplate`].
    ///
    /// # Safety
    ///
    /// Users of this API must specify the correct type of the functions loaded.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
    ))]
    pub unsafe fn get(
        &self,
        namespace: String,
        name: String,
    ) -> Result<NativeWorkTemplate> {
        #[cfg_attr(feature = "tracing", ::tracing::instrument(
            level = tracing::Level::INFO,
            skip(lib, namespace, name),
            err(Display, level = tracing::Level::DEBUG),
        ))]
        unsafe fn get_symbol(
            lib: &Library,
            namespace: &str,
            name: &str,
            kind: &str,
        ) -> Result<*const c_void> {
            let symbol_name = super::get_symbol(namespace, name, kind);
            match unsafe { lib.get::<*const ()>(&symbol_name) } {
                Ok(symbol) => Ok(symbol.into_raw().cast::<c_void>()),
                Err(error) => Err(error!(
                    InvalidData,
                    "invalid {kind:?} symbol: {error:?}"
                )),
            }
        }

        #[expect(
            clippy::missing_transmute_annotations,
            reason = "each symbol is transmuted to the vtable field it is \
                      assigned to, so the target type is spelled by the \
                      field and repeating it adds no check"
        )]
        let vtable = NativeWorkVTable {
            alloc: unsafe {
                mem::transmute(get_symbol(
                    &self.lib, &namespace, &name, "alloc",
                )?)
            },
            start: unsafe {
                mem::transmute(get_symbol(
                    &self.lib, &namespace, &name, "start",
                )?)
            },
            poll: unsafe {
                mem::transmute(get_symbol(
                    &self.lib, &namespace, &name, "poll",
                )?)
            },
            drop: unsafe {
                mem::transmute(get_symbol(
                    &self.lib, &namespace, &name, "drop",
                )?)
            },
            dealloc: unsafe {
                mem::transmute(get_symbol(
                    &self.lib, &namespace, &name, "dealloc",
                )?)
            },
            manifest_ptr: unsafe {
                match get_symbol(&self.lib, &namespace, &name, "manifest-ptr") {
                    Ok(f) => Some(mem::transmute(f)),
                    Err(_) => None,
                }
            },
            manifest_len: unsafe {
                match get_symbol(&self.lib, &namespace, &name, "manifest-len") {
                    Ok(f) => Some(mem::transmute(f)),
                    Err(_) => None,
                }
            },
        };

        Ok(NativeWorkTemplate {
            reserved: None,
            inner: Arc::new(NativeWorkTemplateInner {
                name,
                namespace,
                module: self.clone(),
                vtable,
            }),
        })
    }

    /// Lists all available [`super::Symbol`]s.
    #[cfg(all(feature = "builtins-fs", feature = "object", feature = "regex"))]
    pub async fn symbols(&self) -> Result<Vec<super::Symbol<String>>> {
        use object::{File, Object, ObjectSymbol, SymbolKind};

        let data = crate::fs::read(&self.path).await?;
        let file = File::parse(data.as_slice())?;
        let re = super::get_symbol_regex();
        Ok(file
            .dynamic_symbols()
            .filter(|symbol| matches!(symbol.kind(), SymbolKind::Text))
            .filter_map(|symbol| {
                let haystack = symbol.name().ok()?;
                let captures = re.captures(haystack)?;
                let namespace = captures.get(1)?;
                let name = captures.get(2)?;
                let kind = captures.get(3)?;
                if kind.as_str() != "start" {
                    return None;
                }
                Some(super::Symbol {
                    namespace: namespace.as_str().into(),
                    name: name.as_str().into(),
                })
            })
            .collect())
    }
}

#[derive(Copy, Clone)]
struct NativeWorkVTable {
    alloc:
        extern "C" fn(*mut mem::MaybeUninit<GuestFutureLayout>) -> *mut c_void,
    start: extern "C" fn(*mut c_void) -> GuestPoll,
    poll: extern "C" fn(*mut c_void) -> GuestPoll,
    drop: extern "C" fn(*mut c_void),
    dealloc: extern "C" fn(*mut c_void),
    manifest_ptr: Option<extern "C" fn() -> *const u8>,
    manifest_len: Option<extern "C" fn() -> usize>,
}

#[derive(Clone)]
struct NativeWorkTemplateInner {
    name: String,
    namespace: String,
    /// The loaded object this template's symbols point into, kept standing
    /// until it is dropped.
    module: NativeWorkModule,
    vtable: NativeWorkVTable,
}

/// What a caller hands in as one guest memory reservation.
///
/// No method, because nothing here asks a reservation anything. Its whole
/// contract is `Drop`: while one stands the mapping stands, and when the last
/// holder goes the mapping goes with it. A named trait says what the value is
/// for where `dyn Any` would only say that it is something, and the blanket
/// implementation admits whatever an engine maps, because which type that is
/// belongs to the engine that maps and never to this crate.
///
/// `Send` and `Sync`, so that binding a reservation to a template leaves the
/// template exactly as sendable as an unbound one. A mapping is one thread's
/// to make, and holding it costs no thread anything.
pub trait GuestReservation: Send + Sync {}

impl<T> GuestReservation for T where T: Send + Sync {}

/// One thread's guest memory reservation, held for as long as anything runs
/// against it.
///
/// A reservation is a mapping the kernel placed and the thread that asked for
/// it owns. What this crate needs of one is that it stands: an emitted guest
/// forms every access against the base its own thread mapped, so the mapping
/// outlives every work that thread lent, and the last holder to drop it is
/// what releases it. Reference counted for exactly that, and type erased
/// because this crate holds it and reads nothing out of it.
///
/// Absent where an engine reserved nothing, which is why every field that
/// carries one is an [`Option`]: a native guest that addresses no guest memory
/// asks for no mapping, and a reservation made for it would be a mapping
/// nothing reads.
pub type Reserved = Arc<dyn GuestReservation>;

/// A global native work template.
#[derive(Clone)]
pub struct NativeWorkTemplate {
    /// What the guest this template enters runs against, where the engine
    /// that emitted it reserved anything.
    ///
    /// Outside the shared inner value on purpose. The inner value is what one
    /// library's symbols resolve to and is the same on every thread; a
    /// reservation is what one thread mapped, so two threads entering the same
    /// library hold two templates that agree on every symbol and differ in
    /// exactly this.
    reserved: Option<Reserved>,
    /// The library, the names and the entry points, shared by every clone.
    inner: Arc<NativeWorkTemplateInner>,
}

impl fmt::Debug for NativeWorkTemplate {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeWorkTemplate")
            .field("name", &self.inner.name)
            .field("namespace", &self.inner.namespace)
            .field("module", &self.inner.module)
            .field("reserved", &self.reserved.is_some())
            .finish()
    }
}

impl NativeWorkTemplate {
    /// Answers this template kept standing over one reservation.
    ///
    /// The reservation is bound here rather than to the module, because a
    /// module is one library opened once for the whole process and a
    /// reservation is one thread's own. A caller that maps per thread takes a
    /// template per thread through this, and each of them keeps its own
    /// reservation standing for as long as any work it lent can run.
    ///
    /// The latest one stands, because a caller that binds twice has answered
    /// the question twice and the second answer is the one its works run
    /// against.
    #[inline]
    #[must_use]
    pub fn holding(mut self, reserved: Reserved) -> Self {
        self.reserved = Some(reserved);
        self
    }

    /// Creates a new [`NativeWorkPool`] on the current thread.
    #[inline]
    pub fn create_pool(&self) -> NativeWorkPool {
        NativeWorkPool {
            store: Default::default(),
            template: self.clone(),
        }
    }

    /// Creates a new [`NativeWork`].
    ///
    /// Answers a `Result` because the guest's allocator answers a null
    /// pointer where it has nothing to lend, and a null that is stored
    /// rather than read here reaches the host as an ordinary pointer and
    /// faults inside `dealloc`. The sibling engines answer a
    /// `Result` here for the same reason.
    ///
    /// The layout is read only after the pointer is known to be real. A
    /// refusing allocator writes nothing into it, so reading it first would
    /// be reading what is never written.
    pub fn instantiate(&self) -> Result<NativeWork> {
        let vtable = self.inner.vtable;

        // Allocate
        let mut layout = mem::MaybeUninit::uninit();
        let ptr = (vtable.alloc)(&mut layout);
        if ptr.is_null() {
            bail!(OutOfMemory, "the guest allocator lent no work state")
        }

        // SAFETY: the allocator wrote the layout on the path that answers a
        // pointer that is not null, and the null path returned above.
        let layout = unsafe { layout.assume_init() };

        // Complete
        Ok(NativeWork {
            ptr,
            state: GuestPoll::Ready,
            layout,
            vtable,
            module: self.inner.module.clone(),
            reserved: self.reserved.clone(),
        })
    }
}

#[derive(Default)]
struct NativeWorkStore {
    works: Vec<NativeWork>,
}

/// A thread-local native work pool.
pub struct NativeWorkPool {
    store: Rc<UnsafeCell<NativeWorkStore>>,
    template: NativeWorkTemplate,
}

impl NativeWorkPool {
    /// Creates a new thread-local [`NativeWorkInstance`].
    ///
    /// Answers a `Result` because a pool that has nothing queued reaches the
    /// guest's allocator, and that allocator has a refusal to answer.
    pub fn instantiate(&mut self) -> Result<NativeWorkInstance> {
        // SAFETY: The store is thread-local.
        let store = unsafe { self.store.as_mut_unchecked() };
        let work = match store.works.pop() {
            // Dequeue
            Some(work) => work,
            // Generate
            None => self.template.instantiate()?,
        };

        // Complete
        Ok(NativeWorkInstance {
            work: mem::MaybeUninit::new(work),
            store: self.store.clone(),
        })
    }
}

/// A native work instance.
pub struct NativeWork {
    ptr: *mut c_void,
    state: GuestPoll,
    layout: GuestFutureLayout,
    vtable: NativeWorkVTable,
    /// The loaded object this work's guest runs in, kept standing until it
    /// is dropped.
    #[expect(
        dead_code,
        reason = "the field is held for its `Drop` and no code reads it"
    )]
    module: NativeWorkModule,
    /// What this work's guest runs against, kept standing until it is dropped.
    ///
    /// A work outlives the template that lent it whenever a caller drops the
    /// template first, so the reservation is carried here as well as there.
    #[expect(
        dead_code,
        reason = "the field is held for its `Drop` and no code reads it"
    )]
    reserved: Option<Reserved>,
}

impl NativeWork {
    #[inline]
    fn abort(&mut self) {
        if matches!(self.state, GuestPoll::Pending) {
            (self.vtable.drop)(self.ptr);
            self.state = GuestPoll::Pending
        }
    }

    /// Loads an image entry and retains its library owner.
    ///
    /// # Safety
    /// `T` must match the emitted symbol's ABI.
    pub unsafe fn image_symbol<T: Copy>(
        &self,
        name: &[u8],
    ) -> Result<(T, NativeWorkModule)> {
        let symbol = unsafe { self.module.lib.get::<T>(name) }
            .map_err(|error| error!(InvalidData, "image entry: {error}"))?;
        Ok((*symbol, self.module.clone()))
    }
}

impl GuestWorkHandle for NativeWork {
    #[inline]
    fn layout(&self) -> &GuestFutureLayout {
        &self.layout
    }

    #[inline]
    fn params(&mut self) -> *mut c_void {
        unsafe { self.layout.params_unchecked(self.ptr) }
    }

    #[inline]
    fn ret(&self) -> *const c_void {
        unsafe { self.layout.ret_unchecked(self.ptr) }
    }

    #[inline]
    fn start(&mut self) -> GuestPoll {
        self.state = (self.vtable.start)(self.ptr);
        self.state
    }

    #[inline]
    fn poll(&mut self) -> GuestPoll {
        // Do nothing if the work is complete.
        if matches!(self.state, GuestPoll::Ready) {
            return GuestPoll::Ready;
        }

        let f = || (self.vtable.poll)(self.ptr);
        self.state = match crate::panic::try_catch_unwind(f) {
            Some(poll) => poll,
            None => GuestPoll::Trap,
        };
        self.state
    }

    #[inline]
    fn manifest_ptr(&mut self) -> *const u8 {
        match self.vtable.manifest_ptr {
            Some(f) => f(),
            None => ptr::null(),
        }
    }

    #[inline]
    fn manifest_len(&mut self) -> usize {
        match self.vtable.manifest_len {
            Some(f) => f(),
            None => 0,
        }
    }
}

impl Drop for NativeWork {
    #[inline]
    fn drop(&mut self) {
        // Abort
        self.abort();

        // Dealloc
        (self.vtable.dealloc)(self.ptr)
    }
}

/// A thread-local native work instance.
#[pin_project(PinnedDrop)]
pub struct NativeWorkInstance {
    work: mem::MaybeUninit<NativeWork>,
    store: Rc<UnsafeCell<NativeWorkStore>>,
}

impl GuestWorkHandle for NativeWorkInstance {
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
        // Do nothing if the work is complete.
        let work = unsafe { self.work.assume_init_mut() };
        work.poll()
    }

    #[inline]
    fn manifest_ptr(&mut self) -> *const u8 {
        // Do nothing if the work is complete.
        let work = unsafe { self.work.assume_init_mut() };
        work.manifest_ptr()
    }
}

#[pinned_drop]
impl PinnedDrop for NativeWorkInstance {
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
