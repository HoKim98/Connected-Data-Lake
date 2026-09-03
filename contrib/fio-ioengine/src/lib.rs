//! The core of the module is identical to the ones included with fio,
//! read those. You cannot use `register_ioengine()` and `unregister_ioengine()`
//! for external modules, they should be gotten through `dlsym()`

#![feature(const_convert)]
#![feature(const_default)]
#![feature(const_destruct)]
#![feature(const_trait_impl)]
#![feature(sync_unsafe_cell)]
#![feature(thread_local)]
#![no_std]

extern crate alloc;

use alloc::boxed::Box;
use core::{
    cell::SyncUnsafeCell,
    ffi::CStr,
    marker::{Destruct, PhantomData},
    ptr, slice,
    sync::atomic,
};

pub use fio_sys::*;

/// A wrapped IO error code.
pub type Error = i32;

/// The engine ABI revision `fio` refuses an engine for disagreeing with.
///
/// `fio` publishes it as an unsigned number and reads it back from an engine
/// in a signed field, so the two widths meet here and the narrowing answers.
/// A revision that did not fit would otherwise be handed to `fio` as some
/// other revision, and the engine it loaded would be one built against
/// headers it never saw.
const IOENGINE_ABI_VERSION: Error = match Error::try_from(FIO_IOOPS_VERSION) {
    Ok(version) => version,
    Err(_) => {
        panic!("the engine ABI revision outgrew the field `fio` reads it in")
    }
};

#[inline]
const fn from_os_error<E>(ret: Error) -> Result<(), E>
where
    E: [const] From<Error> + [const] Destruct,
{
    match ret {
        0 => Ok(()),
        _ => Err(ret.into()),
    }
}

#[inline]
const fn into_os_error<E>(result: Result<(), E>) -> Error
where
    E: [const] Into<Error> + [const] Destruct,
{
    match result {
        Ok(()) => 0,
        Err(error) => -error.into(),
    }
}

#[inline]
const fn into_os_error_with_val<T, E>(result: Result<T, E>) -> Error
where
    T: [const] Into<Error> + [const] Destruct,
    E: [const] Into<Error> + [const] Destruct,
{
    match result {
        Ok(value) => value.into(),
        Err(error) => -error.into(),
    }
}

/// A generic fio IO engine options.
#[allow(unused_variables)]
pub trait IoEngineOptions: 'static {
    /// Command-line arguments.
    const OPTIONS: &'static [fio_option];
}

/// A generic fio IO engine.
#[allow(clippy::missing_safety_doc)]
#[allow(unused_variables)]
pub trait IoEngine: Sync + 'static {
    /// Target flags
    const FLAGS: fio_ioengine_flags::Type;

    /// Target name
    const NAME: &'static CStr;

    /// Target error
    type Error: From<Error> + Into<Error>;

    /// Target instance
    type Instance: IoEngineInstance<Error = Self::Error>;

    /// Target options
    type Options: IoEngineOptions;

    /// The setup function is called once per process, and should set up any
    /// structures that this io engine requires to keep track of io. Not
    /// required.
    fn new(td: &mut thread_data) -> Result<Self, Self::Error>
    where
        Self: Sized;

    /// The init function is called once per thread/process, and should set up
    /// any structures that this io engine requires to keep track of io. Not
    /// required.
    fn init(&self, td: &mut thread_data) -> Result<Self::Instance, Self::Error>
    where
        Self::Instance: Sized;
}

/// A generic fio IO engine instance.
#[allow(clippy::missing_safety_doc)]
#[allow(unused_variables)]
pub trait IoEngineInstance: 'static {
    /// Target error
    type Error: From<Error> + Into<Error>;

    /// The [`IoEngine::prep`] function is called for each io_u prior to being
    /// submitted with [`IoEngine::queue`]. This hook allows the io engine to
    /// perform any preparatory actions on the io_u, before being submitted.
    /// Not required.
    #[inline]
    fn prep(
        &mut self,
        td: &mut thread_data,
        io_u: &mut io_u,
    ) -> Result<(), Self::Error> {
        Ok(())
    }

    /// The [`IoEngine::queue`] hook is responsible for initiating io on the
    /// io_u being passed in. If the io engine is a synchronous one, io may
    /// complete before [`IoEngine::queue`] returns. Required.
    ///
    /// The io engine must transfer in the direction noted by `io_u->ddir`
    /// to the buffer pointed to by `io_u->xfer_buf` for as many bytes as
    /// `io_u->xfer_buflen`. Residual data count may be set in `io_u->resid`
    /// for a short read/write.
    fn queue(
        &mut self,
        td: &mut thread_data,
        io_u: &mut io_u,
    ) -> fio_q_status::Type;

    /// The [`IoEngine::get_events`] hook is used to reap completion events from
    /// an async io engine. It returns the number of completed events since
    /// the last call, which may then be retrieved by calling the
    /// [`IoEngine::event`] hook with the event numbers. Required.
    fn get_events(
        &mut self,
        td: &mut thread_data,
        min: u32,
        max: u32,
        t: Option<&timespec>,
    ) -> Result<i32, Self::Error>;

    /// The [`IoEngine::event`] hook is called to match an event number with an
    /// io_u. After the core has called [`IoEngine::get_events`] and it has
    /// returned eg 3, the [`IoEngine::event`] hook must return the 3 events
    /// that have completed for subsequent calls to [`IoEngine::event`] with
    /// [0-2]. Required.
    fn event(&mut self, td: &mut thread_data, event: i32) -> *mut io_u;

    /// Hook for opening the given file. Unless the engine has special
    /// needs, it usually just provides [`generic_open_file`] as the handler.
    #[inline]
    fn open_file(
        &mut self,
        td: &mut thread_data,
        f: &mut fio_file,
    ) -> Result<(), Self::Error> {
        from_os_error(unsafe { generic_open_file(td, f) })
    }

    /// Hook for closing a file. See [`IoEngine::open_file`].
    #[inline]
    fn close_file(
        &mut self,
        td: &mut thread_data,
        f: &mut fio_file,
    ) -> Result<(), Self::Error> {
        from_os_error(unsafe { generic_close_file(td, f) })
    }

    /// Hook for invalidating a file. See [`IoEngine::open_file`].
    #[inline]
    fn invalidate(
        &mut self,
        td: &mut thread_data,
        f: &mut fio_file,
    ) -> Result<(), Self::Error> {
        from_os_error(unsafe { file_invalidate_cache(td, f) })
    }

    /// Hook for allocating a I/O memory space. Returns `true` if the allocation
    /// has been succeeded.
    #[inline]
    fn iomem_alloc(
        &mut self,
        td: &mut thread_data,
        size: usize,
    ) -> Result<bool, Self::Error> {
        Ok(false)
    }

    /// Hook for deallocating a I/O memory space.
    #[inline]
    fn iomem_free(&mut self, td: &mut thread_data) {}

    /// Hook for getting the zoned model of a zoned block device for
    /// zonemode=zbd. The zoned model can be one of (see `zbd_types.h`):
    /// - [`zbd_zoned_model::ZBD_NONE`]: regular block device (zone emulation
    ///   will be used)
    /// - [`zbd_zoned_model::ZBD_HOST_AWARE`]: host aware zoned block device
    /// - [`zbd_zoned_model::ZBD_HOST_MANAGED`]: host managed zoned block device
    #[inline]
    fn get_zoned_model(
        &mut self,
        td: &mut thread_data,
        f: &mut fio_file,
        model: &mut zbd_zoned_model::Type,
    ) -> Result<(), Self::Error> {
        *model = zbd_zoned_model::ZBD_NONE;
        Ok(())
    }

    /// Hook called for getting zone information of a
    /// [`zbd_zoned_model::ZBD_HOST_AWARE`] or
    /// [`zbd_zoned_model::ZBD_HOST_MANAGED`] zoned block device. Up to
    /// `nr_zones` zone information structures can be reported using the
    /// array zones for zones starting from `offset`. The number of zones
    /// reported must be returned or a negative error code in case of error.
    fn report_zones(
        &mut self,
        td: &mut thread_data,
        f: &mut fio_file,
        offset: u64,
        zones: &mut [zbd_zone],
    ) -> Result<u16, Self::Error> {
        Ok(0)
    }

    /// Hook called for resetting the write pointer position of zones of a
    /// [`zbd_zoned_model::ZBD_HOST_AWARE`] or
    /// [`zbd_zoned_model::ZBD_HOST_MANAGED`] zoned block device. The write
    /// pointer position of all zones in the range `offset..offset` +
    /// `length` must be reset.
    fn reset_wp(
        &mut self,
        td: &mut thread_data,
        f: &mut fio_file,
        offset: u64,
        length: u64,
    ) -> Result<(), Self::Error> {
        Ok(())
    }

    /// Hook called for getting the maximum number of open zones for a
    /// [`zbd_zoned_model::ZBD_HOST_MANAGED`] zoned block device.
    /// A `max_open_zones` value set to zero means no limit.
    fn get_max_open_zones(
        &mut self,
        td: &mut thread_data,
        f: &mut fio_file,
    ) -> Result<u32, Self::Error> {
        Ok(0)
    }
}

/// Auto-derived trait of [`IoEngine`].
#[allow(clippy::missing_safety_doc)]
pub trait IoEngineExt: IoEngine + Sized {
    /// A target [`ioengine_ops`] to be exported.
    const IOENGINE: ioengine_ops = {
        struct AssertOptionSize<T>(PhantomData<T>);

        impl<T> AssertOptionSize<T> {
            /// How wide the option block is, at the width `fio` reads it.
            ///
            /// The narrowing answers rather than truncating, and the answer
            /// is the assertion: an option block too wide for the field
            /// `fio` carries its size in stops the build here, where a
            /// truncation would instead have `fio` read one option block as
            /// a shorter one and fill past its end.
            const SIZE: i32 = match i32::try_from(size_of::<T>()) {
                Ok(size) => size,
                Err(_) => panic!("too large option struct size"),
            };
        }

        #[repr(transparent)]
        struct ThreadSafePtr(*mut ());

        unsafe impl Send for ThreadSafePtr {}
        unsafe impl Sync for ThreadSafePtr {}

        static GLOBAL_ENGINE: SyncUnsafeCell<ThreadSafePtr> =
            SyncUnsafeCell::new(ThreadSafePtr(ptr::null_mut()));

        static NUM_LOCAL_RUNTIMES: atomic::AtomicUsize =
            atomic::AtomicUsize::new(0);

        #[thread_local]
        static mut LOCAL_ENGINE: *mut () = ptr::null_mut();

        unsafe extern "C" fn setup<T: IoEngine>(td: *mut thread_data) -> i32 {
            unsafe {
                let td = td.as_mut_unchecked();
                match { T::new(td) } {
                    Ok(engine) => {
                        // register
                        let ptr = Box::leak(Box::new(engine));
                        *GLOBAL_ENGINE.get() =
                            ThreadSafePtr(ptr::from_mut(ptr).cast::<()>());
                        0
                    }
                    Err(error) => -error.into(),
                }
            }
        }

        unsafe extern "C" fn init<T: IoEngine>(td: *mut thread_data) -> i32 {
            unsafe {
                let this =
                    (*GLOBAL_ENGINE.get()).0.cast::<T>().as_mut_unchecked();
                let td = td.as_mut_unchecked();
                match { this.init(td) } {
                    Ok(engine) => {
                        // regard as initialized
                        NUM_LOCAL_RUNTIMES
                            .fetch_add(1, atomic::Ordering::SeqCst);

                        // register
                        let ptr = Box::leak(Box::new(engine));
                        LOCAL_ENGINE = ptr::from_mut(ptr).cast::<()>();
                        0
                    }
                    Err(error) => -error.into(),
                }
            }
        }

        unsafe extern "C" fn prep<T: IoEngineInstance>(
            td: *mut thread_data,
            io_u: *mut io_u,
        ) -> i32 {
            into_os_error(unsafe {
                let this = LOCAL_ENGINE.cast::<T>().as_mut_unchecked();
                let td = td.as_mut_unchecked();
                let io_u = io_u.as_mut_unchecked();
                T::prep(this, td, io_u)
            })
        }

        unsafe extern "C" fn queue<T: IoEngineInstance>(
            td: *mut thread_data,
            io_u: *mut io_u,
        ) -> fio_q_status::Type {
            unsafe {
                let this = LOCAL_ENGINE.cast::<T>().as_mut_unchecked();
                let td = td.as_mut_unchecked();
                let io_u = io_u.as_mut_unchecked();
                T::queue(this, td, io_u)
            }
        }

        unsafe extern "C" fn get_events<T: IoEngineInstance>(
            td: *mut thread_data,
            min: u32,
            max: u32,
            t: *const timespec,
        ) -> i32 {
            into_os_error_with_val(unsafe {
                let this = LOCAL_ENGINE.cast::<T>().as_mut_unchecked();
                let td = td.as_mut_unchecked();
                let t = t.as_ref();
                T::get_events(this, td, min, max, t)
            })
        }

        unsafe extern "C" fn event<T: IoEngineInstance>(
            td: *mut thread_data,
            event: i32,
        ) -> *mut io_u {
            unsafe {
                let this = LOCAL_ENGINE.cast::<T>().as_mut_unchecked();
                let td = td.as_mut_unchecked();
                T::event(this, td, event)
            }
        }

        unsafe extern "C" fn cleanup<T: IoEngine>(_: *mut thread_data) {
            unsafe {
                if !LOCAL_ENGINE.is_null() {
                    // cleanup the local engine
                    // Reclaiming the box *is* the cleanup: `drop` says so,
                    // where `let _ =` said only that something was thrown
                    // away.
                    drop(Box::from_raw(LOCAL_ENGINE.cast::<T::Instance>()));
                    LOCAL_ENGINE = ptr::null_mut();

                    // also cleanup the global engine
                    if NUM_LOCAL_RUNTIMES.fetch_sub(1, atomic::Ordering::SeqCst)
                        == 1
                    {
                        drop(Box::from_raw(
                            (*GLOBAL_ENGINE.get()).0.cast::<T>(),
                        ));
                        *GLOBAL_ENGINE.get() = ThreadSafePtr(ptr::null_mut());
                    }
                }
            }
        }

        unsafe extern "C" fn open_file<T: IoEngineInstance>(
            td: *mut thread_data,
            f: *mut fio_file,
        ) -> i32 {
            into_os_error(unsafe {
                let this = LOCAL_ENGINE.cast::<T>().as_mut_unchecked();
                let td = td.as_mut_unchecked();
                let f = f.as_mut_unchecked();
                T::open_file(this, td, f)
            })
        }

        unsafe extern "C" fn close_file<T: IoEngineInstance>(
            td: *mut thread_data,
            f: *mut fio_file,
        ) -> i32 {
            into_os_error(unsafe {
                let this = LOCAL_ENGINE.cast::<T>().as_mut_unchecked();
                let td = td.as_mut_unchecked();
                let f = f.as_mut_unchecked();
                T::close_file(this, td, f)
            })
        }

        unsafe extern "C" fn invalidate<T: IoEngineInstance>(
            td: *mut thread_data,
            f: *mut fio_file,
        ) -> i32 {
            into_os_error(unsafe {
                let this = LOCAL_ENGINE.cast::<T>().as_mut_unchecked();
                let td = td.as_mut_unchecked();
                let f = f.as_mut_unchecked();
                T::invalidate(this, td, f)
            })
        }

        unsafe extern "C" fn iomem_alloc<T: IoEngineInstance>(
            td: *mut thread_data,
            size: usize,
        ) -> i32 {
            into_os_error_with_val(unsafe {
                let this = LOCAL_ENGINE.cast::<T>().as_mut_unchecked();
                let td = td.as_mut_unchecked();
                T::iomem_alloc(this, td, size)
            })
        }

        unsafe extern "C" fn iomem_free<T: IoEngineInstance>(
            td: *mut thread_data,
        ) {
            unsafe {
                let this = LOCAL_ENGINE.cast::<T>().as_mut_unchecked();
                let td = td.as_mut_unchecked();
                T::iomem_free(this, td)
            }
        }

        unsafe extern "C" fn get_zoned_model<T: IoEngineInstance>(
            td: *mut thread_data,
            f: *mut fio_file,
            model: *mut zbd_zoned_model::Type,
        ) -> i32 {
            into_os_error(unsafe {
                let this = LOCAL_ENGINE.cast::<T>().as_mut_unchecked();
                let td = td.as_mut_unchecked();
                let f = f.as_mut_unchecked();
                let model = model.as_mut_unchecked();
                T::get_zoned_model(this, td, f, model)
            })
        }

        unsafe extern "C" fn report_zones<T: IoEngineInstance>(
            td: *mut thread_data,
            f: *mut fio_file,
            offset: u64,
            zones: *mut zbd_zone,
            nr_zones: u32,
        ) -> i32 {
            into_os_error_with_val(unsafe {
                const _: () = assert!(size_of::<u32>() <= size_of::<usize>());
                let zones = slice::from_raw_parts_mut(zones, nr_zones as usize);

                let this = LOCAL_ENGINE.cast::<T>().as_mut_unchecked();
                let td = td.as_mut_unchecked();
                let f = f.as_mut_unchecked();
                T::report_zones(this, td, f, offset, zones)
            })
        }

        unsafe extern "C" fn reset_wp<T: IoEngineInstance>(
            td: *mut thread_data,
            f: *mut fio_file,
            offset: u64,
            length: u64,
        ) -> i32 {
            into_os_error(unsafe {
                let this = LOCAL_ENGINE.cast::<T>().as_mut_unchecked();
                let td = td.as_mut_unchecked();
                let f = f.as_mut_unchecked();
                T::reset_wp(this, td, f, offset, length)
            })
        }

        unsafe extern "C" fn get_max_open_zones<T: IoEngineInstance>(
            td: *mut thread_data,
            f: *mut fio_file,
            max_open_zones: *mut u32,
        ) -> i32 {
            unsafe {
                let this = LOCAL_ENGINE.cast::<T>().as_mut_unchecked();
                let td = td.as_mut_unchecked();
                let f = f.as_mut_unchecked();
                match T::get_max_open_zones(this, td, f) {
                    Ok(value) => {
                        *max_open_zones = value;
                        0
                    }
                    Err(error) => -error.into(),
                }
            }
        }

        ioengine_ops {
            list: Default::default(),
            name: Self::NAME.as_ptr(),
            version: IOENGINE_ABI_VERSION,
            flags: match i32::try_from(Self::FLAGS) {
                Ok(flags) => flags,
                Err(_) => panic!(
                    "an engine names flags past the field `fio` reads them in"
                ),
            },
            dlhandle: ptr::null_mut(),
            setup: Some(setup::<Self>),
            init: Some(init::<Self>),
            post_init: None,
            prep: Some(prep::<Self::Instance>),
            queue: Some(queue::<Self::Instance>),
            commit: None,
            getevents: Some(get_events::<Self::Instance>),
            event: Some(event::<Self::Instance>),
            errdetails: None,
            cleanup: Some(cleanup::<Self>),
            open_file: Some(open_file::<Self::Instance>),
            close_file: Some(close_file::<Self::Instance>),
            invalidate: Some(invalidate::<Self::Instance>),
            unlink_file: None,
            get_file_size: None,
            prepopulate_file: None,
            terminate: None,
            iomem_alloc: Some(iomem_alloc::<Self::Instance>),
            iomem_free: Some(iomem_free::<Self::Instance>),
            io_u_init: None,
            io_u_free: None,
            get_zoned_model: Some(get_zoned_model::<Self::Instance>),
            report_zones: Some(report_zones::<Self::Instance>),
            reset_wp: Some(reset_wp::<Self::Instance>),
            move_zone_wp: None,
            get_max_open_zones: Some(get_max_open_zones::<Self::Instance>),
            get_max_active_zones: None,
            finish_zone: None,
            fdp_fetch_ruhs: None,
            option_struct_size: AssertOptionSize::<Self::Options>::SIZE,
            options: <Self::Options as IoEngineOptions>::OPTIONS
                .as_ptr()
                .cast_mut(),
        }
    };

    /// Returns the initialized options.
    ///
    /// # Safety
    ///
    /// The `td` must be driven from the current engine.
    #[inline]
    unsafe fn options(td: &thread_data) -> &Self::Options {
        unsafe { td.eo.cast::<Self::Options>().as_ref_unchecked() }
    }
}

impl<T: IoEngine> IoEngineExt for T {}
