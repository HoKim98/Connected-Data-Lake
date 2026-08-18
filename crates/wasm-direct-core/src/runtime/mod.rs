pub mod abi;
mod types;
mod waker;
mod work_handle;
mod work_id;

pub use self::{
    types::{
        GenericType, KnownType, KnownTypeTuple, PointerWidth, PrimitiveType,
    },
    waker::{current_waker, is_local_waker},
    work_handle::WorkHandle,
    work_id::{RawWorkId, WorkId},
};

cfg_select! {
    all(feature = "alloc", feature = "runtime") => {
        mod func;
        mod linker;

        pub use self::{
            func::{Func, Type},
            linker::{GenericLinker, Linker},
        };
        pub(crate) use self::linker::link;
    },
    _ => {},
}

cfg_select! {
    feature = "runtime" => {
        #[cfg(feature = "alloc")]
        mod gc_queue;
        mod register;
        mod local_runtime;
        mod utils;
        mod work;
        mod work_module;
        mod work_queue;
        #[cfg(feature = "alloc")]
        mod work_tree;

        pub use self::{
            local_runtime::{
                ChildLease, ChildLeaseError, LocalRuntime, LocalRuntimeGuard,
                assert_running, is_running, lease_child, spawn_local,
                spawn_local_module, spawn_local_work,
            },
            work_module::WorkModule,
        };
    },
    _ => {},
}
