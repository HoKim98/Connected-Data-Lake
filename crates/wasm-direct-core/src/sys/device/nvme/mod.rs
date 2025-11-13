pub mod controller;
pub mod cqueue;
pub mod squeue;

cfg_select! {
    unix => {
        mod device;
        mod ring;
        pub use self::device::{NvmeDevice, NvmeNamespace, NvmeQueue};
    },
    _ => {},
}
