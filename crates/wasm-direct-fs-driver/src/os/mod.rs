//! The os mod: the external items of the operating system that `Fuse` and
//! `WinFsp` must use, each defined for its platform alone with its ground.

cfg_select! {
    target_os = "linux" => {
        pub(crate) mod linux;
    }
    target_os = "macos" => {
        pub(crate) mod macos;
    }
    windows => {
        pub(crate) mod windows;
    }
}
