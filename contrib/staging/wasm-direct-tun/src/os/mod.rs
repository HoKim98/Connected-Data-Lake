//! The os mod: the external items of the operating system that `Tun` must
//! use, each defined for its platform alone with its ground.

cfg_select! {
    target_os = "linux" => {
        pub(crate) mod linux;
    }
    target_os = "macos" => {
        pub(crate) mod macos;
    }
    target_os = "windows" => {
        pub(crate) mod windows;
    }
}
