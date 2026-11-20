//! The os mod: the external items of the operating system that the
//! installer must use, each defined for its platform alone with its ground.

cfg_select! {
    windows => {
        mod consts;
        pub(crate) mod windows;
    }
    _ => {}
}
