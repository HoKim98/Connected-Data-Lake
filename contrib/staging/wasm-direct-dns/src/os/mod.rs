//! The os mod: the external items of the operating system that `Resolver`
//! must use, each defined for its platform alone with its ground.

cfg_select! {
    windows => {
        pub(crate) mod windows;
    }
    _ => {}
}
