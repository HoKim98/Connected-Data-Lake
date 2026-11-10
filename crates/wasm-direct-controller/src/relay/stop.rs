cfg_select! {
    windows => {
        mod windows;
        pub(super) use windows::Stop;
    }
    _ => {
        mod portable;
        pub(super) use portable::Stop;
    }
}
