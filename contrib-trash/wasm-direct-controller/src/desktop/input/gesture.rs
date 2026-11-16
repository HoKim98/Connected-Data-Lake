//! Native gestures use wasm-direct-x11's eDMA connection.
use crate::Settings;
use wasm_direct_core::result::Result;

// 교시: "xcb 같은 소리하네"
// 교시: "wasm-direct-x11 는 장식이냐?"
pub struct Gesture(wasm_direct_x11::observe::Gesture);
impl Gesture {
    pub async fn new(settings: &Settings) -> Result<Self> {
        let display = super::display(settings).await?;
        Ok(Self(
            wasm_direct_x11::observe::Gesture::open(&display).await?,
        ))
    }

    pub async fn update(&mut self) -> Result<()> {
        self.0.update().await
    }

    pub async fn take(&mut self) -> Result<Option<u64>> {
        self.0.take().await
    }

    pub async fn current(&mut self, revision: u64) -> Result<bool> {
        self.0.current(revision).await
    }

    pub async fn close(self) {
        self.0.close().await;
    }
}
