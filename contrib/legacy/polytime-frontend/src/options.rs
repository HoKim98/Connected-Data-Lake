/// Controls protocol-neutral source metadata emitted for a function.
///
/// Target architecture, device assignment, and telemetry ingestion are
/// deliberately selected after source lowering. Enabling debug information
/// therefore adds only recoverable source bytes and code locations.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CompileOptions {
    debug_info: bool,
}

impl CompileOptions {
    /// Creates debug options that preserve the original source bytes.
    #[inline]
    pub const fn debug() -> Self {
        Self { debug_info: true }
    }

    /// Returns whether original source bytes are preserved.
    #[inline]
    pub const fn includes_debug_info(self) -> bool {
        self.debug_info
    }

    /// Creates release options that omit the original source bytes.
    #[inline]
    pub const fn release() -> Self {
        Self { debug_info: false }
    }

    /// Sets whether original source bytes are preserved.
    #[inline]
    pub const fn with_debug_info(mut self, enabled: bool) -> Self {
        self.debug_info = enabled;
        self
    }
}

impl Default for CompileOptions {
    #[inline]
    fn default() -> Self {
        Self {
            debug_info: cfg!(debug_assertions),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::options::CompileOptions;

    #[test]
    fn explicit_profiles_control_source_preservation() {
        assert!(CompileOptions::debug().includes_debug_info());
        assert!(!CompileOptions::release().includes_debug_info());
        assert!(
            CompileOptions::release()
                .with_debug_info(true)
                .includes_debug_info()
        );
    }
}
