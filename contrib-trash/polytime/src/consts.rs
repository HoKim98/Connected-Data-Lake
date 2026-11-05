//! The constants this crate owns.
//!
//! A facade holds the values that describe its own lanes. Every number a
//! component is held to belongs to the crate that defines the component: a
//! register count is [`::polytime_core::machine::Emitter::REGISTERS`], the
//! machine a placement answers by default is
//! [`::polytime_core::consts::DEFAULT_MACHINE`], and a tuning figure is the
//! `consts.rs` of the backend or the machine it tunes.

/// The machines whose instruction sets the stepping lane stands in for.
///
/// A stepped record runs portable PolyASM, so a record asking for one of
/// these instruction sets runs on the host lane as readily as on its target,
/// and the lane's placement keeps it here. A record asking for a device class
/// (an NPU, a CXL device, a DPU, the host lane of a device) meets that class
/// through the lane that holds it.
#[cfg(feature = "runtime-portable")]
pub(crate) const STEPPED_OFFERS: [::polytime_core::capability::Capabilities;
    8] = [
    ::polytime_core::capability::Capabilities::BPF,
    ::polytime_core::capability::Capabilities::DPU,
    ::polytime_core::capability::Capabilities::GPU,
    ::polytime_core::capability::Capabilities::NATIVE,
    ::polytime_core::capability::Capabilities::POLYASM64,
    ::polytime_core::capability::Capabilities::VERILOG,
    ::polytime_core::capability::Capabilities::WASM32,
    ::polytime_core::capability::Capabilities::WASM64,
];
