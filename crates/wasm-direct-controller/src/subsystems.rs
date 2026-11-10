//! Only explicitly selected, compiled subsystems enter the resident runtime.
mod consts;

use alloc::vec::Vec;
use clap::ValueEnum;
use serde::{Deserialize, Serialize};

// 교시: "각 서브시스템은 반드시 cfg feature 로 gated 되어야 한다."
#[derive(
    Copy, Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ValueEnum,
)]
#[serde(rename_all = "kebab-case")]
pub enum Subsystem {
    #[cfg(feature = "accounts")]
    Accounts,
    #[cfg(feature = "lifecycle")]
    Lifecycle,
    #[cfg(feature = "inventory")]
    Inventory,
    #[cfg(feature = "filesystem")]
    Filesystem,
    #[cfg(feature = "desktop")]
    Desktop,
    #[cfg(feature = "vpn")]
    Vpn,
    #[cfg(all(any(target_os = "linux", windows), feature = "routing"))]
    Routing,
    // 교시: "각 서브시스템은 반드시 cfg feature 로 gated 되어야 한다."
    #[cfg(feature = "relay")]
    Relay,
    #[cfg(feature = "modec")]
    Modec,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(transparent)]
pub struct Subsystems {
    selected: Vec<Subsystem>,
}

macro_rules! selected {
    ($name:ident, $feature:literal, $variant:ident) => {
        pub fn $name(&self) -> bool {
            #[cfg(feature = $feature)]
            {
                self.selected.contains(&Subsystem::$variant)
            }
            #[cfg(not(feature = $feature))]
            {
                false
            }
        }
    };
}

impl Subsystems {
    selected!(accounts, "accounts", Accounts);

    selected!(lifecycle, "lifecycle", Lifecycle);

    selected!(inventory, "inventory", Inventory);

    selected!(filesystem, "filesystem", Filesystem);

    selected!(desktop, "desktop", Desktop);

    selected!(vpn, "vpn", Vpn);

    selected!(relay, "relay", Relay);

    selected!(modec, "modec", Modec);

    pub fn routing(&self) -> bool {
        #[cfg(all(any(target_os = "linux", windows), feature = "routing"))]
        {
            self.selected.contains(&Subsystem::Routing)
        }
        #[cfg(not(all(
            any(target_os = "linux", windows),
            feature = "routing"
        )))]
        {
            false
        }
    }

    pub fn new(selected: Vec<Subsystem>) -> Self {
        Self { selected }
    }

    pub fn is_empty(&self) -> bool {
        self.selected.is_empty()
    }

    // 교시: "명시적으로 특정 서브시스템만 활성화하는 방식"
    pub fn capabilities(&self) -> Vec<&'static str> {
        [
            (self.accounts(), consts::ACCOUNTS),
            (self.lifecycle(), consts::LIFECYCLE),
            (self.inventory(), consts::INVENTORY),
            (self.filesystem(), consts::FILESYSTEM),
            (self.desktop(), consts::DESKTOP),
            (self.vpn(), consts::VPN),
            (self.routing(), consts::ROUTING),
            (self.relay(), consts::RELAY),
            (self.modec(), consts::MODEC),
        ]
        .into_iter()
        .filter(|(selected, _)| *selected)
        .flat_map(|(_, capabilities)| capabilities.iter().copied())
        .collect()
    }
}
