//! The state of one mount a controller reports.

use serde::{Deserialize, Serialize};

// 교시: "모든 마운트 버튼은 현재 로컬 컨트롤러에 대한 마운트여야 한다."
// "모든 wasm-direct-fs 는 콘솔에서든 탐색기에서든 명령어로든 언마운트가능한
// 상태로 하라."
/// The state of one mount a controller reports: mounted at its target on the
/// machine of the controller, or unmounted from that target.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct MountState(State);

impl MountState {
    /// The "mounted" state: the resource stands at the target of the mount.
    pub const MOUNTED: Self = Self(State::Mounted);
    /// The "unmounted" state: the controller took the resource off the
    /// target of the mount.
    pub const UNMOUNTED: Self = Self(State::Unmounted);
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum State {
    Mounted,
    Unmounted,
}

#[cfg(test)]
mod cases {
    use wasm_direct_core::{
        RuntimeBuilder,
        default::TryDefault,
        serde::{BytesDeserialize, BytesSerialize},
    };

    use super::MountState;

    #[test]
    fn states_of_mounts() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            for (state, form) in [
                (MountState::MOUNTED, &br#""mounted""#[..]),
                (MountState::UNMOUNTED, br#""unmounted""#),
            ] {
                assert_eq!(state.to_json_bytes().await.unwrap(), form);
                let read: MountState = form.parse_json_bytes().await.unwrap();
                assert_eq!(read, state);
            }
            assert_ne!(MountState::MOUNTED, MountState::UNMOUNTED);
            for form in [
                &br#""Mounted""#[..],
                br#""mounting""#,
                br#""""#,
                b"0",
                b"true",
                b"null",
                br#"{"state":"mounted"}"#,
            ] {
                let state = form.parse_json_bytes::<MountState>().await;
                assert!(state.is_err());
            }
        });
    }
}
