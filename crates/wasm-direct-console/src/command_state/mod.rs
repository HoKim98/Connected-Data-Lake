//! The state of one command the console relays to a controller.

use serde::{Deserialize, Serialize};

// 교시: "콘솔은 리소스 취합과 컨트롤러 중계, 그리고 관련된 필수 시설과 UI/UX
// 외엔 아무 기능도 없어야 한다."
/// The state of one command the console relays to a controller: queued in
/// the console, running in the controller, then succeeded or failed with the
/// outcome of the controller.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CommandState(State);

impl CommandState {
    /// The "failed" state: the controller ended the command with an error.
    pub const FAILED: Self = Self(State::Failed);
    /// The "queued" state: the console holds the command for the controller.
    pub const QUEUED: Self = Self(State::Queued);
    /// The "running" state: the controller took the command.
    pub const RUNNING: Self = Self(State::Running);
    /// The "succeeded" state: the controller ended the command with its
    /// result.
    pub const SUCCEEDED: Self = Self(State::Succeeded);

    /// Answers whether the controller ended the command.
    pub const fn is_terminal(&self) -> bool {
        matches!(self.0, State::Failed | State::Succeeded)
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum State {
    Failed,
    Queued,
    Running,
    Succeeded,
}

#[cfg(test)]
mod cases {
    use wasm_direct_core::{
        RuntimeBuilder,
        default::TryDefault,
        serde::{BytesDeserialize, BytesSerialize},
    };

    use super::CommandState;

    #[test]
    fn states_of_commands() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            for (state, form, terminal) in [
                (CommandState::FAILED, &br#""failed""#[..], true),
                (CommandState::QUEUED, br#""queued""#, false),
                (CommandState::RUNNING, br#""running""#, false),
                (CommandState::SUCCEEDED, br#""succeeded""#, true),
            ] {
                assert_eq!(state.to_json_bytes().await.unwrap(), form);
                let read: CommandState = form.parse_json_bytes().await.unwrap();
                assert_eq!((read, read.is_terminal()), (state, terminal));
            }
            assert_ne!(CommandState::QUEUED, CommandState::RUNNING);
            for form in [
                &br#""Queued""#[..],
                br#""cancelled""#,
                br#""""#,
                b"0",
                b"null",
                br#"{"state":"queued"}"#,
            ] {
                let state = form.parse_json_bytes::<CommandState>().await;
                assert!(state.is_err());
            }
        });
    }
}
