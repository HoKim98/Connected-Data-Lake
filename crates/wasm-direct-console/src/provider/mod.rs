//! A third-party account management system an operator registers.

use alloc::string::String;

use serde::{Deserialize, Serialize};

// 교시: "(1) 로컬 컨트롤러를 보유한 Ops 는 콘솔에서 사용자설정 탭에서 써드파티
// 계정 관리 시스템을 등록한다. 여기서 써드파티는 OpenID Connect, Keycloak,
// Google, GitHub, Kakaotalk 등 다양하게 있겠지만, 지금은 OpenID Connect (혹은
// Keycloak) 만을 구현한다." and "(2) Ops 는 VINE Keycloak 과 같은 OpenID
// Connect (혹은 Keycloak) 를 직접 등록하는 셈이다."
/// A third-party account management system of OpenID Connect, an OpenID
/// provider such as a Keycloak realm, that an operator registers in the user
/// settings tab: the issuer of its accounts and the client the console signs
/// in as, in the JSON form of wasm-direct-core.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Provider {
    /// The client identifier the console signs in as.
    pub client: String,
    /// The issuer URL of the accounts, whose
    /// `/.well-known/openid-configuration` names the endpoints of the
    /// provider.
    pub issuer: String,
}

#[cfg(test)]
mod cases {
    use wasm_direct_core::{
        RuntimeBuilder,
        default::TryDefault,
        serde::{BytesDeserialize, BytesSerialize},
    };

    use super::Provider;

    /// A provider reads from its JSON form and writes the same form back,
    /// and a form without its issuer or its client ends with an error.
    #[test]
    fn providers_in_json() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let form = concat!(
                r#"{"client":"console","#,
                r#""issuer":"https://keycloak.example.com/realms/test"}"#,
            );
            let provider: Provider =
                form.as_bytes().parse_json_bytes().await.unwrap();
            assert_eq!(provider.client, "console");
            let bytes = provider.to_json_bytes().await.unwrap();
            assert_eq!(bytes, form.as_bytes());
            let forms: [&[u8]; 2] =
                [br#"{"client":"console"}"#, br#"{"issuer":"a"}"#];
            for form in forms {
                assert!(form.parse_json_bytes::<Provider>().await.is_err());
            }
        });
    }
}
