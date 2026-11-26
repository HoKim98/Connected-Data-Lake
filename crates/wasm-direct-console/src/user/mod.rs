//! The account of a signed-in user of the console.

use alloc::string::String;

use serde::{Deserialize, Serialize};

// 교시: "사용자가 콘솔에 로그인하면, 컨트롤러는 해당 계정에 등록된다." and
// "(8) Dev 가 사용자설정 탭에 들어가면 계정 연동 정보를 확인할 수 있다."
/// The account of a signed-in user: the claims of the account management
/// system of the user, in the JSON form of wasm-direct-core.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct User {
    /// The email address of the account.
    pub email: Option<String>,
    /// The issuer URL of the account management system the account stands
    /// linked to, from the `iss` claim of OpenID Connect.
    #[serde(alias = "iss")]
    pub issuer: String,
    /// The key of the account at the relay: 32 random bytes in lowercase hex
    /// that a signed-in controller of the account mints, derived from no
    /// claim; the JSON leaves it out while the account holds none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// The full name of the account.
    pub name: Option<String>,
    /// The subject identifier: the one identity of the account in its
    /// account management system.
    pub sub: String,
    /// The short name of the account, from the `preferred_username` claim of
    /// OpenID Connect.
    #[serde(alias = "preferred_username")]
    pub username: Option<String>,
}

#[cfg(test)]
mod cases {
    use wasm_direct_core::{
        RuntimeBuilder,
        default::TryDefault,
        serde::{BytesDeserialize, BytesSerialize},
    };

    use super::User;

    /// The claims of OpenID Connect read into an account, which writes its
    /// own JSON form and reads it back; the optional claims stand absent
    /// when left out, and claims without the issuer or the subject end with
    /// an error.
    #[test]
    fn claims_of_accounts() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let claims = concat!(
                r#"{"email":"ho.kim@example.com","email_verified":true,"#,
                r#""iss":"https://keycloak.example.com/realms/test","#,
                r#""name":"Ho Kim","preferred_username":"ho.kim","sub":"a"}"#,
            );
            let user: User =
                claims.as_bytes().parse_json_bytes().await.unwrap();
            let bytes = user.to_json_bytes().await.unwrap();
            let form = concat!(
                r#"{"email":"ho.kim@example.com","#,
                r#""issuer":"https://keycloak.example.com/realms/test","#,
                r#""name":"Ho Kim","sub":"a","username":"ho.kim"}"#,
            );
            assert_eq!(bytes, form.as_bytes());
            let user: User = bytes.parse_json_bytes().await.unwrap();
            let username = user.username.as_deref();
            assert_eq!((user.sub.as_str(), username), ("a", Some("ho.kim")));
            let user: User =
                br#"{"iss":"b","sub":"b"}"#.parse_json_bytes().await.unwrap();
            let claims = (user.email, user.name, user.username);
            assert_eq!(claims, (None, None, None));
            let forms: [&[u8]; 2] = [br#"{"iss":"c"}"#, br#"{"sub":"c"}"#];
            for form in forms {
                assert!(form.parse_json_bytes::<User>().await.is_err());
            }
        });
    }
}
