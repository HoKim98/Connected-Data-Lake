//! The account of a signed-in user of the console.

use alloc::string::String;

use serde::{Deserialize, Serialize};

// 교시: "사용자가 콘솔에 로그인하면, 컨트롤러는 해당 계정에 등록된다."
/// The account of a signed-in user: the claims of the account management
/// system of the user, in the JSON form of wasm-direct-core.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct User {
    /// The email address of the account.
    pub email: Option<String>,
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

    #[test]
    fn claims_of_accounts() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let claims = concat!(
                r#"{"email":"ho.kim@example.com","email_verified":true,"#,
                r#""name":"Ho Kim","preferred_username":"ho.kim","sub":"a"}"#,
            );
            let user: User =
                claims.as_bytes().parse_json_bytes().await.unwrap();
            let bytes = user.to_json_bytes().await.unwrap();
            let form = concat!(
                r#"{"email":"ho.kim@example.com","name":"Ho Kim","sub":"a","#,
                r#""username":"ho.kim"}"#,
            );
            assert_eq!(bytes, form.as_bytes());
            let user: User = bytes.parse_json_bytes().await.unwrap();
            let username = user.username.as_deref();
            assert_eq!((user.sub.as_str(), username), ("a", Some("ho.kim")));
            let user: User =
                br#"{"sub":"b"}"#.parse_json_bytes().await.unwrap();
            let claims = (user.email, user.name, user.username);
            assert_eq!(claims, (None, None, None));
            let user = br#"{"name":"c"}"#.parse_json_bytes::<User>().await;
            assert!(user.is_err());
        });
    }
}
