//! The directory name of an account in the file store of the console.

use core::ops::Deref;

use wasm_direct_core::digest::{SHA256, digest};
use wasm_direct_fs::hex::Hex;

// 교시: "사용자가 콘솔에 로그인하면, 컨트롤러는 해당 계정에 등록된다. 이
// 정보는 로컬 컨트롤러에 있다."
/// The directory name of an account: the 64 lowercase hexadecimal digits of
/// the SHA-256 of the subject identifier, a single defined segment of the
/// file store for every subject identifier.
pub struct Tenant {
    name: Hex,
}

impl Tenant {
    /// Answers the directory name of the account of the subject identifier
    /// `sub`.
    pub fn of(sub: &str) -> Self {
        Self {
            name: Hex::of(digest(&SHA256, sub.as_bytes()).as_ref()),
        }
    }
}

impl Deref for Tenant {
    type Target = str;

    fn deref(&self) -> &str {
        &self.name
    }
}

#[cfg(test)]
mod cases {
    use alloc::string::String;

    use wasm_direct_fs::name::Name;

    use super::Tenant;

    #[test]
    fn names_of_accounts() {
        let tenant = Tenant::of("a");
        let name =
            "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb";
        assert_eq!(&*tenant, name);
        let empty =
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        assert_eq!(&*Tenant::of(""), empty);
        let long: String = ['/'; 1_024].iter().collect();
        for sub in ["a", "", "..", &long] {
            let tenant = Tenant::of(sub);
            let segments = Name::new(&tenant).unwrap().segments().count();
            assert_eq!((tenant.len(), segments), (64, 1));
        }
    }
}
