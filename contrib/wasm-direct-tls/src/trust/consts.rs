//! The certificate authorities the machine trusts.

cfg_select! {
    windows => {
        /// The default close of a certificate store, `dwFlags` zero of
        /// `CertCloseStore` (wincrypt.h).
        pub(super) const CLOSE: u32 = 0;

        /// The default cryptographic provider of `CertOpenSystemStoreW`, a
        /// null `hProv` (wincrypt.h).
        pub(super) const PROVIDER: usize = 0;

        /// The name of the system store of the trusted root certification
        /// authorities, `ROOT` in UTF-16 with its NUL (wincrypt.h).
        pub(super) const ROOT: [u16; 5] = [0x52, 0x4f, 0x4f, 0x54, 0];
    }
    _ => {
        /// The certificate authority bundles of the machine in the order
        /// the trust store reads them: the one of macOS; on Linux those of
        /// Ubuntu and Arch Linux, of Fedora, and of openSUSE.
        pub(super) const BUNDLES: &[&str] = cfg_select! {
            target_os = "macos" => &["/etc/ssl/cert.pem"],
            _ => &[
                "/etc/ssl/certs/ca-certificates.crt",
                "/etc/pki/tls/certs/ca-bundle.crt",
                "/etc/ssl/ca-bundle.pem",
            ],
        };
    }
}
