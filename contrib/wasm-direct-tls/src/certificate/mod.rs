//! The X.509 certificates of a TLS server and of its certificate authority
//! (RFC 5280).

mod consts;

use ring::signature::{
    RSA_PSS_2048_8192_SHA256, UnparsedPublicKey, VerificationAlgorithm,
};
use wasm_direct_core::{error::bail, result::Result};

use crate::der::Der;

use self::consts::{
    ALGORITHMS, BASIC_CONSTRAINTS, BIT_STRING, BOOLEAN, DNS_NAME, EXTENSIONS,
    INTEGER, ISSUER_ID, KEYS, NAME_TAGS, OCTET_STRING, OID, RSA_BYTES,
    SEQUENCE, SUBJECT_ALT_NAME, SUBJECT_ID, TRUE, UNUSED_BITS, VERSION,
};

/// The kind of the subject public key of a certificate among those ring
/// verifies.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Kind {
    Ed25519,
    P256,
    P384,
    Rsa,
}

/// The verification of ring for one signature kind of a certificate.
type Verification = &'static dyn VerificationAlgorithm;

// 교시: "wasm-direct-store, wasm-direct-tls, wasm-direct-webui 도 다 니놈들이
// 만든 것이다. 원칙을 적용하도록 처음부터 다시 작성해라."
/// An X.509 certificate of a TLS server or of its certificate authority, as
/// the Kubernetes API, the services of the console and the trust stores of
/// the machines present them: a key of a kind ring verifies (RSA of 2048 to
/// 8192 bits, ECDSA on P-256 or P-384, Ed25519), the signature algorithm and
/// the signature of its issuer, the names of its issuer and its subject, its
/// DNS names and its certificate authority flag.
#[derive(Copy, Clone, Debug)]
pub struct Certificate<'a> {
    algorithm: Der<'a>,
    authority: bool,
    issuer: Der<'a>,
    key: Der<'a>,
    kind: Kind,
    names: Der<'a>,
    signature: Der<'a>,
    signed: Der<'a>,
    subject: Der<'a>,
}

impl<'a> Certificate<'a> {
    // 교시: "쿠버네티스와의 통신 자체는 내가 기존에 말한 방식 그대로, 프로세스
    // 생성 없이 한다."
    /// Decodes the DER certificate `der` under any signature algorithm. A
    /// key outside the kinds ring verifies (another curve, an RSA modulus
    /// outside 2048 to 8192 bits) answers invalid data in its bare kind with
    /// zero log lines, so a store of many kinds opens quietly; every DER
    /// fault answers invalid data too, and a certificate cut short answers an
    /// unexpected end.
    pub fn decode(der: &'a [u8]) -> Result<Self> {
        let mut certificate = Der::new(der).read(SEQUENCE)?;
        let signed = certificate.read_element(SEQUENCE)?;
        let algorithm = certificate.read(SEQUENCE)?.read(OID)?;
        let signature = certificate.read(BIT_STRING)?;
        let mut whole = signed;
        let mut fields = whole.read(SEQUENCE)?;
        fields.read_optional(VERSION)?;
        fields.read(INTEGER)?;
        fields.read(SEQUENCE)?;
        let issuer = fields.read_element(SEQUENCE)?;
        fields.read(SEQUENCE)?;
        let subject = fields.read_element(SEQUENCE)?;
        let mut info = fields.read(SEQUENCE)?;
        let mut identifier = info.read(SEQUENCE)?;
        let id = identifier.read(OID)?;
        let curve = identifier.read_optional(OID)?.unwrap_or(Der::new(&[]));
        let key = info.read(BIT_STRING)?;
        let Some(&(.., kind)) = KEYS
            .iter()
            .find(|(oid, named, _)| *oid == &*id && *named == &*curve)
        else {
            bail!(InvalidData);
        };
        if kind == Kind::Rsa {
            let mut public = Der::new(whole_bytes(&key)?).read(SEQUENCE)?;
            let modulus = public.read(INTEGER)?;
            let bytes = modulus.strip_prefix(&[u8::MIN]).unwrap_or(&modulus);
            if !RSA_BYTES.contains(&bytes.len()) {
                bail!(InvalidData);
            }
        }
        fields.read_optional(ISSUER_ID)?;
        fields.read_optional(SUBJECT_ID)?;
        let (mut authority, mut names) = (false, Der::new(&[]));
        if let Some(mut extensions) = fields.read_optional(EXTENSIONS)? {
            let mut extensions = extensions.read(SEQUENCE)?;
            while !extensions.is_empty() {
                let mut extension = extensions.read(SEQUENCE)?;
                let id = extension.read(OID)?;
                extension.read_optional(BOOLEAN)?;
                let mut value = extension.read(OCTET_STRING)?;
                if *id == *SUBJECT_ALT_NAME {
                    names = value.read(SEQUENCE)?;
                } else if *id == *BASIC_CONSTRAINTS {
                    let flag = value.read(SEQUENCE)?.read_optional(BOOLEAN)?;
                    authority = flag.is_some_and(|flag| *flag == [TRUE]);
                }
            }
        }
        Ok(Self {
            algorithm,
            authority,
            issuer,
            key,
            kind,
            names,
            signature,
            signed,
            subject,
        })
    }

    /// Answers success when the certificate authority `issuer` signed this
    /// certificate: `issuer` holds the certificate authority flag, its
    /// subject equals the issuer of this certificate, ring verifies the
    /// signature algorithm of this certificate under the key kind of
    /// `issuer`, and the signature holds under its key. Every other
    /// certificate answers invalid data; another issuer answers it in its
    /// bare kind with zero log lines, so a search through a trust store
    /// stays quiet.
    pub fn issued_by(&self, issuer: &Self) -> Result<()> {
        if !issuer.authority || *self.issuer != *issuer.subject {
            bail!(InvalidData);
        }
        let Some(&(.., algorithm)) = ALGORITHMS.iter().find(|(id, kind, _)| {
            *id == &*self.algorithm && *kind == issuer.kind
        }) else {
            bail!(InvalidData, "a certificate signature of a foreign kind");
        };
        let key = UnparsedPublicKey::new(algorithm, whole_bytes(&issuer.key)?);
        if key
            .verify(&self.signed, whole_bytes(&self.signature)?)
            .is_err()
        {
            bail!(InvalidData, "a certificate signature of another key");
        }
        Ok(())
    }

    /// Answers whether the DNS name `host` stands among the DNS names of the
    /// subject alternative names of this certificate, in any letter case.
    pub fn named(&self, host: &str) -> bool {
        let mut names = self.names;
        while let Some((tag, Ok(name))) = NAME_TAGS.iter().find_map(|tag| {
            names
                .read_optional(*tag)
                .transpose()
                .map(|name| (*tag, name))
        }) {
            if tag == DNS_NAME && name.eq_ignore_ascii_case(host.as_bytes()) {
                return true;
            }
        }
        false
    }

    /// Answers success when `signature` signs `message` under the key of this
    /// certificate in RSA-PSS with SHA-256, the rsa_pss_rsae_sha256 scheme of
    /// TLS 1.3 (RFC 8446 clause 4.2.3); every other signature answers invalid
    /// data.
    pub fn signed(&self, message: &[u8], signature: &[u8]) -> Result<()> {
        let key = UnparsedPublicKey::new(
            &RSA_PSS_2048_8192_SHA256,
            whole_bytes(&self.key)?,
        );
        if key.verify(message, signature).is_err() {
            bail!(InvalidData, "a signature of another key");
        }
        Ok(())
    }
}

/// The bytes of the contents `bits` of a BIT STRING of whole bytes, whose
/// first byte names zero unused bits; other contents answer invalid data.
fn whole_bytes(bits: &[u8]) -> Result<&[u8]> {
    match bits {
        [UNUSED_BITS, bytes @ ..] => Ok(bytes),
        _ => bail!(InvalidData, "a BIT STRING of unused bits"),
    }
}

#[cfg(test)]
mod cases {
    use wasm_direct_core::error::ErrorKind;

    use super::Certificate;

    /// A certificate authority named `CN=a` with the certificate authority
    /// flag and an RSA 2048 key, signed by itself.
    const AUTHORITY: &[u8] = b"\
        0\x82\x02\xc70\x82\x01\xaf\xa0\x03\x02\x01\x02\x02\x01\x010\x0d\x06\x09\
        *\x86H\x86\xf7\x0d\x01\x01\x0b\x05\x000\x0c1\x0a0\x08\x06\x03U\x04\x03\
        \x0c\x01a0\x20\x17\x0d261116155810Z\x18\x0f21261023155810Z0\x0c1\x0a0\
        \x08\x06\x03U\x04\x03\x0c\x01a0\x82\x01\x220\x0d\x06\x09*\x86H\x86\xf7\
        \x0d\x01\x01\x01\x05\x00\x03\x82\x01\x0f\x000\x82\x01\x0a\x02\x82\x01\
        \x01\x00\xc4\xf3\x84\x9ez(C\xdfY`\x1d\x5cbx\xd5\xb0^\xfd\xca\xa1%\xae\
        \x9e\x95\xa1*>\x7f\xac}JU\xf6\xa9s@\x0ep\x99\xfaMg%\x94\x15\x0f\x97\x91\
        \x85\x1c\xde\x98~\x97\xc9\xea\xcaM\xde\xe1<\x80\xf1(\x9e\xf7\xd1\x81\
        \x0b\xe6l\x07@f.\xc4\xef6\xde\x1b\xea2[G\x06\x15\x0c\xd5\x17\xa7\x0e4}\
        \xc0\xbb\x09\x8eM\xe8\x14G\xfem\xd5{\x82\xde\x10\xf6\xea\x878EB\xc2\x97\
        \xcc'6\x88\xe3ul\xa8v\xa1W\xcb\xd8A\x03\xb7@\xe7lL\x1b\xfc\xf2\x0b\x96\
        \x20{Op\x02\x5c!\xc0\x13u\xb5\xf5\x88\xebR!\x0ey\x1e\x1e\x87cs\xdc\x9d\
        \xfat(\xcd\xe2f\x91Y\x87\xa0M\xbcI\xc8xp\xb1\x1b\xfeY\xd4\xf3z<\x0b\x85\
        \xc0c\x13\x86\xb6\x1a\xc1X\xa5\x9f\x89\xf87G\xc1\xe9\x85\x995\x16\xca\
        \xaeHy\xc2\x12<\xa0\x9f\xce\xb5\xcf\xabs\xe4z\x94rg%\x10\xcaLV\xff\xb0\
        \xe8\x97\xa6\xf1\xb1\x8de\xab\x93N\x07e\xba\xb6*\x96!\xc5\x02\x03\x01\
        \x00\x01\xa32000\x0f\x06\x03U\x1d\x13\x01\x01\xff\x04\x050\x03\x01\x01\
        \xff0\x1d\x06\x03U\x1d\x0e\x04\x16\x04\x14\xad\xcf\xa0`xc\x97\x22\x0e\
        \xf2f\x93\xf9\x11\xa3\x10\xa6\x95\x12+0\x0d\x06\x09*\x86H\x86\xf7\x0d\
        \x01\x01\x0b\x05\x00\x03\x82\x01\x01\x00!X\x9f\x88\x8d\xb2D<?x+\x06\xc9\
        D7\xe2p\xf9@\xe9\x0fk\x8e\xab\xa7n',\xad\xd1\xf4N\xcdMd\xf7P.\xf7\x01\
        \xaf\x96\xbde\xe4\xe8\x07g\x12\xa5\x8a\xe2\xb5\xf9\xc6\xe1\x1c+\xe1\xf1\
        \xcf\x1b]\xf0\x8ck`\xdc\xf9\xec\xff\xe8\xd2\x0e\x06\x8e\xdd\x96\x1cZ\
        \x8a\x14\x7f\x14\x10\xd4s\x01L\xa6\x03,\x11\x02\x09\xf0\x9c\x09\xba\xc1\
        3\xef\x8b_\x1c\x1d\x22\xdc\xcc\xd4\xfd\xed\xa1l\x0dC\xcd\x06\x9a\xf5R\
        \x9d\x08\xda\x0d`D\xe8\xee\x9d=(\xc4\xa5\xb6\x1f\x85B\xb7\xa7\x97yj\x9a\
        |\x01\xf1\xbd\xb5\x92\xa9\xb2<\xb9\xe7wRC]\x0a\xda\xae\xc2\xf8\xb1\x8b2\
        \xb8\xae\xd6\x03\x99\x96\xcb\xac\xd1\x03\xc4\xb9B\x04u\xe9\xd9\xb5H\xbe\
        \xf3\xbf\xd0|\x20\x22\x8f\xa4\xdbr\xaa,\xc6_w\xce\x06F\x02NR\xcf'.}\xbb\
        \x84>\x1ak'>\xeb\x19\xfb\x84\xf5\x02\xe5G\xb4\xb8\xe2\x7f\x12nUmD\xaa*\
        \x5c\x13\xa1x\x10%\x93V\xaa\xcc9\xab\xe7\xcd2\x16\x0b}";

    /// The object identifier of the named curve secp384r1, the curve of the
    /// key of [`P384`].
    const CURVE: &[u8] = b"\x2b\x81\x04\x00\x22";

    /// A certificate authority named `CN=a` with the certificate authority
    /// flag and an Ed25519 key, signed by itself.
    const ED25519: &[u8] = b"\
        0\x82\x01\x0d0\x81\xc0\xa0\x03\x02\x01\x02\x02\x14*\xfd\xc2\xa4\x89\xb8\
        \x1e\x17\xff(\x9fU\x19\xbf\x1a\x06h*\xdd\x100\x05\x06\x03+ep0\x0c1\x0a0\
        \x08\x06\x03U\x04\x03\x0c\x01a0\x20\x17\x0d261117011540Z\x18\x0f2126102\
        4011540Z0\x0c1\x0a0\x08\x06\x03U\x04\x03\x0c\x01a0*0\x05\x06\x03+ep\x03\
        !\x00\xfb\xfdR\xd6J\xbeC\xe2$L\xc8<\x20\xcf[Zs\x17\x1b\xd5\x93(\x151\
        \xbb\x8b$\xa3\xfb\x03\xf3\xda\xa32000\x0f\x06\x03U\x1d\x13\x01\x01\xff\
        \x04\x050\x03\x01\x01\xff0\x1d\x06\x03U\x1d\x0e\x04\x16\x04\x14\xaa\xc7\
        \xc4\xc7\xd5\x01\xbf\x1f\x80\x10\xd9\xffkY\x15\xf7\x19\xc4\x06\xac0\x05\
        \x06\x03+ep\x03A\x00?\x9a\xeaQwx\x0f\xa1\x1e\x8e\xa7hJ\x06]\xafv\x92\
        \x91q\xc3M\xd2\xb9\x90\xaa\xecx\xa1\xfd\xfb\x07/\xc0\x96\xab\xf1Wo\xbeu\
        B{x\x19O6\xc0s/T\xdaH\x05\x00<D\xb1\x91?H\xf9\xc4\x02";

    /// The object identifier of sha256WithRSAEncryption, the signature kind
    /// of both certificates.
    const KIND: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b";

    /// A server certificate named `CN=b` with the DNS names `ip.example` and
    /// `relay.example`, the IP address `10.0.0.1` and an RSA 2048 key, signed
    /// by [`AUTHORITY`].
    const LEAF: &[u8] = b"\
        0\x82\x03\x030\x82\x01\xeb\xa0\x03\x02\x01\x02\x02\x01\x020\x0d\x06\x09\
        *\x86H\x86\xf7\x0d\x01\x01\x0b\x05\x000\x0c1\x0a0\x08\x06\x03U\x04\x03\
        \x0c\x01a0\x20\x17\x0d261116155810Z\x18\x0f21261023155810Z0\x0c1\x0a0\
        \x08\x06\x03U\x04\x03\x0c\x01b0\x82\x01\x220\x0d\x06\x09*\x86H\x86\xf7\
        \x0d\x01\x01\x01\x05\x00\x03\x82\x01\x0f\x000\x82\x01\x0a\x02\x82\x01\
        \x01\x00\xca\x0a\xd2\x01\xd0\xd8\x80\xa9\xdb\x0dN)\x90\xf7\xa3\x85\xeb\
        \x94Fo\xfe:o\x90\x16H\xdb\xa9R\xc6Y2\x1d\xd9\x85\x8c\xe84a\x12.7I\x1d>j\
        \xf4j\xa3P\xa9\xe5Dm\x95a\x95\xad\x86\xf6[\xbfp\xd3\x00\xc3\xb90\xdct\
        \xf07\xd1\x0aB\xfc\xc3\x9bX\x05x\xa8t\x80\x87\xa1y\x16\xc33x\x82}\x96;\
        \xbc\xc3\xce\x7fu\x95\x14U\xd2VY\xde\xa4}\xbd\x86O\x93\xa4\xf4\x22\x8cm\
        \xf7\xa8\x07\x1aA\xe4\xf7\x1c,f\x97:y\xaa0\xfe\x8f\xbb\xa5\xfa\x11\x9e&\
        /\x85\x8b]\xeeZ\x09\x90b\xb3\xb5\x90$\x0a\x16\xe4\xc6\xcf7\xea\x9aYa4\
        \x02!\x05\xc6\xe4\xfd\xdd\x0e\xe9An\xe2\xcd\x8bN\xc1\x81\xad\xa5\x82p\
        \x08\x01\x89\xf2\x9f\xc5\xffU/\x05|\x03\x96\x07\x86\xf0\x08\x81\xd1\xd8\
        \x0f\xdc)\xfb\xe1-\xf2=Y\x94\xbf\xcd0\x18\x20\x12\xcbH\xb6?\xddn4\x0dB&\
        \xc5\xed\x1d+\xee\x95\x86\xb4\x19}_\xa1\xf8\xdf\xb2@\x18\xc9\xb0!\xa1\
        \x1dK\x93\x02\x03\x01\x00\x01\xa3n0l0*\x06\x03U\x1d\x11\x04#0!\x82\x0ai\
        p.example\x87\x04\x0a\x00\x00\x01\x82\x0drelay.example0\x1d\x06\x03U\
        \x1d\x0e\x04\x16\x04\x146\xe8\x04\xcbx7\xd7\xed\x0d\x10t;g\xcb\x1b)x$8\
        \xcc0\x1f\x06\x03U\x1d#\x04\x180\x16\x80\x14\xad\xcf\xa0`xc\x97\x22\x0e\
        \xf2f\x93\xf9\x11\xa3\x10\xa6\x95\x12+0\x0d\x06\x09*\x86H\x86\xf7\x0d\
        \x01\x01\x0b\x05\x00\x03\x82\x01\x01\x00\x5cX0\xdd|\x84~\xfeS\xe6ZoKyT(\
        \xa5f|V\xa9\x89\xfcj\x10\x8a\x05\xedG\xdc\xf4|\x02^\xfc\x08\x99\xb9\xd1\
        \xa0\x8c^4\xb0\x1f\x92\xdaTxc\x0eYUi\x9c\xf7dq\x09\xc0\xb8N1{\xa1\x9e\
        \xe29T\x80\x1f\x22\xb2\x99Yw\xe9\xa9\x85\x1e\x95\x1b]^\xce\x9f\xddd\x17\
        $\xd1\x143Q52\x98c\xf0v\x0bapeW\xa3\xfb\xef\xcf\x08T\x06Vy\x0bk\xfc\xd5\
        D\x9c\xd22-\x15bK$#\x13{e\xfd#GM\x91\x88\x86\x9d\xef\x95\x7f\x0e\x9d\
        \xd1K\xda]k'c\xfb\xfd\xa4S\x06\xec\x7f\xd3v\x22\x17\xb6\xba\xcd\xf0\x07\
        &R?m\xac;\x808<6\x89\xbf\xbb\x1e\xfe\xf5G2\xf9c\xf2\xd2s\x1cN\xc1\xceQu\
        \x95C\x0ctg\x1cP\xf0\xba\x1c\x0as\x99\xcc\x91#\x99\x1c1\x8a\x922\xa45\
        \x7fY\xbbz\x9f{\xa7\xc4\x17\xbd\xd0\xe4\xe2_\x8b\x8a\x03\xf9\xd4\x80\
        \xd2\xe9\xe5\xae\xef\xd1)\xaf\x01\x1f\xd6\xfd\x5c<\xf9\xbd";

    /// The message [`SIGNATURE`] signs.
    const MESSAGE: &[u8] = b"the signed transcript of a handshake";

    /// A certificate authority named `CN=a` with the certificate authority
    /// flag and a P-256 key, signed by itself under ecdsa-with-SHA256.
    const P256: &[u8] = b"\
        0\x82\x01M0\x81\xf4\xa0\x03\x02\x01\x02\x02\x14,\x90Z\x0f\xa5N\x15\x08\
        \xf1<\xff\xa5\x8d\x1e\xdf\xd3\xa4\x0da\x9e0\x0a\x06\x08*\x86H\xce=\x04\
        \x03\x020\x0c1\x0a0\x08\x06\x03U\x04\x03\x0c\x01a0\x20\x17\x0d261117011\
        540Z\x18\x0f21261024011540Z0\x0c1\x0a0\x08\x06\x03U\x04\x03\x0c\x01a0Y0\
        \x13\x06\x07*\x86H\xce=\x02\x01\x06\x08*\x86H\xce=\x03\x01\x07\x03B\x00\
        \x04V\xdc\x1dM\x81\x15\x91\xc37U6m\xb0\xe0\xd0\xc6-j\x09\x17,5G\xd3\x8a\
        \x15/\xd4\x0eqy1\xa9\xc8k\x88\x85\xa0\xe3\x05\xb8\x09\x82\xa0\xe4\x80\
        \x18\xa3\xee\xee\x1a\x93\xfc~\xb3j&\x9cg\xf7~7Ds\xa32000\x0f\x06\x03U\
        \x1d\x13\x01\x01\xff\x04\x050\x03\x01\x01\xff0\x1d\x06\x03U\x1d\x0e\x04\
        \x16\x04\x14Ta(\xc4\x90\x1a\x8a\xcc\xf2\x15\xc7\x91\x82\x96\xc3\x81E'u\
        \xe40\x0a\x06\x08*\x86H\xce=\x04\x03\x02\x03H\x000E\x02\x20\x19[\x0c\
        \xaf\xce\x19\x01\xe8|\x06y#\xa2\x82[+\x929C\xf2G\xe2\xa2~z\x91K8\xd0\
        \x14\xd7t\x02!\x00\xda\xbd\xb4\x9b\xb9\xe0l\xd8\xab_\x0f\x97\x02G\x17\
        \xce\x06\x11@/\x87\xec\x10V\xd3\xd9\x1a\xfbN\xd5\x8c\xd0";

    /// A certificate authority named `CN=a` with the certificate authority
    /// flag and a P-384 key, signed by itself under ecdsa-with-SHA384.
    const P384: &[u8] = b"\
        0\x82\x01\x8a0\x82\x01\x11\xa0\x03\x02\x01\x02\x02\x14\x11sh\xb3\x92Na\
        \x0dJI\x9b\x13\xecI1/\xd7\xfd\x0c\x030\x0a\x06\x08*\x86H\xce=\x04\x03\
        \x030\x0c1\x0a0\x08\x06\x03U\x04\x03\x0c\x01a0\x20\x17\x0d261117011540Z\
        \x18\x0f21261024011540Z0\x0c1\x0a0\x08\x06\x03U\x04\x03\x0c\x01a0v0\x10\
        \x06\x07*\x86H\xce=\x02\x01\x06\x05+\x81\x04\x00\x22\x03b\x00\x04\xb4\
        \xf6O\x81\xa4\x02g.\xdeN_\xa5<\xadps\xc7\x0f\x9b`\x8a\x8eAw\xbe\x5c\xa7\
        \xac\x1f\xe1\xf6\xedD9\x86\x17\x11#\x8b\xaan\x88\xe0\x85\xd4\xb9P\xf8\
        \xcf\xd1a2\xec\xee\xe6\xfc\xf1\xa4El\x8d\xf8\x0b\xb2\x20$\xa9\x93\x8a\
        \xf2\xc0)\x00\xec\x8dQe\x0bJ\x08b\x86\xe6L\x1a^\xfcL\xe5\xa0T\x1dV!\x05\
        \xce\xa32000\x0f\x06\x03U\x1d\x13\x01\x01\xff\x04\x050\x03\x01\x01\xff0\
        \x1d\x06\x03U\x1d\x0e\x04\x16\x04\x14\x13\x8d\xe6\x20\xd6\xc9!x\x83\xfa\
        \x17lW~\x8f8xk\xd8\x940\x0a\x06\x08*\x86H\xce=\x04\x03\x03\x03g\x000d\
        \x020UkZ\xc4\xe0\xcc!\xb4E\x80^\xa1A\xbb<_I\xb6\xad\x9e\x84\xdaO[\x20\
        \x86WpF`\x91\xd3\xe01\x87\xbe\x0bp\xf2\xb6\xcer\xd4\xff\xed\x8227\x020d\
        u\xf4q\xb3\xe6{\x06Li\xfc\xb4\xb8Z\x02\xc5a\xd1\x18\xffw[vX\xf3K\x9a\
        \x11\xa1%\x86\x0a\xe0\x1cA\x8e_u\xd3\xd1\x92\x8b\xa8\xc1_\x13\xd5\x9a";

    /// A certificate authority named `CN=a` with the certificate authority
    /// flag and an RSA 1024 key, signed by itself under
    /// sha256WithRSAEncryption.
    const RSA1024: &[u8] = b"\
        0\x82\x01\xd50\x82\x01>\xa0\x03\x02\x01\x02\x02\x14\x0fY4\xa4\xa8jl\xa9\
        \xe4\x1ap\x1e|\xad\xb8{L\xbc<z0\x0d\x06\x09*\x86H\x86\xf7\x0d\x01\x01\
        \x0b\x05\x000\x0c1\x0a0\x08\x06\x03U\x04\x03\x0c\x01a0\x20\x17\x0d26111\
        7011540Z\x18\x0f21261024011540Z0\x0c1\x0a0\x08\x06\x03U\x04\x03\x0c\x01\
        a0\x81\x9f0\x0d\x06\x09*\x86H\x86\xf7\x0d\x01\x01\x01\x05\x00\x03\x81\
        \x8d\x000\x81\x89\x02\x81\x81\x00\xd6t]\xde\x13a\xd4\xfe\x0aa\x82Cl\xc9\
        \x05k@I\xbc\x0c)\x1fZ\x83f\x12\x86{;\x01\x1f3\xff\x09\xda\xfe\x9c*Rv1VT\
        ~d^Z\x91b\x0f\xac\xdb\xbd\x81\xbd0\xe11\x98.\xab\x9eq\xb1\x89[\x0e\xc2\
        \xb3h`\x10\xb9\x8c6\xd1\xb7\xc1W\xff\xc2\x07\x9b\xbe\x14\xb1\xc7\x85]\
        \x07k\xa9\xc0\x22\x0c\xdd\xd4Ae'\x16\xc8\xaf'\xcb\xf0B\x84r\xc8\xeez\
        \xb1.\xcc\xaf\x9f\x01\xcf0\xf2\x8a\x15\x1b_:\x9c\x95\x02\x03\x01\x00\
        \x01\xa32000\x0f\x06\x03U\x1d\x13\x01\x01\xff\x04\x050\x03\x01\x01\xff0\
        \x1d\x06\x03U\x1d\x0e\x04\x16\x04\x14\x8e\x8b#\x95V}\xf5\xdf\x1a\xda\
        \xb3\x94\x0fbr\x8a\x8f\xe5\x15\xd90\x0d\x06\x09*\x86H\x86\xf7\x0d\x01\
        \x01\x0b\x05\x00\x03\x81\x81\x00`]\x8e\xc0\xd3\x9ff\xa2s'\x1bt:i\xfc\
        \xdf\x06\x81\x8c\xf1\xe9\xe3\xda0b\xe5\x82mX\x86]\x8a\x7f@\xce\x8bY\x08\
        \x80aj\x9e\xd8\x8d\x0f\xf285\xe9\xda\xb7Vs\xc7\xc6L<\xfc\x7fz\xaa\xe6kI\
        '\xcb\xe9q\x12\x09E\xd4\xcb\xcd\xa8{\xe2z#\xcdh\xcdJ\xc2c\x0b\xca\xbb\
        \xbb\xee\x0bgCbF^(\x81(\xaaLGq\x88s\x9e+\xc6\xfc<\x86e\x83\xedO$\xab\
        \xbfju\xaa\xcc(\xd0\x9c\x81\xa3\xc5";

    /// The RSA-PSS SHA-256 signature of [`MESSAGE`] under the key of
    /// [`LEAF`], with a salt of 32 bytes.
    const SIGNATURE: &[u8] = b"\
        \x08q_\xf9U\x81\xf2\xc9_Yv^D\x80F\x22\xda\x85\xd7\xafD\xeb\xf0\xa3\x0d\
        \xfel\xc58!\x7f4,\xf1\x1eDp\xa1\xf3\x14#;\x95~\x9d&\x978\x0d\x12\xc8aF{\
        -\xdeR\xe1\xb5\x91\xfb\xdeO\xea\x03\x15\xb2\x7f\xf5l\x00\x11\x02\xac\
        \xc3dE\xd6K\xb0~\xaaC\xdeAr\x02\xce\xca\xf1Ah\x95\xccE\xf9\xe0\x14`\xe9\
        \x8b\xed\xf7\xdbex.#\xbag\xd9\x1f\xf0\xc6\xbb\x90\xf2[\xba\xc6Q\x130\
        \x04\x8240\xc23\x19\x15\xd0Y\xe6\xcd\x05\x0d\xb1>\x90+\xedg\xe8y\x93\
        \xdat`\x02\x04\x02\x90\x86\xd2\xe5\xbb\x12\xa1\x02\xc3(\xbb\xfe%\xb9\
        \x90caC\xd1bN1Zyn\xe9p\x22\xd7=\xa3\x17\x17p\x81>\xdf\xfeo\xf8\x99:\xd7\
        PM\x20\xd0\xdd\xa1\xc4?(\x07\xbb\x01\xbb\xa4\x0a\xbb\xc0d\xa08\xae{\x07\
        A)\x22G\xe0]\x97\xc5\xb3=\xf4\x00\x8d\xef\xc3\xad>\xfa\x01\xadR\xb2\x09\
        \xb7\xb1\x7f\x7f\x19=\xadC\x14.\x88\xf3\xdfSo";

    /// A chain of RSA certificates: the leaf stands signed by its authority
    /// and the authority by itself; another issuer, a forged signature, the
    /// outer signature algorithm turned to sha384WithRSAEncryption and to
    /// sha1WithRSAEncryption, and a handshake signature of another message
    /// or another key answer invalid data; a SET in place of the
    /// certificate answers invalid data and a cut one an unexpected end.
    #[test]
    fn certificates_of_a_chain() {
        let authority = Certificate::decode(AUTHORITY).unwrap();
        let leaf = Certificate::decode(LEAF).unwrap();
        let mut forged = LEAF.to_vec();
        if let Some(last) = forged.last_mut() {
            *last ^= 0x01;
        }
        let forged = Certificate::decode(&forged).unwrap();
        let at = LEAF.windows(KIND.len()).rposition(|bytes| bytes == KIND);
        let at = at.unwrap() + KIND.len() - 1;
        let (mut sha384, mut sha1) = (LEAF.to_vec(), LEAF.to_vec());
        (sha384[at], sha1[at]) = (0x0c, 0x05);
        let sha384 = Certificate::decode(&sha384).unwrap();
        let sha1 = Certificate::decode(&sha1).unwrap();
        let answers = [
            leaf.issued_by(&authority),
            authority.issued_by(&authority),
            authority.issued_by(&leaf),
            leaf.issued_by(&leaf),
            forged.issued_by(&authority),
            sha384.issued_by(&authority),
            sha1.issued_by(&authority),
            leaf.signed(MESSAGE, SIGNATURE),
            leaf.signed(b"another transcript", SIGNATURE),
            authority.signed(MESSAGE, SIGNATURE),
        ];
        let invalid = Err(ErrorKind::InvalidData);
        assert_eq!(
            answers.map(|answer| answer.map_err(|error| *error.kind())),
            [
                Ok(()),
                Ok(()),
                invalid,
                invalid,
                invalid,
                invalid,
                invalid,
                Ok(()),
                invalid,
                invalid
            ]
        );
        assert!(leaf.named("relay.example") && leaf.named("RELAY.Example"));
        assert!(leaf.named("ip.example") && !leaf.named("10.0.0.1"));
        assert!(!leaf.named("other.example") && !authority.named("a"));
        let mut set = LEAF.to_vec();
        set[0] = 0x31;
        for (der, answer) in [
            (set.as_slice(), ErrorKind::InvalidData),
            (&LEAF[..LEAF.len() - 1], ErrorKind::UnexpectedEof),
            (&[], ErrorKind::UnexpectedEof),
        ] {
            let certificate = Certificate::decode(der).map(|_| ());
            assert_eq!(certificate.map_err(|error| *error.kind()), Err(answer));
        }
    }

    /// Certificate authorities of the key kinds ring verifies beside RSA
    /// (Ed25519, P-256, P-384) stand signed by themselves; a signature kind
    /// beside a key of another kind or another curve, and a handshake
    /// signature under a key outside RSA, answer invalid data; a key on
    /// another curve (secp521r1) and an RSA modulus of 1024 bits decode to
    /// invalid data.
    #[test]
    fn kinds_of_keys() {
        let rsa = Certificate::decode(AUTHORITY).unwrap();
        let leaf = Certificate::decode(LEAF).unwrap();
        let [ed25519, p256, p384] =
            [ED25519, P256, P384].map(|der| Certificate::decode(der).unwrap());
        let answers = [
            ed25519.issued_by(&ed25519),
            p256.issued_by(&p256),
            p384.issued_by(&p384),
            p256.issued_by(&p384),
            p384.issued_by(&rsa),
            leaf.issued_by(&p384),
            ed25519.issued_by(&p256),
            p384.signed(MESSAGE, SIGNATURE),
        ];
        let invalid = Err(ErrorKind::InvalidData);
        assert_eq!(
            answers.map(|answer| answer.map_err(|error| *error.kind())),
            [
                Ok(()),
                Ok(()),
                Ok(()),
                invalid,
                invalid,
                invalid,
                invalid,
                invalid
            ]
        );
        let at = P384.windows(CURVE.len()).position(|bytes| bytes == CURVE);
        let mut p521 = P384.to_vec();
        p521[at.unwrap() + CURVE.len() - 1] = 0x23;
        for der in [p521.as_slice(), RSA1024] {
            let certificate = Certificate::decode(der).map(|_| ());
            assert_eq!(certificate.map_err(|error| *error.kind()), invalid);
        }
    }
}
