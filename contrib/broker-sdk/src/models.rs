use core::cmp;

#[cfg(feature = "alloc")]
use alloc::{string::String, vec::Vec};

type UniqueAddrPtr = u16;

#[derive(Clone, Debug)]
pub struct UniqueAddr<T = String> {
    data: T,
    protocol: u16,
    stateful: bool,
    kind: UniqueAddrPtr,
    format: UniqueAddrPtr,
    namespace: UniqueAddrPtr,
    name: UniqueAddrPtr,
    version: UniqueAddrPtr,
    alg: UniqueAddrPtr,
    hash: UniqueAddrPtr,
}

impl<T> AsRef<str> for UniqueAddr<T>
where
    T: AsRef<str>,
{
    #[inline]
    fn as_ref(&self) -> &str {
        self.data.as_ref()
    }
}

impl<T, Rhs> PartialEq<Rhs> for UniqueAddr<T>
where
    T: AsRef<str>,
    Rhs: ?Sized + AsRef<str>,
{
    #[inline]
    fn eq(&self, other: &Rhs) -> bool {
        self.as_str() == other.as_ref()
    }
}

impl<T> Eq for UniqueAddr<T> where T: AsRef<str> {}

impl<T, Rhs> PartialOrd<Rhs> for UniqueAddr<T>
where
    T: AsRef<str>,
    Rhs: ?Sized + AsRef<str>,
{
    #[inline]
    fn partial_cmp(&self, other: &Rhs) -> Option<cmp::Ordering> {
        self.as_str().partial_cmp(other.as_ref())
    }

    #[inline]
    fn lt(&self, other: &Rhs) -> bool {
        self.as_str().lt(other.as_ref())
    }

    #[inline]
    fn le(&self, other: &Rhs) -> bool {
        self.as_str().le(other.as_ref())
    }

    #[inline]
    fn gt(&self, other: &Rhs) -> bool {
        self.as_str().gt(other.as_ref())
    }

    #[inline]
    fn ge(&self, other: &Rhs) -> bool {
        self.as_str().ge(other.as_ref())
    }
}

impl<T> Ord for UniqueAddr<T>
where
    T: AsRef<str>,
{
    #[inline]
    fn cmp(&self, other: &Self) -> cmp::Ordering {
        self.as_str().cmp(other.as_str())
    }
}

#[cfg(feature = "std")]
impl<'a, T> TryFrom<&'a str> for UniqueAddr<T>
where
    T: From<&'a str>,
{
    type Error = ::std::io::Error;

    fn try_from(s: &'a str) -> Result<Self, Self::Error> {
        ::std::thread_local! {
            static RE: ::core::cell::OnceCell<::regex::Regex> = const { ::core::cell::OnceCell::new() };
        }

        const PAT: &str = concat!(
            r"^",                                                 //     0
            r"(?<protocol>[a-z][a-z0-9]{0,14})",                  //    15:     0+15  {1,16}
            r"(?<stateful>\??)",                                  //    16:    15+1   {0,1}
            r":",                                                 //    17:    16+1
            r"(?<kind>[a-z][a-z0-9]{0,14})",                      //    32:    17+15  {1,16}
            r"/",                                                 //    33:    32+1
            r"(?<format>[a-z][a-z0-9]{0,14})",                    //    48:    33+15  {1,16}
            r"/",                                                 //    49:    48+1
            r"(?<namespace>[a-z0-9][a-z0-9\.-]{0,14})",           //    64:    49+15  {1,16}
            r"(?<name>",                                          //    64
            r"/",                                                 //    65:    64+1
            r"(?:[a-z0-9](?:[a-z0-9\.-]{0,33}[a-z0-9])?)",        //    99:    65+34  {1,34}
            r"(?:/[a-z0-9](?:[a-z0-9\.-]{0,33}[a-z0-9])?){0,24}", //   939:    99+846 {2,35}{0,24}
            r")?",                                                //   939
            r"(?<version>",                                       //   939
            r":",                                                 //   940:   939+1
            r"[1-9][0-9]{0,8}",                                   //   949:   940+9   {1,9}
            r")?",                                                //   949
            r"(?:",                                               //   949
            r"#",                                                 //   950:   949+1
            r"(?<alg>[a-z][a-z0-9]{0,7})",                        //   958:   950+8   {1,8}
            r":",                                                 //   959:   958+1
            r"(?<hash>[a-z][a-z0-9]{0,63})",                      //  1023:   959+64  {1,64}
            r")?",                                                //  1023
            r"$",                                                 //  1023
        );
        const MAX_LEN: UniqueAddrPtr = 1023;

        if s.len() > MAX_LEN as usize {
            let kind = ::std::io::ErrorKind::InvalidData;
            let error = "Address too long";
            return Err(::std::io::Error::new(kind, error));
        }

        RE.with(|re| {
            let re = re
                .get_or_init(move || ::regex::Regex::new(PAT).expect("Invalid UniqueAddr pattern"));

            let cap = match re.captures_iter(s).next() {
                Some(cap) => cap,
                None => {
                    let kind = ::std::io::ErrorKind::InvalidData;
                    let error = "Invalid address";
                    return Err(::std::io::Error::new(kind, error));
                }
            };
            let mut matches = cap.iter().skip(1);

            fn get_bool<'a>(
                matches: &mut impl Iterator<Item = Option<::regex::Match<'a>>>,
            ) -> bool {
                matches.next().unwrap().unwrap().is_empty()
            }

            fn get_len<'a>(
                matches: &mut impl Iterator<Item = Option<::regex::Match<'a>>>,
            ) -> UniqueAddrPtr {
                matches.next().unwrap().unwrap().len() as UniqueAddrPtr
            }

            fn get_len_opt<'a>(
                matches: &mut impl Iterator<Item = Option<::regex::Match<'a>>>,
            ) -> UniqueAddrPtr {
                match matches.next().unwrap() {
                    Some(m) => m.len() as UniqueAddrPtr,
                    None => 0,
                }
            }

            Ok(Self {
                data: s.into(),
                protocol: get_len(&mut matches),
                stateful: get_bool(&mut matches),
                kind: get_len(&mut matches),
                format: get_len(&mut matches),
                namespace: get_len(&mut matches),
                name: get_len_opt(&mut matches).saturating_sub(1),
                version: get_len_opt(&mut matches).saturating_sub(1),
                alg: get_len_opt(&mut matches),
                hash: get_len_opt(&mut matches),
            })
        })
    }
}

#[cfg(feature = "std")]
impl<T> ::core::str::FromStr for UniqueAddr<T>
where
    T: for<'a> From<&'a str>,
{
    type Err = ::std::io::Error;

    #[inline]
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_from(s)
    }
}

#[cfg(feature = "serde")]
impl<T> ::serde::Serialize for UniqueAddr<T>
where
    T: AsRef<str>,
{
    #[inline]
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: ::serde::Serializer,
    {
        self.as_str().serialize(serializer)
    }
}

#[cfg(feature = "serde")]
impl<'de, T> ::serde::Deserialize<'de> for UniqueAddr<T>
where
    Self: TryFrom<&'de str>,
    <Self as TryFrom<&'de str>>::Error: ::std::error::Error,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: ::serde::Deserializer<'de>,
    {
        ::serde::Deserialize::deserialize(deserializer)
            .and_then(|s: &str| s.try_into().map_err(::serde::de::Error::custom))
    }
}

impl<T> UniqueAddr<T>
where
    T: AsRef<str>,
{
    #[inline]
    pub fn as_str(&self) -> &str {
        self.as_ref()
    }

    #[inline]
    pub fn protocol(&self) -> &str {
        let len = self.protocol;
        &self.as_str()[..(len as usize)]
    }

    #[inline]
    pub const fn stateful(&self) -> bool {
        self.stateful
    }

    #[inline]
    pub fn kind(&self) -> &str {
        let len = self.kind;
        let offset = { self.protocol + 1 } + !self.stateful as UniqueAddrPtr;
        &self.as_str()[(offset as usize)..((offset + len) as usize)]
    }

    #[inline]
    pub fn format(&self) -> &str {
        let len = self.format;
        let offset = { self.protocol + 1 } + !self.stateful as UniqueAddrPtr + { self.kind + 1 };
        &self.as_str()[(offset as usize)..((offset + len) as usize)]
    }

    #[inline]
    pub fn namespace(&self) -> &str {
        let len = self.namespace;
        let offset = { self.protocol + 1 }
            + !self.stateful as UniqueAddrPtr
            + { self.kind + 1 }
            + { self.format + 1 };
        &self.as_str()[(offset as usize)..((offset + len) as usize)]
    }

    #[inline]
    pub fn name(&self) -> Option<&str> {
        let len = self.name;
        if len == 0 {
            return None;
        }
        let offset = { self.protocol + 1 }
            + !self.stateful as UniqueAddrPtr
            + { self.kind + 1 }
            + { self.format + 1 }
            + { self.namespace + 1 };
        Some(&self.as_str()[(offset as usize)..((offset + len) as usize)])
    }

    #[inline]
    pub fn version(&self) -> Option<u32> {
        self.version_str().map(|s| s.parse().unwrap())
    }

    #[inline]
    fn version_str(&self) -> Option<&str> {
        let len = self.version;
        if len == 0 {
            return None;
        }
        let offset = { self.protocol + 1 }
            + !self.stateful as UniqueAddrPtr
            + { self.kind + 1 }
            + { self.format + 1 }
            + { self.namespace + 1 }
            + if self.name == 0 { 0 } else { self.name + 1 };
        Some(&self.as_str()[(offset as usize)..((offset + len) as usize)])
    }

    #[inline]
    pub fn alg(&self) -> Option<&str> {
        let len = self.alg;
        if len == 0 {
            return None;
        }
        let offset = { self.protocol + 1 }
            + !self.stateful as UniqueAddrPtr
            + { self.kind + 1 }
            + { self.format + 1 }
            + { self.namespace + 1 }
            + if self.name == 0 { 0 } else { self.name + 1 }
            + if self.version == 0 {
                0
            } else {
                self.version + 1
            };
        Some(&self.as_str()[(offset as usize)..((offset + len) as usize)])
    }

    #[inline]
    pub fn hash(&self) -> Option<&str> {
        let len = self.hash;
        if len == 0 {
            return None;
        }
        let offset = { self.protocol + 1 }
            + !self.stateful as UniqueAddrPtr
            + { self.kind + 1 }
            + { self.format + 1 }
            + { self.namespace + 1 }
            + if self.name == 0 { 0 } else { self.name + 1 }
            + if self.version == 0 {
                0
            } else {
                self.version + 1
            }
            + { self.alg + 1 };
        Some(&self.as_str()[(offset as usize)..((offset + len) as usize)])
    }
}

#[derive(Copy, Clone, Debug, Default)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
pub enum EndpointPhase {
    Pending,
    Ready,
    Running,
    Terminated,
    #[default]
    Unknown,
}

#[derive(Clone, Debug)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub struct Endpoint {
    pub addr: UniqueAddr,

    #[cfg_attr(feature = "serde", serde(default))]
    pub phase: EndpointPhase,
}

#[derive(Clone, Debug)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(transparent))]
pub struct Language(pub String);

#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub struct Metadata {
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub language: Option<Language>,
}

#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub struct Data<T> {
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub data: Option<T>,
}

pub type BytesData = Data<Vec<u8>>;

pub type StringData = Data<String>;

#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub struct Node<T> {
    #[cfg_attr(feature = "serde", serde(flatten))]
    pub data: T,

    #[cfg_attr(feature = "serde", serde(flatten))]
    pub metadata: Metadata,

    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Vec::is_empty")
    )]
    pub sink: Vec<UniqueAddr>,

    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Vec::is_empty")
    )]
    pub src: Vec<UniqueAddr>,

    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub uid: Option<UniqueAddr>,
}

#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub struct Span {
    #[cfg_attr(feature = "serde", serde(default))]
    pub audio: BytesData,

    #[cfg_attr(feature = "serde", serde(default))]
    pub image: BytesData,

    #[cfg_attr(feature = "serde", serde(default))]
    pub text: StringData,

    #[cfg_attr(feature = "serde", serde(default))]
    pub video: BytesData,
}

#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub struct Document {
    #[cfg_attr(feature = "serde", serde(flatten))]
    pub metadata: Metadata,

    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Vec::is_empty")
    )]
    pub spans: Vec<Node<Span>>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_unique_addr() {
        let data = "http?:audio/h264/127.0.0.1:1";
        let addr: UniqueAddr = data.try_into().unwrap();
        assert_eq!(addr.protocol(), "http");
        assert_eq!(addr.kind(), "audio");
        assert_eq!(addr.format(), "h264");
        assert_eq!(addr.namespace(), "127.0.0.1");
        assert_eq!(addr.name(), None);
        assert_eq!(addr.version(), Some(1));
        assert_eq!(addr.alg(), None);
        assert_eq!(addr.hash(), None);
        assert_eq!(
            addr,
            UniqueAddr {
                data,
                protocol: 5,
                stateful: true,
                kind: 5,
                format: 4,
                namespace: 9,
                name: 4,
                version: 1,
                alg: 0,
                hash: 0,
            }
        );

        let data = "kafka?:audio/h264/namespace/name";
        let addr: UniqueAddr = data.try_into().unwrap();
        assert_eq!(addr.protocol(), "kafka");
        assert_eq!(addr.kind(), "audio");
        assert_eq!(addr.format(), "h264");
        assert_eq!(addr.namespace(), "namespace");
        assert_eq!(addr.name(), Some("name"));
        assert_eq!(addr.version(), None);
        assert_eq!(addr.alg(), None);
        assert_eq!(addr.hash(), None);
        assert_eq!(
            addr,
            UniqueAddr {
                data,
                protocol: 5,
                stateful: true,
                kind: 5,
                format: 4,
                namespace: 9,
                name: 4,
                version: 1,
                alg: 0,
                hash: 0,
            }
        );

        let data = "kafka?:audio/h264/namespace/name:1";
        let addr: UniqueAddr = data.try_into().unwrap();
        assert_eq!(addr.protocol(), "kafka");
        assert_eq!(addr.kind(), "audio");
        assert_eq!(addr.format(), "h264");
        assert_eq!(addr.namespace(), "namespace");
        assert_eq!(addr.name(), Some("name"));
        assert_eq!(addr.version(), Some(1));
        assert_eq!(addr.alg(), None);
        assert_eq!(addr.hash(), None);
        assert_eq!(
            addr,
            UniqueAddr {
                data,
                protocol: 5,
                stateful: true,
                kind: 5,
                format: 4,
                namespace: 9,
                name: 4,
                version: 1,
                alg: 0,
                hash: 0,
            }
        );

        let data = "fs:audio/h264/namespace/parent/child:1#sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let addr: UniqueAddr = data.try_into().unwrap();
        assert_eq!(addr.protocol(), "fs");
        assert_eq!(addr.kind(), "audio");
        assert_eq!(addr.format(), "h264");
        assert_eq!(addr.namespace(), "namespace");
        assert_eq!(addr.name(), Some("parent/child"));
        assert_eq!(addr.version(), Some(1));
        assert_eq!(addr.alg(), Some("sha256"));
        assert_eq!(
            addr.hash(),
            Some("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        );
        assert_eq!(
            addr,
            UniqueAddr {
                data,
                protocol: 2,
                stateful: true,
                kind: 5,
                format: 4,
                namespace: 9,
                name: 12,
                version: 1,
                alg: 0,
                hash: 0,
            }
        );
    }
}
