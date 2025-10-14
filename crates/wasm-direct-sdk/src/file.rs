use alloc::vec::Vec;
#[cfg(feature = "serde-json")]
use serde::Deserialize;
use serde::{Serialize, de::DeserializeOwned};
use wasm_direct_bindgen_sdk::bindings::{
    core::{error::Error, filesystem::File},
    proto,
};

#[cfg(feature = "serde-json")]
fn error_json(error: ::serde_json::Error) -> Error {
    use alloc::string::ToString;
    use serde_json::error::Category;
    use wasm_direct_bindgen_sdk::bindings::core::error::{ErrorKind, IoErrorKind};

    Error {
        kind: match error.classify() {
            Category::Io => ErrorKind::Io(error.io_error_kind().unwrap().into()),
            Category::Data | Category::Syntax => ErrorKind::Io(IoErrorKind::InvalidData),
            Category::Eof => ErrorKind::Io(IoErrorKind::UnexpectedEof),
        },
        message: Some(error.to_string()),
    }
}

#[cfg(feature = "serde-xml")]
fn error_xml_ser(error: ::quick_xml::SeError) -> Error {
    use alloc::string::ToString;
    use wasm_direct_bindgen_sdk::bindings::core::error::{ErrorKind, IoErrorKind};

    Error {
        kind: match error {
            quick_xml::SeError::Io(ref error) => return (&**error).into(),
            quick_xml::SeError::Custom(_)
            | quick_xml::SeError::Fmt(_)
            | quick_xml::SeError::NonEncodable(_)
            | quick_xml::SeError::Unsupported(_) => ErrorKind::Io(IoErrorKind::InvalidData),
        },
        message: Some(error.to_string()),
    }
}

#[cfg(feature = "serde-xml")]
fn error_xml_de(error: ::quick_xml::DeError) -> Error {
    use alloc::string::ToString;
    use wasm_direct_bindgen_sdk::bindings::core::error::{ErrorKind, IoErrorKind};

    Error {
        kind: match error {
            ::quick_xml::DeError::InvalidXml(ref error) => match error {
                ::quick_xml::Error::Io(error) => return (&**error).into(),
                _ => ErrorKind::Io(IoErrorKind::InvalidData),
            },
            ::quick_xml::DeError::Custom(_)
            | ::quick_xml::DeError::KeyNotRead
            | ::quick_xml::DeError::UnexpectedStart(_) => ErrorKind::Io(IoErrorKind::InvalidData),
            ::quick_xml::DeError::UnexpectedEof => ErrorKind::Io(IoErrorKind::UnexpectedEof),
        },
        message: Some(error.to_string()),
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FileType {
    #[cfg(feature = "serde-json")]
    Json,
    #[cfg(feature = "serde-xml")]
    Xml,
}

pub trait BytesSerialize
where
    Self: Serialize,
{
    #[inline]
    fn to_bytes(&self, ty: FileType) -> Result<Vec<u8>, Error> {
        match ty {
            #[cfg(feature = "serde-json")]
            FileType::Json => self.to_json_bytes(),
            #[cfg(feature = "serde-xml")]
            FileType::Xml => self.to_xml_bytes(),
        }
    }

    #[cfg(feature = "serde-json")]
    #[inline]
    fn to_json_bytes(&self) -> Result<Vec<u8>, Error> {
        ::serde_json::to_vec(self).map_err(error_json)
    }

    #[cfg(feature = "serde-xml")]
    #[inline]
    fn to_xml_bytes(&self) -> Result<Vec<u8>, Error> {
        match ::quick_xml::se::to_string(self) {
            Ok(s) => Ok(s.into_bytes()),
            Err(error) => Err(error_xml_ser(error)),
        }
    }
}

impl<T> BytesSerialize for T where T: ?Sized + Serialize {}

pub trait FileSerialize
where
    Self: BytesSerialize,
{
    #[inline]
    fn to_file(&self, ty: FileType) -> Result<File, Error> {
        Ok(File::from_bytes(&self.to_bytes(ty)?))
    }

    #[cfg(feature = "serde-json")]
    #[inline]
    fn to_json_file(&self) -> Result<File, Error> {
        Ok(File::from_bytes(&self.to_json_bytes()?))
    }
}

impl<T> FileSerialize for T where T: BytesSerialize {}

pub trait HttpSerialize {
    fn with_body<T>(self, body: &T, ty: FileType) -> Result<Self, Error>
    where
        Self: Sized,
        T: ?Sized + Serialize;
}

impl HttpSerialize for proto::http::Response {
    #[inline]
    fn with_body<T>(self, body: &T, ty: FileType) -> Result<Self, Error>
    where
        T: ?Sized + Serialize,
    {
        self.body(body.to_file(ty)?)?;
        Ok(self)
    }
}

pub trait BytesDeserialize {
    #[inline]
    fn parse_bytes<T>(&self, ty: FileType) -> Result<T, Error>
    where
        T: DeserializeOwned,
    {
        match ty {
            #[cfg(feature = "serde-json")]
            FileType::Json => self.parse_json_bytes(),
            #[cfg(feature = "serde-xml")]
            FileType::Xml => self.parse_xml_bytes(),
        }
    }

    #[cfg(feature = "serde-json")]
    fn parse_json_bytes<'de, T>(&'de self) -> Result<T, Error>
    where
        T: Deserialize<'de>;

    #[cfg(feature = "serde-xml")]
    fn parse_xml_bytes<T>(&self) -> Result<T, Error>
    where
        T: DeserializeOwned;
}

impl BytesDeserialize for [u8] {
    #[cfg(feature = "serde-json")]
    #[inline]
    fn parse_json_bytes<'de, T>(&'de self) -> Result<T, Error>
    where
        T: Deserialize<'de>,
    {
        ::serde_json::from_slice(self).map_err(error_json)
    }

    #[cfg(feature = "serde-xml")]
    #[inline]
    fn parse_xml_bytes<T>(&self) -> Result<T, Error>
    where
        T: DeserializeOwned,
    {
        ::quick_xml::de::from_reader(self).map_err(error_xml_de)
    }
}

impl BytesDeserialize for Vec<u8> {
    #[cfg(feature = "serde-json")]
    #[inline]
    fn parse_json_bytes<'de, T>(&'de self) -> Result<T, Error>
    where
        T: Deserialize<'de>,
    {
        self.as_slice().parse_json_bytes()
    }

    #[cfg(feature = "serde-xml")]
    #[inline]
    fn parse_xml_bytes<T>(&self) -> Result<T, Error>
    where
        T: DeserializeOwned,
    {
        self.as_slice().parse_xml_bytes()
    }
}

pub trait FileDeserialize {
    fn parse_file<T>(&self, ty: FileType) -> Result<T, Error>
    where
        T: DeserializeOwned;

    #[cfg(feature = "serde-json")]
    fn parse_json_file<T>(&self) -> Result<T, Error>
    where
        T: DeserializeOwned;

    #[cfg(feature = "serde-xml")]
    fn parse_xml_file<T>(&self) -> Result<T, Error>
    where
        T: DeserializeOwned;
}

impl FileDeserialize for File {
    #[inline]
    fn parse_file<T>(&self, ty: FileType) -> Result<T, Error>
    where
        T: DeserializeOwned,
    {
        self.read_to_end()?.parse_bytes(ty)
    }

    #[cfg(feature = "serde-json")]
    #[inline]
    fn parse_json_file<T>(&self) -> Result<T, Error>
    where
        T: DeserializeOwned,
    {
        self.read_to_end()?.parse_json_bytes()
    }

    #[cfg(feature = "serde-xml")]
    #[inline]
    fn parse_xml_file<T>(&self) -> Result<T, Error>
    where
        T: DeserializeOwned,
    {
        self.read_to_end()?.parse_xml_bytes()
    }
}

pub trait HttpDeserialize {
    fn parse_body<T>(&self, ty: FileType) -> Result<T, Error>
    where
        T: DeserializeOwned;
}

impl HttpDeserialize for proto::http::Request {
    #[inline]
    fn parse_body<T>(&self, ty: FileType) -> Result<T, Error>
    where
        T: DeserializeOwned,
    {
        let body = self.body()?;
        body.parse_file(ty)
    }
}
