extern crate alloc;

use alloc::vec::Vec;

use serde::Serialize;

use crate::result::Result;

/// A set of supported serde types.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FileType {
    #[cfg(feature = "serde-json")]
    Json,
    #[cfg(feature = "serde-xml")]
    Xml,
}

/// A data structure that can be serialized into any data format supported by
/// Serde.
#[expect(
    async_fn_in_trait,
    reason = "the returned future is awaited on the thread that made \
              it, so the absent `Send` bound is the intent"
)]
pub trait BytesSerialize: Serialize {
    /// Encodes the data into bytes.
    #[inline]
    async fn to_bytes(&self, ty: FileType) -> Result<Vec<u8>> {
        match ty {
            #[cfg(feature = "serde-json")]
            FileType::Json => self.to_json_bytes().await,
            #[cfg(feature = "serde-xml")]
            FileType::Xml => self.to_xml_bytes().await,
        }
    }

    /// Encodes the data into `JSON` bytes.
    #[cfg(feature = "serde-json")]
    #[inline]
    async fn to_json_bytes(&self) -> Result<Vec<u8>> {
        let encoded = ::serde_json::to_vec(self)?;
        Ok(encoded)
    }

    /// Encodes the data into `XML` bytes.
    #[cfg(feature = "serde-xml")]
    #[inline]
    async fn to_xml_bytes(&self) -> Result<Vec<u8>> {
        let encoded = ::quick_xml::se::to_string(self)?;
        Ok(encoded.into_bytes())
    }
}

impl<T> BytesSerialize for T where T: Serialize + ?Sized {}

/// A data structure that can be deserialized from the deserializer.
#[expect(
    async_fn_in_trait,
    reason = "the returned future is awaited on the thread that made \
              it, so the absent `Send` bound is the intent"
)]
pub trait BytesDeserialize {
    /// Decodes a data from bytes.
    #[inline]
    async fn parse_bytes<T>(&self, ty: FileType) -> Result<T>
    where
        T: ::serde::de::DeserializeOwned,
    {
        match ty {
            #[cfg(feature = "serde-json")]
            FileType::Json => self.parse_json_bytes().await,
            #[cfg(feature = "serde-xml")]
            FileType::Xml => self.parse_xml_bytes().await,
        }
    }

    /// Decodes a data from `JSON` bytes.
    #[cfg(feature = "serde-json")]
    async fn parse_json_bytes<'de, T>(&'de self) -> Result<T>
    where
        T: ::serde::Deserialize<'de>;

    /// Decodes a data from `XML` bytes.
    #[cfg(feature = "serde-xml")]
    async fn parse_xml_bytes<T>(&self) -> Result<T>
    where
        T: ::serde::de::DeserializeOwned;
}

impl BytesDeserialize for [u8] {
    #[cfg(feature = "serde-json")]
    #[inline]
    async fn parse_json_bytes<'de, T>(&'de self) -> Result<T>
    where
        T: ::serde::Deserialize<'de>,
    {
        let value = ::serde_json::from_slice(self)?;
        Ok(value)
    }

    #[cfg(feature = "serde-xml")]
    #[inline]
    async fn parse_xml_bytes<T>(&self) -> Result<T>
    where
        T: ::serde::de::DeserializeOwned,
    {
        let value = ::quick_xml::de::from_reader(self)?;
        Ok(value)
    }
}

impl BytesDeserialize for Vec<u8> {
    #[cfg(feature = "serde-json")]
    #[inline]
    async fn parse_json_bytes<'de, T>(&'de self) -> Result<T>
    where
        T: ::serde::Deserialize<'de>,
    {
        self.as_slice().parse_json_bytes().await
    }

    #[cfg(feature = "serde-xml")]
    #[inline]
    async fn parse_xml_bytes<T>(&self) -> Result<T>
    where
        T: ::serde::de::DeserializeOwned,
    {
        self.as_slice().parse_xml_bytes().await
    }
}
