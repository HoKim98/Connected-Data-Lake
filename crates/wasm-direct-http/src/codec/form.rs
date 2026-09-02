use alloc::{string::String, vec::Vec};
use core::str;

use serde::{
    de::{
        self, DeserializeOwned, DeserializeSeed, IntoDeserializer, Visitor,
        value::MapDeserializer,
    },
    forward_to_deserialize_any,
};

use crate::codec::Error;

#[inline]
pub(crate) fn from_str<T>(input: &str) -> Result<T, Error>
where
    T: DeserializeOwned,
{
    let pairs = Pairs::new(input.as_bytes());
    T::deserialize(Deserializer {
        inner: MapDeserializer::new(pairs),
    })
}

struct Pairs<'a> {
    input: &'a [u8],
}

impl<'a> Pairs<'a> {
    #[inline]
    const fn new(input: &'a [u8]) -> Self {
        Self { input }
    }
}

impl Iterator for Pairs<'_> {
    type Item = (Part, Part);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.input.is_empty() {
                return None;
            }

            let end = self
                .input
                .iter()
                .position(|byte| *byte == b'&')
                .unwrap_or(self.input.len());
            let pair = &self.input[..end];
            self.input = if end == self.input.len() {
                &[]
            } else {
                &self.input[end + 1..]
            };

            if pair.is_empty() {
                continue;
            }

            let split = pair
                .iter()
                .position(|byte| *byte == b'=')
                .unwrap_or(pair.len());
            let key = &pair[..split];
            let value = if split == pair.len() {
                &[]
            } else {
                &pair[split + 1..]
            };
            return Some((Part(decode(key)), Part(decode(value))));
        }
    }
}

fn decode(input: &[u8]) -> String {
    let mut output = Vec::with_capacity(input.len());
    let mut index = 0;
    while index < input.len() {
        match input[index] {
            b'+' => {
                output.push(b' ');
                index += 1;
            }
            b'%' if index + 2 < input.len() => {
                match (hex(input[index + 1]), hex(input[index + 2])) {
                    (Some(high), Some(low)) => {
                        output.push((high << 4) | low);
                        index += 3;
                    }
                    _ => {
                        output.push(b'%');
                        index += 1;
                    }
                }
            }
            byte => {
                output.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&output).into_owned()
}

#[inline]
const fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

struct Deserializer<'de> {
    inner: MapDeserializer<'de, Pairs<'de>, Error>,
}

impl<'de> de::Deserializer<'de> for Deserializer<'de> {
    type Error = Error;

    forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str
        string option bytes byte_buf unit_struct newtype_struct tuple_struct
        struct identifier tuple enum ignored_any
    }

    #[inline]
    fn deserialize_any<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.deserialize_map(visitor)
    }

    #[inline]
    fn deserialize_map<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_map(self.inner)
    }

    #[inline]
    fn deserialize_seq<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_seq(self.inner)
    }

    #[inline]
    fn deserialize_unit<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.inner.end()?;
        visitor.visit_unit()
    }
}

struct Part(String);

impl<'de> IntoDeserializer<'de, Error> for Part {
    type Deserializer = Self;

    #[inline]
    fn into_deserializer(self) -> Self::Deserializer {
        self
    }
}

macro_rules! parsed_value {
    ($($method:ident => $ty:ty),* $(,)?) => {$(
        fn $method<V>(self, visitor: V) -> Result<V::Value, Self::Error>
        where
            V: Visitor<'de>,
        {
            match self.0.parse::<$ty>() {
                Ok(value) => value.into_deserializer().$method(visitor),
                Err(error) => Err(de::Error::custom(error)),
            }
        }
    )*};
}

impl<'de> de::Deserializer<'de> for Part {
    type Error = Error;

    parsed_value! {
        deserialize_bool => bool,
        deserialize_i8 => i8,
        deserialize_i16 => i16,
        deserialize_i32 => i32,
        deserialize_i64 => i64,
        deserialize_i128 => i128,
        deserialize_u8 => u8,
        deserialize_u16 => u16,
        deserialize_u32 => u32,
        deserialize_u64 => u64,
        deserialize_u128 => u128,
        deserialize_f32 => f32,
        deserialize_f64 => f64,
    }

    forward_to_deserialize_any! {
        char str string unit bytes byte_buf unit_struct tuple_struct struct
        identifier tuple ignored_any seq map
    }

    #[inline]
    fn deserialize_any<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_string(self.0)
    }

    #[inline]
    fn deserialize_option<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_some(self)
    }

    #[inline]
    fn deserialize_enum<V>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_enum(ValueEnumAccess(self.0))
    }

    #[inline]
    fn deserialize_newtype_struct<V>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_newtype_struct(self)
    }
}

struct ValueEnumAccess(String);

impl<'de> de::EnumAccess<'de> for ValueEnumAccess {
    type Error = Error;
    type Variant = UnitOnlyVariantAccess;

    #[inline]
    fn variant_seed<V>(
        self,
        seed: V,
    ) -> Result<(V::Value, Self::Variant), Self::Error>
    where
        V: DeserializeSeed<'de>,
    {
        let variant = seed.deserialize(Part(self.0))?;
        Ok((variant, UnitOnlyVariantAccess))
    }
}

struct UnitOnlyVariantAccess;

impl<'de> de::VariantAccess<'de> for UnitOnlyVariantAccess {
    type Error = Error;

    #[inline]
    fn unit_variant(self) -> Result<(), Self::Error> {
        Ok(())
    }

    #[inline]
    fn newtype_variant_seed<T>(self, _seed: T) -> Result<T::Value, Self::Error>
    where
        T: DeserializeSeed<'de>,
    {
        Err(de::Error::custom("expected unit variant"))
    }

    #[inline]
    fn tuple_variant<V>(
        self,
        _len: usize,
        _visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        Err(de::Error::custom("expected unit variant"))
    }

    #[inline]
    fn struct_variant<V>(
        self,
        _fields: &'static [&'static str],
        _visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        Err(de::Error::custom("expected unit variant"))
    }
}

#[cfg(test)]
mod tests {
    use alloc::{format, string::String, vec::Vec};

    use cdl_model_s3::api::list_objects_v2::Delimiter;
    use serde::Deserialize;

    #[derive(Debug, Deserialize, PartialEq, Eq)]
    struct Query {
        flag: Flag,
        name: String,
        number: u64,
    }

    #[derive(Debug, Deserialize, PartialEq, Eq)]
    enum Flag {
        #[serde(rename = "")]
        Present,
    }

    #[test]
    fn decodes_form_pairs() {
        let input = "flag&name=a+b%2Fc%ZZ&number=42";
        let value: Query = crate::codec::form::from_str(input).unwrap();
        assert_eq!(
            value,
            Query {
                flag: Flag::Present,
                name: "a b/c%ZZ".into(),
                number: 42,
            }
        );
    }

    #[test]
    fn matches_oracle_for_every_encoded_byte() {
        for byte in 0u8..=u8::MAX {
            let input = format!("value=%{byte:02X}");
            let ours =
                crate::codec::form::from_str::<Vec<(String, String)>>(&input)
                    .unwrap();
            let oracle =
                ::serde_urlencoded::from_str::<Vec<(String, String)>>(&input)
                    .unwrap();
            assert_eq!(ours, oracle, "byte {byte:#04x}");
        }
    }

    #[test]
    fn matches_oracle_for_pair_boundaries_and_lossy_utf8() {
        for input in [
            "",
            "&",
            "&&",
            "a",
            "a=",
            "=b",
            "a=b=c",
            "a=1&a=2",
            "a+b=c+d",
            "a=%",
            "a=%0",
            "a=%GG",
            "a=%ff",
            "a=%C3%A9",
            "a=%F0%9F%A6%80",
            "a=%C3%28",
        ] {
            let ours =
                crate::codec::form::from_str::<Vec<(String, String)>>(input)
                    .unwrap();
            let oracle =
                ::serde_urlencoded::from_str::<Vec<(String, String)>>(input)
                    .unwrap();
            assert_eq!(ours, oracle, "input {input:?}");
        }
    }

    #[test]
    fn matches_oracle_for_defaults_enums_and_errors() {
        #[derive(Debug, Default, Deserialize, PartialEq, Eq)]
        enum Empty {
            #[default]
            #[serde(rename = "")]
            Present,
        }

        #[derive(Debug, Deserialize, PartialEq, Eq)]
        #[serde(rename_all = "kebab-case")]
        struct S3Query {
            #[serde(default)]
            delete: Option<Empty>,
            #[serde(default)]
            prefix: Option<String>,
        }

        for input in ["", "delete", "delete=&prefix=a+b", "prefix=%2Fkey"] {
            let ours = crate::codec::form::from_str::<S3Query>(input);
            let oracle = ::serde_urlencoded::from_str::<S3Query>(input);
            assert_eq!(ours.as_ref().ok(), oracle.as_ref().ok());
            assert_eq!(ours.is_err(), oracle.is_err());
        }

        #[derive(Debug, Deserialize)]
        #[expect(
            dead_code,
            reason = "the decoder writes these fields and the test asserts the shape parses"
        )]
        struct One {
            value: String,
        }

        assert_eq!(
            crate::codec::form::from_str::<One>("value=1&value=2").is_err(),
            ::serde_urlencoded::from_str::<One>("value=1&value=2").is_err(),
        );
    }

    #[derive(Debug, Default, Deserialize)]
    enum ListType {
        #[default]
        #[serde(rename = "2")]
        V2,
    }

    #[derive(Debug, Default, Deserialize)]
    enum EmptyRequest {
        #[default]
        #[serde(rename = "")]
        Request,
    }

    #[derive(Debug, Default, Deserialize)]
    #[serde(rename_all = "snake_case")]
    enum EncodingType {
        #[default]
        #[serde(rename = "")]
        None,
        Url,
    }

    #[derive(Debug, Default, Deserialize)]
    #[serde(rename_all = "snake_case")]
    enum Versions {
        #[default]
        #[serde(rename = "")]
        None,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "kebab-case")]
    #[expect(
        dead_code,
        reason = "the decoder writes these fields and the test asserts the shape parses"
    )]
    struct BucketGetQuery {
        #[serde(default)]
        delimiter: Delimiter,
        #[serde(default)]
        encoding_type: EncodingType,
        #[serde(default)]
        list_type: ListType,
        #[serde(default)]
        location: Option<EmptyRequest>,
        #[serde(default)]
        object_lock: Option<EmptyRequest>,
        #[serde(default)]
        prefix: Option<String>,
        #[serde(default)]
        versioning: Option<EmptyRequest>,
        #[serde(default)]
        versions: Versions,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "kebab-case")]
    #[expect(
        dead_code,
        reason = "the decoder writes these fields and the test asserts the shape parses"
    )]
    struct UploadsQuery {
        #[serde(default)]
        uploads: Option<EmptyRequest>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "kebab-case")]
    #[expect(
        dead_code,
        reason = "the decoder writes these fields and the test asserts the shape parses"
    )]
    struct DeleteQuery {
        #[serde(default)]
        delete: Option<EmptyRequest>,
    }

    fn assert_query<T>(input: &str)
    where
        T: ::core::fmt::Debug + ::serde::de::DeserializeOwned,
    {
        let ours = crate::codec::form::from_str::<T>(input);
        let oracle = ::serde_urlencoded::from_str::<T>(input);
        assert_eq!(ours.is_ok(), oracle.is_ok(), "input {input:?}");
        if let (Ok(ours), Ok(oracle)) = (ours, oracle) {
            assert_eq!(
                format!("{ours:?}"),
                format!("{oracle:?}"),
                "input {input:?}",
            );
        }
    }

    #[test]
    fn matches_every_unchanged_s3_query_shape() {
        for input in [
            "",
            "list-type=2",
            "delimiter=%2F&encoding-type=url&list-type=2&prefix=a%2Fb&versions=",
            "location",
            "location=",
            "object-lock",
            "object-lock=",
            "versioning",
            "versioning=",
            "prefix=a+b%2Fc%26d",
            "unknown=value&list-type=2",
            "delimiter=&encoding-type=&list-type=2&versions=",
            "list-type=1",
            "delimiter=%5C",
            "encoding-type=URL",
            "prefix=first&prefix=second",
            "location=value",
            "object-lock=value",
            "versioning=value",
        ] {
            assert_query::<BucketGetQuery>(input);
        }

        for input in [
            "",
            "uploads",
            "uploads=",
            "uploads=value",
            "uploads&uploads",
        ] {
            assert_query::<UploadsQuery>(input);
        }
        for input in ["", "delete", "delete=", "delete=value", "delete&delete"]
        {
            assert_query::<DeleteQuery>(input);
        }
    }
}
