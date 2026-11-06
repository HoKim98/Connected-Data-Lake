use alloc::{string::String, vec::Vec};
use core::fmt;
use serde::{
    Deserializer, Serialize, Serializer,
    de::{SeqAccess, Visitor},
};

// 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
// Text retains its original bytes; binary payloads retain their byte array.
pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<u8>, D::Error> {
    struct Bytes;
    impl<'de> Visitor<'de> for Bytes {
        type Value = Vec<u8>;

        fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
            formatter.write_str(crate::consts::BYTE_REPRESENTATION)
        }

        fn visit_str<E: serde::de::Error>(
            self,
            value: &str,
        ) -> Result<Vec<u8>, E> {
            Ok(value.as_bytes().to_vec())
        }

        fn visit_string<E: serde::de::Error>(
            self,
            value: String,
        ) -> Result<Vec<u8>, E> {
            Ok(value.into_bytes())
        }

        fn visit_seq<A: SeqAccess<'de>>(
            self,
            mut sequence: A,
        ) -> Result<Vec<u8>, A::Error> {
            let mut bytes = Vec::new();
            while let Some(byte) = sequence.next_element()? {
                bytes.push(byte);
            }
            Ok(bytes)
        }
    }
    deserializer.deserialize_any(Bytes)
}

pub(crate) fn serialize<S: Serializer>(
    bytes: &[u8],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match core::str::from_utf8(bytes) {
        Ok(text) => serializer.serialize_str(text),
        Err(_) => bytes.serialize(serializer),
    }
}
