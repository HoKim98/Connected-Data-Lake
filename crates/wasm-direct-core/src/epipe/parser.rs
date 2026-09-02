extern crate alloc;

::lalrpop_util::lalrpop_mod!(grammar, "epipe/grammar.rs");

use alloc::{collections::BTreeMap, string::String, vec::Vec};
use core::{fmt, ops};

use serde::{Deserialize, Serialize, de};

// Re-exports
pub use self::grammar::{ArgsParser, SeqParser};

/// A virtual plan.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[must_use]
pub struct Plan<'input> {
    /// Plan name.
    pub kind: &'input str,
    /// Whether the plan refers to an other node.
    pub ptr: bool,
    /// Plan arguments.
    pub args: Arguments<'input>,
}

/// A dictionary of arguments.
pub type Arguments<'input> = Object<&'input str>;

/// An argument.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[must_use]
pub struct Argument<'input> {
    /// Argument key.
    pub key: &'input str,
    /// Argument value.
    pub value: Value,
}

/// A dynamic object.
#[derive(Clone, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Object<K = String, V = Value>(BTreeMap<K, V>)
where
    K: Ord;

impl<K, V> ops::Deref for Object<K, V>
where
    K: Ord,
{
    type Target = BTreeMap<K, V>;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<K, V> ops::DerefMut for Object<K, V>
where
    K: Ord,
{
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<K, V> fmt::Debug for Object<K, V>
where
    K: fmt::Debug + Ord,
    V: fmt::Debug,
{
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl<K, V> Default for Object<K, V>
where
    K: Ord,
{
    #[inline]
    fn default() -> Self {
        Self(Default::default())
    }
}

impl<K, V> Object<K, V>
where
    K: Serialize + Ord,
    V: Serialize,
{
    /// Converts it to a `JSON` object value.
    #[inline]
    pub fn to_json(&self) -> Result<::serde_json::Value, ::serde_json::Error> {
        ::serde_json::to_value(self)
    }
}

/// A dynamic value.
#[derive(Clone, Serialize)]
#[serde(untagged)]
pub enum Value {
    /// Null value
    Null,
    /// Boolean value
    Bool(bool),
    /// Arbitrary precision number
    Number(Number),
    /// Dynamic sized string
    String(String),
}

impl fmt::Debug for Value {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => "null".fmt(f),
            Self::Bool(v) => v.fmt(f),
            Self::Number(v) => v.fmt(f),
            Self::String(v) => v.fmt(f),
        }
    }
}

impl fmt::Display for Value {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => "null".fmt(f),
            Self::Bool(v) => v.fmt(f),
            Self::Number(v) => v.fmt(f),
            Self::String(v) => fmt::Debug::fmt(v, f),
        }
    }
}

macro_rules! impl_atomic_value {
    ( $ty:ty => $variant:ident ) => {
        impl From<$ty> for Value {
            #[inline]
            fn from(value: $ty) -> Self {
                Self::$variant(value)
            }
        }
    };
}

impl_atomic_value!(bool => Bool);
impl_atomic_value!(Number => Number);
impl_atomic_value!(String => String);

macro_rules! impl_atomic_integer_value {
    ( $( $ty:ty ),* ) => {
        $(
            impl From<$ty> for Value {
                #[inline]
                fn from(value: $ty) -> Self {
                    Self::Number(Number::Fixed(value.into()))
                }
            }
        )*
    };
}

impl_atomic_integer_value!(i8, i16, i32, i64, isize);
impl_atomic_integer_value!(u8, u16, u32, u64, usize);

impl From<&str> for Value {
    #[inline]
    fn from(value: &str) -> Self {
        Self::String(value.into())
    }
}

impl TryFrom<::serde_json::Value> for Value {
    type Error = ::serde_json::Error;

    fn try_from(json: ::serde_json::Value) -> Result<Self, Self::Error> {
        match json {
            ::serde_json::Value::Null => Ok(Self::Null),
            ::serde_json::Value::Bool(value) => Ok(Self::Bool(value)),
            ::serde_json::Value::Number(value) => {
                Ok(Self::Number(Number::Fixed(value)))
            }
            ::serde_json::Value::String(value) => Ok(Self::String(value)),
            ::serde_json::Value::Array(_) => {
                Err(de::Error::custom("Array type is not supported yet"))
            }
            ::serde_json::Value::Object(_) => Err(de::Error::custom(
                "Nested object type is not supported yet",
            )),
        }
    }
}

struct ValueVisitor;

macro_rules! impl_atomic_integer_deserialize {
    ( $ty:ty => $method:ident ) => {
        fn $method<E>(self, v: $ty) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(Value::Number(Number::Fixed(v.into())))
        }
    };
}

impl de::Visitor<'_> for ValueVisitor {
    type Value = Value;

    impl_atomic_integer_deserialize!(i8 => visit_i8);

    impl_atomic_integer_deserialize!(i16 => visit_i16);

    impl_atomic_integer_deserialize!(i32 => visit_i32);

    impl_atomic_integer_deserialize!(i64 => visit_i64);

    impl_atomic_integer_deserialize!(u8 => visit_u8);

    impl_atomic_integer_deserialize!(u16 => visit_u16);

    impl_atomic_integer_deserialize!(u32 => visit_u32);

    impl_atomic_integer_deserialize!(u64 => visit_u64);

    #[inline]
    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a map object")
    }

    #[inline]
    fn visit_none<E>(self) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(Value::Null)
    }

    #[inline]
    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(Value::Bool(v))
    }

    #[inline]
    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(Value::String(v.into()))
    }

    #[inline]
    fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(Value::String(v))
    }
}

impl<'de> de::Deserialize<'de> for Value {
    #[inline]
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        deserializer.deserialize_any(ValueVisitor)
    }
}

/// An arbitrary precision number.
#[derive(Clone, Serialize)]
#[serde(untagged)]
pub enum Number {
    /// An fixed precision number.
    Fixed(::serde_json::Number),
    /// An arbitrary precision number.
    Dynamic(String),
}

impl fmt::Debug for Number {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl fmt::Display for Number {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Number::Fixed(v) => v.fmt(f),
            Number::Dynamic(v) => v.fmt(f),
        }
    }
}

impl<'de> de::Deserialize<'de> for Number {
    #[inline]
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        ::serde_json::Number::deserialize(deserializer).map(Self::Fixed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pipeline_becomes_one_plan_per_stage_in_order() {
        let plans = SeqParser::new()
            .parse("src path=/var/log/a.log ! call id=3 ! sink")
            .unwrap();

        assert_eq!(plans.len(), 3);
        assert_eq!(plans[0].kind, "src");
        assert_eq!(plans[1].kind, "call");
        assert_eq!(plans[2].kind, "sink");
        assert!(plans.iter().all(|plan| !plan.ptr));
        match plans[0].args.get("path") {
            Some(Value::String(text)) => {
                assert_eq!(text.as_str(), "/var/log/a.log")
            }
            other => panic!("unexpected source path: {other:?}"),
        }
        match plans[1].args.get("id") {
            Some(Value::Number(Number::Dynamic(text))) => {
                assert_eq!(text.as_str(), "3")
            }
            other => panic!("unexpected handler identifier: {other:?}"),
        }
        assert!(plans[2].args.is_empty());
    }

    #[test]
    fn a_quoted_argument_keeps_a_stage_separator_as_data() {
        let plans = SeqParser::new().parse("src path='a!b' ! sink").unwrap();

        assert_eq!(plans.len(), 2);
        match plans[0].args.get("path") {
            Some(Value::String(text)) => assert_eq!(text.as_str(), "a!b"),
            other => panic!("unexpected source path: {other:?}"),
        }
    }

    #[test]
    fn a_reference_plan_is_marked_and_carries_no_arguments() {
        let plans = SeqParser::new().parse("src ! echo.").unwrap();

        assert_eq!(plans.len(), 2);
        assert!(!plans[0].ptr);
        assert!(plans[1].ptr);
        assert_eq!(plans[1].kind, "echo");
        assert!(plans[1].args.is_empty());
    }

    #[test]
    fn arguments_parse_on_their_own_and_reject_a_malformed_key() {
        let args = ArgsParser::new().parse("id=3, name='a b'").unwrap();

        assert_eq!(args.len(), 2);
        match args.get("name") {
            Some(Value::String(text)) => assert_eq!(text.as_str(), "a b"),
            other => panic!("unexpected name argument: {other:?}"),
        }
        assert!(ArgsParser::new().parse("Id=3").is_err());
    }
}
