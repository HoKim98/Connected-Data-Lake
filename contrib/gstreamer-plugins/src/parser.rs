//! Element properties out of a struct's fields, the traits the `Parser`
//! derive implements and calls.

use std::sync::Mutex;

use gst::{
    DebugCategory,
    glib::{self, subclass::types::ObjectSubclassExt},
};

/// A property spec builder that takes a default value.
pub(crate) trait Builder<'a> {
    /// The type of the default value.
    type Value;

    /// Sets the default value of the property.
    fn default_value(self, value: Self::Value) -> Self;
}

/// A field type that becomes one property.
pub(crate) trait Field<'a>
where
    Self: Sized,
{
    /// The spec builder of the property.
    type Builder: Builder<'a, Value = Self::Default>;

    /// The type of the default value.
    type Default;

    /// Starts the spec of the property `name`.
    fn builder(name: &'a str) -> Self::Builder;

    /// Parses a default value out of its text.
    fn parse_default(value: &'a str) -> Self;
}

/// Implements [`Builder`] for each spec builder and [`Field`] for each value
/// type, one table row per type naming the `glib` spec and its builder.
pub(crate) macro impl_fields {
    { $(
        $ty:ty => $spec:ident => $builder:ident,
    )* } => { $(
        impl<'a> Builder<'a> for glib::$builder<'a> {
            type Value = $ty;

            #[inline]
            fn default_value(self, value: Self::Value) -> Self {
                self.default_value(value)
            }
        }

        impl<'a> Field<'a> for $ty {
            type Builder = glib::$builder<'a>;

            type Default = $ty;

            #[inline]
            fn builder(name: &'a str) -> Self::Builder {
                glib::$spec::builder(name)
            }

            #[inline]
            fn parse_default(value: &'a str) -> Self {
                value
                    .parse()
                    .expect("a default value parses as its field type")
            }
        }
    )* },
}

impl_fields! {
    bool => ParamSpecBoolean => ParamSpecBooleanBuilder,
    i32 => ParamSpecInt => ParamSpecIntBuilder,
    i64 => ParamSpecInt64 => ParamSpecInt64Builder,
    u32 => ParamSpecUInt => ParamSpecUIntBuilder,
    u64 => ParamSpecUInt64 => ParamSpecUInt64Builder,
    f32 => ParamSpecFloat => ParamSpecFloatBuilder,
    f64 => ParamSpecDouble => ParamSpecDoubleBuilder,
}

impl<'a> Builder<'a> for glib::ParamSpecStringBuilder<'a> {
    type Value = &'a str;

    #[inline]
    fn default_value(self, value: Self::Value) -> Self {
        self.default_value(Some(value))
    }
}

impl<'a> Field<'a> for &'a str {
    type Builder = glib::ParamSpecStringBuilder<'a>;
    type Default = &'a str;

    #[inline]
    fn builder(name: &'a str) -> Self::Builder {
        glib::ParamSpecString::builder(name)
    }

    #[inline]
    fn parse_default(value: &'a str) -> Self {
        value
    }
}

impl<'a> Field<'a> for String {
    type Builder = <&'a str as Field<'a>>::Builder;
    type Default = <&'a str as Field<'a>>::Default;

    #[inline]
    fn builder(name: &'a str) -> Self::Builder {
        <&'a str as Field<'a>>::builder(name)
    }

    #[inline]
    fn parse_default(value: &'a str) -> Self {
        value.into()
    }
}

/// A struct whose fields are the properties of one element.
pub(crate) trait Parser
where
    Self: Default,
{
    /// Where an element keeps the struct between property calls.
    type Store: Store;

    /// The specs of every property.
    fn properties() -> &'static [glib::ParamSpec];

    /// Writes one property.
    fn set_property(
        &mut self,
        cat: &DebugCategory,
        imp: &impl ObjectSubclassExt,
        id: usize,
        value: &glib::Value,
        pspec: &glib::ParamSpec,
    );

    /// Reads one property.
    fn property(&mut self, id: usize, pspec: &glib::ParamSpec) -> glib::Value;
}

/// The shared home of a [`Parser`] struct inside an element.
pub(crate) trait Store
where
    Self: Default,
{
    /// Writes one property.
    fn set_property(
        &self,
        cat: &DebugCategory,
        imp: &impl ObjectSubclassExt,
        id: usize,
        value: &glib::Value,
        pspec: &glib::ParamSpec,
    );

    /// Reads one property.
    fn property(&self, id: usize, pspec: &glib::ParamSpec) -> glib::Value;
}

impl<T> Store for Mutex<T>
where
    T: Parser,
{
    #[inline]
    fn set_property(
        &self,
        cat: &DebugCategory,
        imp: &impl ObjectSubclassExt,
        id: usize,
        value: &glib::Value,
        pspec: &glib::ParamSpec,
    ) {
        self.lock()
            .unwrap()
            .set_property(cat, imp, id, value, pspec)
    }

    #[inline]
    fn property(&self, id: usize, pspec: &glib::ParamSpec) -> glib::Value {
        self.lock().unwrap().property(id, pspec)
    }
}
