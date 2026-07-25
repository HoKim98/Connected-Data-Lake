use std::sync::Mutex;

use gst::{
    DebugCategory,
    glib::{self, subclass::types::ObjectSubclassExt},
};

pub(crate) trait Builder<'a> {
    type Value;

    fn default_value(self, value: Self::Value) -> Self;
}

macro_rules! impl_builders {
    { $(
        $ty:ty => $builder:ty,
    )* } => { $(
        impl<'a> Builder<'a> for $builder {
            type Value = $ty;

            #[inline]
            fn default_value(self, value: Self::Value) -> Self {
                self.default_value(value)
            }
        }
    )* };
}

impl_builders! {
    bool => glib::ParamSpecBooleanBuilder<'a>,
    i32 => glib::ParamSpecIntBuilder<'a>,
    i64 => glib::ParamSpecInt64Builder<'a>,
    u32 => glib::ParamSpecUIntBuilder<'a>,
    u64 => glib::ParamSpecUInt64Builder<'a>,
    f32 => glib::ParamSpecFloatBuilder<'a>,
    f64 => glib::ParamSpecDoubleBuilder<'a>,
}

impl<'a> Builder<'a> for glib::ParamSpecStringBuilder<'a> {
    type Value = &'a str;

    #[inline]
    fn default_value(self, value: Self::Value) -> Self {
        self.default_value(Some(value))
    }
}

pub(crate) trait Field<'a>
where
    Self: Sized,
{
    type Builder: Builder<'a, Value = Self::Default>;

    type Default;

    fn builder(name: &'a str) -> Self::Builder;

    fn parse_default(value: &'a str) -> Self;
}

macro_rules! impl_fields {
    { $(
        $ty:ty => $spec:ty => $builder:ty,
    )* } => { $(
        impl<'a> Field<'a> for $ty {
            type Builder = $builder;

            type Default = $ty;

            #[inline]
            fn builder(name: &'a str) -> Self::Builder {
                <$spec>::builder(name)
            }

            #[inline]
            fn parse_default(value: &'a str) -> Self {
                value.parse().expect("Invalid default value")
            }
        }
    )* };
}

impl_fields! {
    bool => glib::ParamSpecBoolean => glib::ParamSpecBooleanBuilder<'a>,
    i32 => glib::ParamSpecInt => glib::ParamSpecIntBuilder<'a>,
    i64 => glib::ParamSpecInt64 => glib::ParamSpecInt64Builder<'a>,
    u32 => glib::ParamSpecUInt => glib::ParamSpecUIntBuilder<'a>,
    u64 => glib::ParamSpecUInt64 => glib::ParamSpecUInt64Builder<'a>,
    f32 => glib::ParamSpecFloat => glib::ParamSpecFloatBuilder<'a>,
    f64 => glib::ParamSpecDouble => glib::ParamSpecDoubleBuilder<'a>,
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

pub(crate) trait Parser
where
    Self: Default,
{
    type Store: Store;

    fn properties() -> &'static [glib::ParamSpec];

    fn set_property(
        &mut self,
        cat: &DebugCategory,
        imp: &impl ObjectSubclassExt,
        id: usize,
        value: &glib::Value,
        pspec: &glib::ParamSpec,
    );

    fn property(&mut self, id: usize, pspec: &glib::ParamSpec) -> glib::Value;
}

pub(crate) trait Store
where
    Self: Default,
{
    fn set_property(
        &self,
        cat: &DebugCategory,
        imp: &impl ObjectSubclassExt,
        id: usize,
        value: &glib::Value,
        pspec: &glib::ParamSpec,
    );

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
