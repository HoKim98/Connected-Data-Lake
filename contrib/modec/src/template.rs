//! The original modec strict template and condition evaluator.

use alloc::string::String;

use minijinja::{Environment, Error, ErrorKind, UndefinedBehavior};
use serde_json::Value;

/// Missing values keep MiniJinja's strict behavior in both templates and
/// conditions; a failed condition is never treated as authorization.
pub fn environment() -> Environment<'static> {
    let mut environment = Environment::new();
    environment.set_undefined_behavior(UndefinedBehavior::Strict);
    environment
}

pub fn render(body: &str, context: &Value) -> Result<String, Error> {
    environment()
        .template_from_str(body)?
        .render(value(context)?)
}

pub fn condition(expression: &str, context: &Value) -> Result<bool, Error> {
    environment()
        .compile_expression(expression)?
        .eval(value(context)?)
        .map(|value| value.is_true())
}

/// The same typed conversions as MiniJinja's ValueVisitor. Handle JSON numbers
/// explicitly: arbitrary_precision exposes an internal map when serialized,
/// and also when deserializing a non-canonical numeric spelling such as 1e3.
pub(crate) fn value(context: &Value) -> Result<minijinja::Value, Error> {
    use minijinja::Value as TemplateValue;
    match context {
        Value::Null => Ok(TemplateValue::from(())),
        Value::Bool(value) => Ok(TemplateValue::from(*value)),
        Value::String(value) => Ok(TemplateValue::from(value.as_str())),
        Value::Number(value) => value
            .as_i64()
            .map(TemplateValue::from)
            .or_else(|| value.as_u64().map(TemplateValue::from))
            .or_else(|| value.as_i128().map(TemplateValue::from))
            .or_else(|| value.as_u128().map(TemplateValue::from))
            .or_else(|| {
                value
                    .as_f64()
                    .filter(|value| value.is_finite())
                    .map(TemplateValue::from)
            })
            .ok_or_else(|| {
                Error::new(
                    ErrorKind::InvalidOperation,
                    "JSON number exceeds the template numeric range",
                )
            }),
        Value::Array(values) => values.iter().map(value).collect(),
        Value::Object(values) => values
            .iter()
            .map(|(key, item)| Ok((key.as_str(), value(item)?)))
            .collect(),
    }
}
