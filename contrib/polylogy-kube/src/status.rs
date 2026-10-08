//! `metav1.Status`: the body of every failed request and of a few
//! successful deletes.

use alloc::{
    borrow::ToOwned,
    string::{String, ToString},
};

use serde_json::{Map, Value, json};
use wasm_direct_core::error::{Error, ErrorKind};

/// A failed request.
#[derive(Clone, Debug)]
pub struct ApiError {
    pub code: u16,
    pub reason: &'static str,
    pub message: String,
    /// `details`: the kind (plural), the name and the group.
    pub kind: String,
    pub name: String,
    pub group: String,
}

/// The result of one API step.
pub type ApiResult<T> = core::result::Result<T, ApiError>;

impl ApiError {
    pub fn new(
        code: u16,
        reason: &'static str,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code,
            reason,
            message: message.into(),
            kind: String::new(),
            name: String::new(),
            group: String::new(),
        }
    }

    /// Adds `details`.
    pub fn about(mut self, group: &str, kind: &str, name: &str) -> Self {
        group.clone_into(&mut self.group);
        kind.clone_into(&mut self.kind);
        name.clone_into(&mut self.name);
        self
    }

    pub fn not_found(group: &str, plural: &str, name: &str) -> Self {
        let resource = qualified(group, plural);
        Self::new(
            404,
            "NotFound",
            alloc::format!("{resource} \"{name}\" not found"),
        )
        .about(group, plural, name)
    }

    pub fn already_exists(group: &str, plural: &str, name: &str) -> Self {
        let resource = qualified(group, plural);
        Self::new(
            409,
            "AlreadyExists",
            alloc::format!("{resource} \"{name}\" already exists"),
        )
        .about(group, plural, name)
    }

    pub fn conflict(group: &str, plural: &str, name: &str) -> Self {
        let resource = qualified(group, plural);
        Self::new(
            409,
            "Conflict",
            alloc::format!(
                "Operation cannot be fulfilled on {resource} \"{name}\": the object has been modified; please apply your changes to the newest version and try again"
            ),
        )
        .about(group, plural, name)
    }

    pub fn invalid(
        group: &str,
        kind: &str,
        name: &str,
        message: impl Into<String>,
    ) -> Self {
        let message = message.into();
        Self::new(
            422,
            "Invalid",
            alloc::format!("{kind} \"{name}\" is invalid: {message}"),
        )
        .about(group, kind, name)
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(400, "BadRequest", message)
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(403, "Forbidden", message)
    }

    pub fn method(message: impl Into<String>) -> Self {
        Self::new(405, "MethodNotAllowed", message)
    }

    pub fn gone(message: impl Into<String>) -> Self {
        Self::new(410, "Expired", message)
    }

    pub fn media(message: impl Into<String>) -> Self {
        Self::new(415, "UnsupportedMediaType", message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(500, "InternalError", message)
    }

    /// The `metav1.Status` object.
    pub fn status(&self) -> Value {
        let mut status = Map::new();
        status.insert("kind".to_string(), json!("Status"));
        status.insert("apiVersion".to_string(), json!("v1"));
        status.insert("metadata".to_string(), json!({}));
        status.insert("status".to_string(), json!("Failure"));
        status
            .insert("message".to_string(), Value::String(self.message.clone()));
        status.insert("reason".to_string(), json!(self.reason));
        if !self.kind.is_empty() || !self.name.is_empty() {
            let mut details = Map::new();
            if !self.name.is_empty() {
                details.insert(
                    "name".to_string(),
                    Value::String(self.name.clone()),
                );
            }
            if !self.group.is_empty() {
                details.insert(
                    "group".to_string(),
                    Value::String(self.group.clone()),
                );
            }
            if !self.kind.is_empty() {
                details.insert(
                    "kind".to_string(),
                    Value::String(self.kind.clone()),
                );
            }
            status.insert("details".to_string(), Value::Object(details));
        }
        status.insert("code".to_string(), json!(self.code));
        Value::Object(status)
    }
}

impl From<Error> for ApiError {
    fn from(error: Error) -> Self {
        let code = match error.kind() {
            ErrorKind::NotFound => 404,
            ErrorKind::AlreadyExists => 409,
            ErrorKind::InvalidInput | ErrorKind::InvalidData => 400,
            ErrorKind::PermissionDenied => 403,
            ErrorKind::TimedOut => 504,
            _ => 500,
        };
        let reason = match code {
            404 => "NotFound",
            409 => "AlreadyExists",
            400 => "BadRequest",
            403 => "Forbidden",
            504 => "Timeout",
            _ => "InternalError",
        };
        Self::new(
            code,
            reason,
            alloc::format!("the API store answers: {error}"),
        )
    }
}

impl From<serde_json::Error> for ApiError {
    fn from(error: serde_json::Error) -> Self {
        Self::bad_request(alloc::format!("the body is malformed JSON: {error}"))
    }
}

/// `plural.group`, or the plural of the core group.
pub fn qualified(group: &str, plural: &str) -> String {
    if group.is_empty() {
        plural.to_owned()
    } else {
        alloc::format!("{plural}.{group}")
    }
}

/// The `Status` a successful delete of a collection or a gone object
/// answers.
pub fn success(group: &str, plural: &str, name: &str, uid: &str) -> Value {
    json!({
        "kind": "Status",
        "apiVersion": "v1",
        "metadata": {},
        "status": "Success",
        "details": { "name": name, "group": group, "kind": plural, "uid": uid },
    })
}
