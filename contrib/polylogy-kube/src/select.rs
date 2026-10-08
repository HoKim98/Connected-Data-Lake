//! Label selectors (`a=b,c!=d,e in (x,y),f notin (z),g,!h`), field selectors
//! (`metadata.name=x,spec.nodeName!=y`) and `metav1.LabelSelector` objects.

use alloc::{
    borrow::ToOwned,
    string::{String, ToString},
    vec::Vec,
};

use serde_json::Value;

use crate::json;

/// One requirement of a selector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Requirement {
    Equals(String, String),
    NotEquals(String, String),
    In(String, Vec<String>),
    NotIn(String, Vec<String>),
    Exists(String),
    Absent(String),
    Greater(String, i64),
    Less(String, i64),
}

impl Requirement {
    fn holds(&self, lookup: &dyn Fn(&str) -> Option<String>) -> bool {
        match self {
            Self::Equals(key, value) => {
                lookup(key).as_deref() == Some(value.as_str())
            }
            Self::NotEquals(key, value) => {
                lookup(key).as_deref() != Some(value.as_str())
            }
            Self::In(key, values) => {
                lookup(key).is_some_and(|found| values.contains(&found))
            }
            Self::NotIn(key, values) => {
                lookup(key).is_none_or(|found| !values.contains(&found))
            }
            Self::Exists(key) => lookup(key).is_some(),
            Self::Absent(key) => lookup(key).is_none(),
            Self::Greater(key, bound) => lookup(key)
                .and_then(|found| found.parse::<i64>().ok())
                .is_some_and(|found| found > *bound),
            Self::Less(key, bound) => lookup(key)
                .and_then(|found| found.parse::<i64>().ok())
                .is_some_and(|found| found < *bound),
        }
    }
}

/// A conjunction of requirements; the empty selector matches everything.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Selector {
    pub requirements: Vec<Requirement>,
    /// A `metav1.LabelSelector` that matches nothing (`null` in a set-based
    /// selector of a workload means everything; an absent one, nothing).
    pub nothing: bool,
}

impl Selector {
    /// Whether the selector matches every object.
    pub fn is_empty(&self) -> bool {
        self.requirements.is_empty() && !self.nothing
    }

    /// Parses the label selector text of a query.
    pub fn labels(text: &str) -> Option<Self> {
        let mut requirements = Vec::new();
        for term in split_terms(text) {
            let term = term.trim();
            if term.is_empty() {
                continue;
            }
            requirements.push(parse_label(term)?);
        }
        Some(Self {
            requirements,
            nothing: false,
        })
    }

    /// Parses the field selector text of a query.
    pub fn fields(text: &str) -> Option<Self> {
        let mut requirements = Vec::new();
        for term in text.split(',') {
            let term = term.trim();
            if term.is_empty() {
                continue;
            }
            let requirement = if let Some((key, value)) = term.split_once("!=")
            {
                Requirement::NotEquals(
                    key.trim().to_owned(),
                    value.trim().to_owned(),
                )
            } else if let Some((key, value)) = term.split_once("==") {
                Requirement::Equals(
                    key.trim().to_owned(),
                    value.trim().to_owned(),
                )
            } else if let Some((key, value)) = term.split_once('=') {
                Requirement::Equals(
                    key.trim().to_owned(),
                    value.trim().to_owned(),
                )
            } else {
                return None;
            };
            requirements.push(requirement);
        }
        Some(Self {
            requirements,
            nothing: false,
        })
    }

    /// Reads a `metav1.LabelSelector` (`matchLabels` and
    /// `matchExpressions`).
    pub fn from_object(selector: Option<&Value>) -> Self {
        let Some(selector) = selector.filter(|value| !value.is_null()) else {
            return Self {
                requirements: Vec::new(),
                nothing: true,
            };
        };
        let mut requirements = Vec::new();
        if let Some(Value::Object(labels)) = selector.get("matchLabels") {
            for (key, value) in labels {
                requirements.push(Requirement::Equals(
                    key.clone(),
                    json::scalar(value),
                ));
            }
        }
        for expression in json::list(selector, &["matchExpressions"]) {
            if let Some(requirement) = expression_requirement(expression) {
                requirements.push(requirement);
            }
        }
        Self {
            requirements,
            nothing: false,
        }
    }

    /// Reads a node selector term (`matchExpressions` and `matchFields`).
    pub fn from_node_term(term: &Value) -> (Self, Self) {
        let mut labels = Vec::new();
        for expression in json::list(term, &["matchExpressions"]) {
            if let Some(requirement) = expression_requirement(expression) {
                labels.push(requirement);
            }
        }
        let mut fields = Vec::new();
        for expression in json::list(term, &["matchFields"]) {
            if let Some(requirement) = expression_requirement(expression) {
                fields.push(requirement);
            }
        }
        (
            Self {
                requirements: labels,
                nothing: false,
            },
            Self {
                requirements: fields,
                nothing: false,
            },
        )
    }

    /// Whether the labels of an object match.
    pub fn matches_labels(&self, object: &Value) -> bool {
        if self.nothing {
            return false;
        }
        let labels = json::labels(object);
        let lookup = |key: &str| -> Option<String> {
            labels?.get(key).map(json::scalar)
        };
        self.requirements
            .iter()
            .all(|requirement| requirement.holds(&lookup))
    }

    /// Whether the fields of an object match.
    pub fn matches_fields(&self, object: &Value) -> bool {
        if self.nothing {
            return false;
        }
        let lookup = |key: &str| -> Option<String> {
            let path: Vec<&str> = key.split('.').collect();
            match json::at(object, &path) {
                Some(value) => Some(json::scalar(value)),
                // an absent field reads as the empty string, as the API
                // server's field sets answer it
                None => Some(String::new()),
            }
        };
        self.requirements
            .iter()
            .all(|requirement| requirement.holds(&lookup))
    }

    /// The value one `key=value` requirement pins, if any.
    pub fn pinned(&self, key: &str) -> Option<&str> {
        self.requirements
            .iter()
            .find_map(|requirement| match requirement {
                Requirement::Equals(found, value) if found == key => {
                    Some(value.as_str())
                }
                _ => None,
            })
    }

    /// The selector as query text.
    pub fn text(&self) -> String {
        let mut terms = Vec::new();
        for requirement in &self.requirements {
            terms.push(match requirement {
                Requirement::Equals(key, value) => {
                    alloc::format!("{key}={value}")
                }
                Requirement::NotEquals(key, value) => {
                    alloc::format!("{key}!={value}")
                }
                Requirement::In(key, values) => {
                    alloc::format!("{key} in ({})", values.join(","))
                }
                Requirement::NotIn(key, values) => {
                    alloc::format!("{key} notin ({})", values.join(","))
                }
                Requirement::Exists(key) => key.clone(),
                Requirement::Absent(key) => alloc::format!("!{key}"),
                Requirement::Greater(key, bound) => {
                    alloc::format!("{key}>{bound}")
                }
                Requirement::Less(key, bound) => {
                    alloc::format!("{key}<{bound}")
                }
            });
        }
        terms.join(",")
    }
}

fn expression_requirement(expression: &Value) -> Option<Requirement> {
    let key = json::text(expression, &["key"]).to_owned();
    let values: Vec<String> = json::list(expression, &["values"])
        .iter()
        .map(json::scalar)
        .collect();
    Some(match json::text(expression, &["operator"]) {
        "In" => Requirement::In(key, values),
        "NotIn" => Requirement::NotIn(key, values),
        "Exists" => Requirement::Exists(key),
        "DoesNotExist" => Requirement::Absent(key),
        "Gt" => Requirement::Greater(key, values.first()?.parse().ok()?),
        "Lt" => Requirement::Less(key, values.first()?.parse().ok()?),
        _ => return None,
    })
}

/// Splits selector text at the commas outside parentheses.
fn split_terms(text: &str) -> Vec<&str> {
    let mut terms = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (index, byte) in text.bytes().enumerate() {
        match byte {
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                terms.push(&text[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    terms.push(&text[start..]);
    terms
}

fn parse_set(text: &str) -> Option<Vec<String>> {
    let inner = text.trim().strip_prefix('(')?.strip_suffix(')')?;
    Some(
        inner
            .split(',')
            .map(|item| item.trim().to_owned())
            .filter(|item| !item.is_empty())
            .collect(),
    )
}

fn parse_label(term: &str) -> Option<Requirement> {
    if let Some(key) = term.strip_prefix('!') {
        return Some(Requirement::Absent(key.trim().to_owned()));
    }
    if let Some((key, rest)) = term.split_once(" notin ") {
        return Some(Requirement::NotIn(
            key.trim().to_owned(),
            parse_set(rest)?,
        ));
    }
    if let Some((key, rest)) = term.split_once(" in ") {
        return Some(Requirement::In(key.trim().to_owned(), parse_set(rest)?));
    }
    if let Some((key, value)) = term.split_once("!=") {
        return Some(Requirement::NotEquals(
            key.trim().to_owned(),
            value.trim().to_owned(),
        ));
    }
    if let Some((key, value)) = term.split_once("==") {
        return Some(Requirement::Equals(
            key.trim().to_owned(),
            value.trim().to_owned(),
        ));
    }
    if let Some((key, value)) = term.split_once('=') {
        return Some(Requirement::Equals(
            key.trim().to_owned(),
            value.trim().to_owned(),
        ));
    }
    if let Some((key, value)) = term.split_once('>') {
        return Some(Requirement::Greater(
            key.trim().to_owned(),
            value.trim().parse().ok()?,
        ));
    }
    if let Some((key, value)) = term.split_once('<') {
        return Some(Requirement::Less(
            key.trim().to_owned(),
            value.trim().parse().ok()?,
        ));
    }
    Some(Requirement::Exists(term.trim().to_string()))
}
