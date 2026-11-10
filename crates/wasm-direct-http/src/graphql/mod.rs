//! GraphQL executable documents and JSON response selection for guest services.

pub mod schema;

use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use core::fmt;

use serde::{Deserialize, Serialize};
pub use serde_json::{Map, Value};

const MAX_DEPTH: usize = 64;
const MAX_FIELDS: usize = 4096;
const MAX_QUERY_BYTES: usize = 1 << 20;
const TYPENAME: &str = "__typename";
const TYPE_CONDITION: &str = "on";

/// A GraphQL request carried by an HTTP JSON body.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Request {
    pub query: String,
    #[serde(default)]
    pub variables: Value,
    #[serde(default, rename = "operationName")]
    pub operation_name: Option<String>,
}

impl Request {
    /// Decodes one request without enabling a native runtime.
    pub fn from_slice(input: &[u8]) -> Result<Self, Error> {
        serde_json::from_slice(input)
            .map_err(|error| Error::new(format!("Invalid request: {error}")))
    }

    /// Resolves the selected operation, its variables and fragment selections.
    pub fn operation(&self) -> Result<Operation, Error> {
        Document::parse(&self.query)?
            .operation(self.operation_name.as_deref(), &self.variables)
    }

    /// Validates every operation against a schema before resolving variables.
    pub fn operation_with_schema(
        &self,
        schema: &schema::Schema,
    ) -> Result<Operation, Error> {
        let document = Document::parse(&self.query)?;
        schema.validate_document(&document).map_err(Error::new)?;
        document.operation(self.operation_name.as_deref(), &self.variables)
    }
}

/// An executable operation kind.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum OperationKind {
    Query,
    Mutation,
    Subscription,
}

/// A selected operation with concrete JSON arguments.
#[derive(Clone, Debug)]
pub struct Operation {
    pub kind: OperationKind,
    pub name: Option<String>,
    pub fields: Vec<Field>,
    /// Includes skipped fields so schema validation precedes directive
    /// execution.
    pub validation_fields: Vec<Field>,
}

impl Operation {
    /// Merges response keys after schema validation establishes that every
    /// selected type condition applies to its concrete parent type.
    pub fn collect_fields(&mut self) -> Result<(), Error> {
        self.fields = collect_fields(core::mem::take(&mut self.fields))?;
        Ok(())
    }
}

fn collect_fields(fields: Vec<Field>) -> Result<Vec<Field>, Error> {
    let mut collected = Vec::new();
    for mut field in fields {
        field.type_conditions.clear();
        field.selection = collect_fields(field.selection)?;
        merge_field(&mut collected, field)?;
    }
    Ok(collected)
}

/// A selected response field with resolved argument values.
#[derive(Clone, Debug, PartialEq)]
pub struct Field {
    pub name: String,
    pub alias: Option<String>,
    pub arguments: Map<String, Value>,
    pub selection: Vec<Field>,
    pub type_conditions: Vec<String>,
}

impl Field {
    /// Returns one supplied argument, including an explicit null.
    #[inline]
    pub fn argument(&self, name: &str) -> Option<&Value> {
        self.arguments.get(name)
    }

    /// Selects the requested child fields from a resolver result.
    pub fn project(&self, value: &Value) -> Result<Value, Error> {
        project(value, &self.selection, 0)
    }

    /// Returns the alias, or the schema field name when there is no alias.
    #[inline]
    pub fn response_key(&self) -> &str {
        self.alias.as_deref().unwrap_or(&self.name)
    }
}

/// A syntax, request or selection validation error.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Error {
    pub message: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub locations: Vec<Location>,
}

impl Error {
    /// Returns a GraphQL response envelope with no fabricated data.
    pub fn as_response(&self) -> Value {
        serde_json::json!({"errors": [self]})
    }

    /// Creates an error which is not tied to a source position.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            locations: Vec::new(),
        }
    }

    fn at(source: &str, offset: usize, message: impl Into<String>) -> Self {
        let prefix = &source[..offset];
        Self {
            message: message.into(),
            locations: vec![Location {
                line: prefix.bytes().filter(|byte| *byte == b'\n').count() + 1,
                column: prefix
                    .rsplit('\n')
                    .next()
                    .unwrap_or("")
                    .chars()
                    .count()
                    + 1,
            }],
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.message.fmt(f)
    }
}

impl core::error::Error for Error {}

/// A one-based GraphQL source location.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Location {
    pub line: usize,
    pub column: usize,
}

/// A parsed executable document reusable with different variable values.
#[derive(Clone, Debug)]
pub struct Document {
    operations: Vec<RawOperation>,
    fragments: BTreeMap<String, Fragment>,
}

impl Document {
    /// Resolves a single operation and validates variables before execution.
    pub fn operation(
        &self,
        name: Option<&str>,
        variables: &Value,
    ) -> Result<Operation, Error> {
        let operation = if let Some(name) = name {
            self.operations
                .iter()
                .find(|operation| operation.name.as_deref() == Some(name))
                .ok_or_else(|| {
                    Error::new(format!("Unknown operation: {name}"))
                })?
        } else if self.operations.len() == 1 {
            &self.operations[0]
        } else {
            return Err(Error::new("An operationName is required"));
        };
        let supplied = match variables {
            Value::Null => None,
            Value::Object(values) => Some(values),
            _ => return Err(Error::new("Variables must be an object")),
        };
        let mut values = BTreeMap::new();
        for variable in &operation.variables {
            let value = supplied
                .and_then(|values| values.get(&variable.name))
                .cloned()
                .or_else(|| variable.default.clone());
            if let Some(value) = value {
                let value = variable.kind.coerce(value)?;
                values.insert(variable.name.clone(), Some(value));
            } else if variable.kind.required {
                return Err(Error::new(format!(
                    "Missing required variable: ${}",
                    variable.name
                )));
            } else {
                values.insert(variable.name.clone(), None);
            }
        }
        let mut budget = MAX_FIELDS;
        let validation_fields = self.expand(
            &operation.selection,
            &values,
            &mut Vec::new(),
            &[],
            &mut budget,
            0,
            false,
        )?;
        let mut budget = MAX_FIELDS;
        let fields = self.expand(
            &operation.selection,
            &values,
            &mut Vec::new(),
            &[],
            &mut budget,
            0,
            true,
        )?;
        Ok(Operation {
            kind: operation.kind,
            name: operation.name.clone(),
            fields,
            validation_fields,
        })
    }

    /// Parses a bounded executable GraphQL document.
    pub fn parse(source: &str) -> Result<Self, Error> {
        if source.len() > MAX_QUERY_BYTES {
            return Err(Error::new("GraphQL document is too large"));
        }
        let document = Parser::new(source)?.document()?;
        document.validate()?;
        Ok(document)
    }

    fn validate(&self) -> Result<(), Error> {
        let mut used_fragments = BTreeSet::new();
        for operation in &self.operations {
            let mut variables = BTreeSet::new();
            let mut fragments = BTreeSet::new();
            self.validate_selection(
                &operation.selection,
                &mut variables,
                &mut fragments,
                &mut Vec::new(),
                0,
            )?;
            for name in &variables {
                if !operation
                    .variables
                    .iter()
                    .any(|variable| &variable.name == name)
                {
                    return Err(Error::new(format!(
                        "Undefined variable: ${name}"
                    )));
                }
            }
            for variable in &operation.variables {
                if !variables.contains(&variable.name) {
                    return Err(Error::new(format!(
                        "Unused variable: ${}",
                        variable.name
                    )));
                }
            }
            used_fragments.extend(fragments);
        }
        for name in self.fragments.keys() {
            if !used_fragments.contains(name) {
                return Err(Error::new(format!("Unused fragment: {name}")));
            }
        }
        Ok(())
    }

    fn validate_selection(
        &self,
        selection: &[Selection],
        variables: &mut BTreeSet<String>,
        fragments: &mut BTreeSet<String>,
        stack: &mut Vec<String>,
        depth: usize,
    ) -> Result<(), Error> {
        if depth >= MAX_DEPTH {
            return Err(Error::new("GraphQL selection is too deep"));
        }
        for selected in selection {
            let directives = match selected {
                Selection::Field(field) => &field.directives,
                Selection::Spread(_, directives)
                | Selection::Inline(_, directives, _) => directives,
            };
            for directive in directives {
                directive.condition.variables(variables);
            }
            match selected {
                Selection::Field(field) => {
                    for value in field.arguments.values() {
                        value.variables(variables);
                    }
                    self.validate_selection(
                        &field.selection,
                        variables,
                        fragments,
                        stack,
                        depth + 1,
                    )?;
                }
                Selection::Inline(_, _, selection) => {
                    self.validate_selection(
                        selection,
                        variables,
                        fragments,
                        stack,
                        depth + 1,
                    )?;
                }
                Selection::Spread(name, _) => {
                    if stack.contains(name) {
                        return Err(Error::new(format!(
                            "Fragment cycle involving {name}"
                        )));
                    }
                    let fragment =
                        self.fragments.get(name).ok_or_else(|| {
                            Error::new(format!("Unknown fragment: {name}"))
                        })?;
                    if fragments.insert(name.clone()) {
                        stack.push(name.clone());
                        self.validate_selection(
                            &fragment.selection,
                            variables,
                            fragments,
                            stack,
                            depth + 1,
                        )?;
                        stack.pop();
                    }
                }
            }
        }
        Ok(())
    }

    fn expand(
        &self,
        selection: &[Selection],
        variables: &BTreeMap<String, Option<Value>>,
        stack: &mut Vec<String>,
        conditions: &[String],
        budget: &mut usize,
        depth: usize,
        evaluate_directives: bool,
    ) -> Result<Vec<Field>, Error> {
        if depth >= MAX_DEPTH {
            return Err(Error::new("GraphQL selection is too deep"));
        }
        let mut fields = Vec::new();
        for selected in selection {
            if *budget == 0 {
                return Err(Error::new("Too many expanded GraphQL fields"));
            }
            *budget -= 1;
            match selected {
                Selection::Field(field) => {
                    if !included(&field.directives, variables)?
                        && evaluate_directives
                    {
                        continue;
                    }
                    let mut arguments = Map::new();
                    for (name, value) in &field.arguments {
                        if let Some(value) = value.resolve(variables)? {
                            arguments.insert(name.clone(), value);
                        }
                    }
                    let selection = self.expand(
                        &field.selection,
                        variables,
                        stack,
                        &[],
                        budget,
                        depth + 1,
                        evaluate_directives,
                    )?;
                    merge_field(
                        &mut fields,
                        Field {
                            name: field.name.clone(),
                            alias: field.alias.clone(),
                            arguments,
                            selection,
                            type_conditions: conditions.to_vec(),
                        },
                    )?;
                }
                Selection::Spread(name, directives) => {
                    if !included(directives, variables)? && evaluate_directives
                    {
                        continue;
                    }
                    if stack.contains(name) {
                        return Err(Error::new(format!(
                            "Fragment cycle involving {name}"
                        )));
                    }
                    let fragment =
                        self.fragments.get(name).ok_or_else(|| {
                            Error::new(format!("Unknown fragment: {name}"))
                        })?;
                    stack.push(name.clone());
                    let mut nested = conditions.to_vec();
                    nested.push(fragment.type_condition.clone());
                    let expanded = self.expand(
                        &fragment.selection,
                        variables,
                        stack,
                        &nested,
                        budget,
                        depth + 1,
                        evaluate_directives,
                    )?;
                    stack.pop();
                    for field in expanded {
                        merge_field(&mut fields, field)?;
                    }
                }
                Selection::Inline(condition, directives, selection) => {
                    if !included(directives, variables)? && evaluate_directives
                    {
                        continue;
                    }
                    let mut nested = conditions.to_vec();
                    if let Some(condition) = condition {
                        nested.push(condition.clone());
                    }
                    for field in self.expand(
                        selection,
                        variables,
                        stack,
                        &nested,
                        budget,
                        depth + 1,
                        evaluate_directives,
                    )? {
                        merge_field(&mut fields, field)?;
                    }
                }
            }
        }
        Ok(fields)
    }
}

fn merge_field(fields: &mut Vec<Field>, field: Field) -> Result<(), Error> {
    for previous in fields.iter() {
        let overlaps = previous.type_conditions.is_empty()
            || field.type_conditions.is_empty()
            || previous.type_conditions == field.type_conditions;
        if overlaps
            && previous.response_key() == field.response_key()
            && (previous.name != field.name
                || previous.arguments != field.arguments)
        {
            return Err(Error::new(format!(
                "Conflicting selections for {}",
                field.response_key()
            )));
        }
    }
    if let Some(previous) = fields.iter_mut().find(|previous| {
        previous.response_key() == field.response_key()
            && previous.type_conditions == field.type_conditions
    }) {
        if previous.name != field.name || previous.arguments != field.arguments
        {
            return Err(Error::new(format!(
                "Conflicting selections for {}",
                field.response_key()
            )));
        }
        for child in field.selection {
            merge_field(&mut previous.selection, child)?;
        }
    } else {
        fields.push(field);
    }
    Ok(())
}

fn project(
    value: &Value,
    fields: &[Field],
    depth: usize,
) -> Result<Value, Error> {
    if fields.is_empty() || value.is_null() {
        return Ok(value.clone());
    }
    if depth >= MAX_DEPTH {
        return Err(Error::new("GraphQL response is too deep"));
    }
    match value {
        Value::Array(values) => values
            .iter()
            .map(|value| project(value, fields, depth + 1))
            .collect::<Result<Vec<_>, _>>()
            .map(Value::Array),
        Value::Object(object) => {
            let mut output = Map::new();
            for field in fields {
                if let Some(name) = object.get(TYPENAME).and_then(Value::as_str)
                {
                    if field.type_conditions.iter().any(|kind| kind != name) {
                        continue;
                    }
                }
                let selected = object.get(&field.name).unwrap_or(&Value::Null);
                let selected = project(selected, &field.selection, depth + 1)?;
                let key = field.response_key().to_string();
                if let Some(previous) = output.get_mut(&key) {
                    merge_json(previous, selected);
                } else {
                    output.insert(key, selected);
                }
            }
            Ok(Value::Object(output))
        }
        _ => Err(Error::new("A scalar result cannot have child selections")),
    }
}

fn merge_json(target: &mut Value, value: Value) {
    match (target, value) {
        (Value::Object(target), Value::Object(value)) => {
            for (name, value) in value {
                if let Some(previous) = target.get_mut(&name) {
                    merge_json(previous, value);
                } else {
                    target.insert(name, value);
                }
            }
        }
        (target, value) => *target = value,
    }
}

#[derive(Clone, Debug)]
struct RawOperation {
    kind: OperationKind,
    name: Option<String>,
    variables: Vec<Variable>,
    selection: Vec<Selection>,
}

#[derive(Clone, Debug)]
struct Fragment {
    type_condition: String,
    selection: Vec<Selection>,
}

#[derive(Clone, Debug)]
struct Variable {
    name: String,
    kind: TypeRef,
    default: Option<Value>,
    default_input: Option<InputValue>,
}

/// A built-in scalar type a variable value coerces to.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Scalar {
    Int,
    Float,
    Boolean,
    String,
    Id,
}

impl Scalar {
    /// The built-in scalar `name` names.
    fn of(name: &str) -> Option<Self> {
        match name {
            "Int" => Some(Self::Int),
            "Float" => Some(Self::Float),
            "Boolean" => Some(Self::Boolean),
            "String" => Some(Self::String),
            "ID" => Some(Self::Id),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
struct TypeRef {
    name: String,
    list: Option<alloc::boxed::Box<TypeRef>>,
    required: bool,
}

impl TypeRef {
    fn coerce(&self, value: Value) -> Result<Value, Error> {
        if value.is_null() {
            return if self.required {
                Err(Error::new("A non-null variable cannot be null"))
            } else {
                Ok(value)
            };
        }
        if let Some(item) = &self.list {
            let values = match value {
                Value::Array(values) => values,
                value => vec![value],
            };
            return values
                .into_iter()
                .map(|value| item.coerce(value))
                .collect::<Result<Vec<_>, _>>()
                .map(Value::Array);
        }
        let scalar = Scalar::of(&self.name);
        let valid = match scalar {
            Some(Scalar::Int) => value
                .as_i64()
                .is_some_and(|value| i32::try_from(value).is_ok()),
            Some(Scalar::Float) => value.is_number(),
            Some(Scalar::Boolean) => value.is_boolean(),
            Some(Scalar::String) => value.is_string(),
            Some(Scalar::Id) => {
                value.is_string() || value.is_i64() || value.is_u64()
            }
            None => true,
        };
        if !valid {
            return Err(Error::new(format!(
                "Variable value does not match {}",
                self.name
            )));
        }
        if scalar == Some(Scalar::Id) && !value.is_string() {
            return Ok(Value::String(value.to_string()));
        }
        Ok(value)
    }
}

#[derive(Clone, Debug)]
enum Selection {
    Field(RawField),
    Spread(String, Vec<Directive>),
    Inline(Option<String>, Vec<Directive>, Vec<Selection>),
}

#[derive(Clone, Debug)]
struct RawField {
    name: String,
    alias: Option<String>,
    arguments: BTreeMap<String, InputValue>,
    directives: Vec<Directive>,
    selection: Vec<Selection>,
}

/// An executable directive.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum DirectiveKind {
    Skip,
    Include,
}

#[derive(Clone, Debug)]
struct Directive {
    kind: DirectiveKind,
    condition: InputValue,
}

fn included(
    directives: &[Directive],
    variables: &BTreeMap<String, Option<Value>>,
) -> Result<bool, Error> {
    let mut include = true;
    for directive in directives {
        let condition = directive.condition.resolve(variables)?;
        let condition = condition
            .as_ref()
            .and_then(Value::as_bool)
            .ok_or_else(|| Error::new("Directive 'if' must be Boolean!"))?;
        if (directive.kind == DirectiveKind::Skip && condition)
            || (directive.kind == DirectiveKind::Include && !condition)
        {
            include = false;
        }
    }
    Ok(include)
}

#[derive(Clone, Debug, PartialEq)]
enum InputValue {
    Literal(Value),
    Enum(String),
    Variable(String),
    List(Vec<InputValue>),
    Object(BTreeMap<String, InputValue>),
}

impl InputValue {
    fn variables(&self, variables: &mut BTreeSet<String>) {
        match self {
            Self::Variable(name) => {
                variables.insert(name.clone());
            }
            Self::List(values) => {
                for value in values {
                    value.variables(variables);
                }
            }
            Self::Object(values) => {
                for value in values.values() {
                    value.variables(variables);
                }
            }
            Self::Literal(_) | Self::Enum(_) => {}
        }
    }

    fn resolve(
        &self,
        variables: &BTreeMap<String, Option<Value>>,
    ) -> Result<Option<Value>, Error> {
        match self {
            Self::Literal(value) => Ok(Some(value.clone())),
            Self::Enum(value) => Ok(Some(Value::String(value.clone()))),
            Self::Variable(name) => {
                variables.get(name).cloned().ok_or_else(|| {
                    Error::new(format!("Undefined variable: ${name}"))
                })
            }
            Self::List(values) => values
                .iter()
                .map(|value| {
                    value
                        .resolve(variables)
                        .map(|value| value.unwrap_or(Value::Null))
                })
                .collect::<Result<Vec<_>, _>>()
                .map(|values| Some(Value::Array(values))),
            Self::Object(values) => {
                let mut output = Map::new();
                for (name, value) in values {
                    if let Some(value) = value.resolve(variables)? {
                        output.insert(name.clone(), value);
                    }
                }
                Ok(Some(Value::Object(output)))
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Token {
    Name(String),
    String(String),
    Number(serde_json::Number),
    Punct(u8),
    Spread,
    End,
}

struct Parser<'a> {
    source: &'a str,
    offset: usize,
    start: usize,
    token: Token,
    fields: usize,
}

impl<'a> Parser<'a> {
    fn advance(&mut self) -> Result<Token, Error> {
        let previous = core::mem::replace(&mut self.token, Token::End);
        let bytes = self.source.as_bytes();
        loop {
            while self.offset < bytes.len()
                && matches!(
                    bytes[self.offset],
                    b' ' | b'\t' | b'\n' | b'\r' | b','
                )
            {
                self.offset += 1;
            }
            if self.source[self.offset..].starts_with('\u{feff}') {
                self.offset += '\u{feff}'.len_utf8();
                continue;
            }
            if bytes.get(self.offset) != Some(&b'#') {
                break;
            }
            while self.offset < bytes.len()
                && !matches!(bytes[self.offset], b'\n' | b'\r')
            {
                self.offset += 1;
            }
        }
        self.start = self.offset;
        if self.offset == bytes.len() {
            return Ok(previous);
        }
        let byte = bytes[self.offset];
        if byte.is_ascii_alphabetic() || byte == b'_' {
            self.offset += 1;
            while self.offset < bytes.len()
                && (bytes[self.offset].is_ascii_alphanumeric()
                    || bytes[self.offset] == b'_')
            {
                self.offset += 1;
            }
            self.token =
                Token::Name(self.source[self.start..self.offset].into());
        } else if byte == b'"' {
            if self.source[self.offset..].starts_with("\"\"\"") {
                self.offset += 3;
                let mut content = String::new();
                loop {
                    let remaining = &self.source[self.offset..];
                    if remaining.starts_with("\\\"\"\"") {
                        content.push_str("\"\"\"");
                        self.offset += 4;
                    } else if remaining.starts_with("\"\"\"") {
                        self.offset += 3;
                        break;
                    } else if let Some(character) = remaining.chars().next() {
                        content.push(character);
                        self.offset += character.len_utf8();
                    } else {
                        return Err(self.error("Unterminated block string"));
                    }
                }
                self.token = Token::String(block_string(&content));
            } else {
                self.offset += 1;
                let mut escaped = false;
                loop {
                    let Some(byte) = bytes.get(self.offset) else {
                        return Err(self.error("Unterminated string"));
                    };
                    if *byte < b' ' {
                        return Err(
                            self.error("Invalid control character in string")
                        );
                    }
                    self.offset += 1;
                    if *byte == b'"' && !escaped {
                        break;
                    }
                    escaped = *byte == b'\\' && !escaped;
                }
                let value =
                    serde_json::from_str(&self.source[self.start..self.offset])
                        .map_err(|_| self.error("Invalid string escape"))?;
                self.token = Token::String(value);
            }
        } else if byte == b'-' || byte.is_ascii_digit() {
            self.offset += 1;
            while self.offset < bytes.len()
                && matches!(
                    bytes[self.offset],
                    b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-'
                )
            {
                self.offset += 1;
            }
            if bytes
                .get(self.offset)
                .is_some_and(|byte| byte.is_ascii_alphabetic() || *byte == b'_')
            {
                return Err(self.error("Invalid numeric literal"));
            }
            self.token = Token::Number(
                serde_json::from_str(&self.source[self.start..self.offset])
                    .map_err(|_| self.error("Invalid numeric literal"))?,
            );
        } else if self.source[self.offset..].starts_with("...") {
            self.offset += 3;
            self.token = Token::Spread;
        } else if b"!$&():=@[]{|}".contains(&byte) {
            self.offset += 1;
            self.token = Token::Punct(byte);
        } else {
            return Err(self.error("Unexpected character"));
        }
        Ok(previous)
    }

    fn arguments(&mut self) -> Result<BTreeMap<String, InputValue>, Error> {
        let mut values = BTreeMap::new();
        if !self.eat(b'(')? {
            return Ok(values);
        }
        if self.token == Token::Punct(b')') {
            return Err(self.error("Argument list cannot be empty"));
        }
        while !self.eat(b')')? {
            let name = self.name()?;
            self.expect(b':')?;
            let value = self.value(0)?;
            if values.insert(name, value).is_some() {
                return Err(self.error("Duplicate argument"));
            }
        }
        Ok(values)
    }

    fn directives(&mut self) -> Result<Vec<Directive>, Error> {
        let mut directives = Vec::new();
        while self.eat(b'@')? {
            let kind = match self.name()?.as_str() {
                "skip" => DirectiveKind::Skip,
                "include" => DirectiveKind::Include,
                _ => return Err(self.error("Unknown executable directive")),
            };
            if directives
                .iter()
                .any(|directive: &Directive| directive.kind == kind)
            {
                return Err(self.error("Duplicate directive"));
            }
            let mut arguments = self.arguments()?;
            if arguments.len() != 1 || !arguments.contains_key("if") {
                return Err(
                    self.error("Directive requires exactly one 'if' argument")
                );
            }
            directives.push(Directive {
                kind,
                condition: arguments.remove("if").unwrap(),
            });
        }
        Ok(directives)
    }

    fn document(mut self) -> Result<Document, Error> {
        let mut operations = Vec::new();
        let mut fragments = BTreeMap::new();
        while self.token != Token::End {
            if self.token == Token::Punct(b'{') {
                operations.push(RawOperation {
                    kind: OperationKind::Query,
                    name: None,
                    variables: Vec::new(),
                    selection: self.selection(0)?,
                });
                continue;
            }
            let keyword = self.name()?;
            if keyword == "fragment" {
                let name = self.name()?;
                if name == TYPE_CONDITION || self.name()? != TYPE_CONDITION {
                    return Err(
                        self.error("A fragment requires a type condition")
                    );
                }
                let type_condition = self.name()?;
                let fragment = Fragment {
                    type_condition,
                    selection: self.selection(0)?,
                };
                if fragments.insert(name, fragment).is_some() {
                    return Err(self.error("Duplicate fragment name"));
                }
                continue;
            }
            let kind = match keyword.as_str() {
                "query" => OperationKind::Query,
                "mutation" => OperationKind::Mutation,
                "subscription" => OperationKind::Subscription,
                _ => return Err(self.error("Expected an executable operation")),
            };
            let name = if matches!(self.token, Token::Name(_)) {
                Some(self.name()?)
            } else {
                None
            };
            if name.is_some()
                && operations.iter().any(|operation| operation.name == name)
            {
                return Err(self.error("Duplicate operation name"));
            }
            let mut variables = Vec::new();
            if self.eat(b'(')? {
                if self.token == Token::Punct(b')') {
                    return Err(self.error("Variable list cannot be empty"));
                }
                while !self.eat(b')')? {
                    self.expect(b'$')?;
                    let name = self.name()?;
                    if variables
                        .iter()
                        .any(|variable: &Variable| variable.name == name)
                    {
                        return Err(self.error("Duplicate variable definition"));
                    }
                    self.expect(b':')?;
                    let kind = self.type_ref(0)?;
                    let default_input = if self.eat(b'=')? {
                        Some(self.value(0)?)
                    } else {
                        None
                    };
                    let default = match &default_input {
                        Some(value) => value.resolve(&BTreeMap::new())?,
                        None => None,
                    };
                    if let Some(value) = &default {
                        kind.coerce(value.clone())?;
                    }
                    variables.push(Variable {
                        name,
                        kind,
                        default,
                        default_input,
                    });
                }
            }
            operations.push(RawOperation {
                kind,
                name,
                variables,
                selection: self.selection(0)?,
            });
        }
        if operations.is_empty() {
            return Err(self.error("The document contains no operation"));
        }
        if operations.len() > 1
            && operations.iter().any(|operation| operation.name.is_none())
        {
            return Err(
                self.error("An anonymous operation must be the only operation")
            );
        }
        Ok(Document {
            operations,
            fragments,
        })
    }

    fn eat(&mut self, byte: u8) -> Result<bool, Error> {
        if self.token == Token::Punct(byte) {
            self.advance()?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn error(&self, message: impl Into<String>) -> Error {
        Error::at(self.source, self.start, message)
    }

    fn expect(&mut self, byte: u8) -> Result<(), Error> {
        if self.eat(byte)? {
            Ok(())
        } else {
            Err(self.error(format!("Expected '{}'", char::from(byte))))
        }
    }

    fn name(&mut self) -> Result<String, Error> {
        if let Token::Name(name) = self.advance()? {
            Ok(name)
        } else {
            Err(self.error("Expected a name"))
        }
    }

    fn new(source: &'a str) -> Result<Self, Error> {
        let mut parser = Self {
            source,
            offset: 0,
            start: 0,
            token: Token::End,
            fields: 0,
        };
        parser.advance()?;
        Ok(parser)
    }

    fn selection(&mut self, depth: usize) -> Result<Vec<Selection>, Error> {
        if depth >= MAX_DEPTH {
            return Err(self.error("GraphQL selection is too deep"));
        }
        self.expect(b'{')?;
        let mut selection = Vec::new();
        if self.token == Token::Punct(b'}') {
            return Err(self.error("A selection set cannot be empty"));
        }
        while !self.eat(b'}')? {
            self.fields += 1;
            if self.fields > MAX_FIELDS {
                return Err(self.error("Too many GraphQL selections"));
            }
            if self.token == Token::Spread {
                self.advance()?;
                let name = if matches!(self.token, Token::Name(_)) {
                    Some(self.name()?)
                } else {
                    None
                };
                if name.as_deref() == Some(TYPE_CONDITION) || name.is_none() {
                    let condition = if name.is_some() {
                        Some(self.name()?)
                    } else {
                        None
                    };
                    let directives = self.directives()?;
                    let nested = self.selection(depth + 1)?;
                    selection
                        .push(Selection::Inline(condition, directives, nested));
                } else {
                    let directives = self.directives()?;
                    selection
                        .push(Selection::Spread(name.unwrap(), directives));
                }
                continue;
            }
            let first = self.name()?;
            let (name, alias) = if self.eat(b':')? {
                (self.name()?, Some(first))
            } else {
                (first, None)
            };
            let arguments = self.arguments()?;
            let directives = self.directives()?;
            let nested = if self.token == Token::Punct(b'{') {
                self.selection(depth + 1)?
            } else {
                Vec::new()
            };
            selection.push(Selection::Field(RawField {
                name,
                alias,
                arguments,
                directives,
                selection: nested,
            }));
        }
        Ok(selection)
    }

    fn type_ref(&mut self, depth: usize) -> Result<TypeRef, Error> {
        if depth >= MAX_DEPTH {
            return Err(self.error("Variable type is too deep"));
        }
        let (name, list) = if self.eat(b'[')? {
            let nested = self.type_ref(depth + 1)?;
            self.expect(b']')?;
            (String::new(), Some(alloc::boxed::Box::new(nested)))
        } else {
            (self.name()?, None)
        };
        let required = self.eat(b'!')?;
        Ok(TypeRef {
            name,
            list,
            required,
        })
    }

    fn value(&mut self, depth: usize) -> Result<InputValue, Error> {
        if depth >= MAX_DEPTH {
            return Err(self.error("GraphQL value is too deep"));
        }
        if self.eat(b'$')? {
            return Ok(InputValue::Variable(self.name()?));
        }
        if self.eat(b'[')? {
            let mut values = Vec::new();
            while !self.eat(b']')? {
                values.push(self.value(depth + 1)?);
            }
            return Ok(InputValue::List(values));
        }
        if self.eat(b'{')? {
            let mut values = BTreeMap::new();
            while !self.eat(b'}')? {
                let name = self.name()?;
                self.expect(b':')?;
                let value = self.value(depth + 1)?;
                if values.insert(name, value).is_some() {
                    return Err(self.error("Duplicate input object field"));
                }
            }
            return Ok(InputValue::Object(values));
        }
        let value = match self.advance()? {
            Token::String(value) => Value::String(value),
            Token::Number(value) => Value::Number(value),
            Token::Name(value) => match value.as_str() {
                "true" => Value::Bool(true),
                "false" => Value::Bool(false),
                "null" => Value::Null,
                _ => return Ok(InputValue::Enum(value)),
            },
            _ => return Err(self.error("Expected an input value")),
        };
        Ok(InputValue::Literal(value))
    }
}

fn block_string(input: &str) -> String {
    let normalized = input.replace("\r\n", "\n").replace('\r', "\n");
    let mut lines: Vec<&str> = normalized.split('\n').collect();
    let indent = lines
        .iter()
        .skip(1)
        .filter(|line| !line.trim_matches([' ', '\t']).is_empty())
        .map(|line| {
            line.bytes()
                .take_while(|byte| matches!(byte, b' ' | b'\t'))
                .count()
        })
        .min()
        .unwrap_or(0);
    for line in lines.iter_mut().skip(1) {
        let removable = line
            .bytes()
            .take_while(|byte| matches!(byte, b' ' | b'\t'))
            .count()
            .min(indent);
        *line = &line[removable..];
    }
    while lines
        .first()
        .is_some_and(|line| line.trim_matches([' ', '\t']).is_empty())
    {
        lines.remove(0);
    }
    while lines
        .last()
        .is_some_and(|line| line.trim_matches([' ', '\t']).is_empty())
    {
        lines.pop();
    }
    lines.join("\n")
}
