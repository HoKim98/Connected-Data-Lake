//! Schema validation and response completion without a host runtime.

use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use serde_json::{Map, Value, json};

use super::{
    Document, Field, InputValue, OperationKind, RawField, Selection, TypeRef,
    Variable,
};

type Result<T> = core::result::Result<T, String>;

struct Argument {
    kind: TypeRef,
    default: Option<Value>,
}

struct Definition {
    kind: TypeRef,
    arguments: BTreeMap<String, Argument>,
}

/// Object, input, enum and scalar types for guest GraphQL services.
pub struct Schema {
    types: BTreeMap<String, BTreeMap<String, Definition>>,
    scalars: BTreeSet<String>,
    inputs: BTreeMap<String, BTreeMap<String, Argument>>,
    enums: BTreeMap<String, BTreeSet<String>>,
}

/// A declaration of the schema language.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Declaration {
    Scalar,
    Enum,
    Input,
    Type,
}

impl Declaration {
    /// The declaration `keyword` opens.
    fn of(keyword: &str) -> Option<Self> {
        match keyword {
            "scalar" => Some(Self::Scalar),
            "enum" => Some(Self::Enum),
            "input" => Some(Self::Input),
            "type" => Some(Self::Type),
            _ => None,
        }
    }
}

/// A punctuator of the schema language.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Punctuator {
    Bang,
    CloseBrace,
    CloseBracket,
    CloseParen,
    Colon,
    Equals,
    OpenBrace,
    OpenBracket,
    OpenParen,
}

impl Punctuator {
    /// Returns a [`str`].
    #[inline]
    const fn as_str(&self) -> &str {
        match self {
            Self::Bang => "!",
            Self::CloseBrace => "}",
            Self::CloseBracket => "]",
            Self::CloseParen => ")",
            Self::Colon => ":",
            Self::Equals => "=",
            Self::OpenBrace => "{",
            Self::OpenBracket => "[",
            Self::OpenParen => "(",
        }
    }
}

struct Tokens<'a> {
    source: &'a str,
    position: usize,
}

impl<'a> Tokens<'a> {
    fn next(&mut self) -> Result<&'a str> {
        let bytes = self.source.as_bytes();
        loop {
            while self.position < bytes.len()
                && (bytes[self.position].is_ascii_whitespace()
                    || bytes[self.position] == b',')
            {
                self.position += 1;
            }
            if bytes.get(self.position) != Some(&b'#') {
                break;
            }
            while self.position < bytes.len()
                && !matches!(bytes[self.position], b'\n' | b'\r')
            {
                self.position += 1;
            }
        }
        let start = self.position;
        let Some(byte) = bytes.get(start) else {
            return Ok("");
        };
        self.position += 1;
        if *byte == b'"' {
            while self.position < bytes.len() {
                let byte = bytes[self.position];
                self.position += 1;
                if byte == b'"' {
                    return Ok(&self.source[start..self.position]);
                }
                if byte == b'\\' {
                    self.position += 1;
                }
            }
            return Err("Unterminated schema string".into());
        }
        if byte.is_ascii_alphanumeric() || *byte == b'_' || *byte == b'-' {
            while self.position < bytes.len()
                && (bytes[self.position].is_ascii_alphanumeric()
                    || bytes[self.position] == b'_'
                    || (byte.is_ascii_digit() || *byte == b'-')
                        && matches!(bytes[self.position], b'.' | b'+' | b'-'))
            {
                self.position += 1;
            }
        }
        if !self.source.is_char_boundary(self.position) {
            return Err("Invalid schema token".into());
        }
        Ok(&self.source[start..self.position])
    }

    fn peek(&mut self) -> Result<&'a str> {
        let position = self.position;
        let token = self.next()?;
        self.position = position;
        Ok(token)
    }

    fn expect(&mut self, punctuator: Punctuator) -> Result<()> {
        let actual = self.next()?;
        let token = punctuator.as_str();
        if actual == token {
            Ok(())
        } else {
            Err(format!("Schema expected {token}, found {actual}"))
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value> {
        if depth >= super::MAX_DEPTH {
            return Err("Schema default is too deep".into());
        }
        match self.next()? {
            token if token == Punctuator::OpenBracket.as_str() => {
                let mut values = Vec::new();
                while self.peek()? != Punctuator::CloseBracket.as_str() {
                    values.push(self.value(depth + 1)?);
                }
                self.next()?;
                Ok(Value::Array(values))
            }
            token if token == Punctuator::OpenBrace.as_str() => {
                let mut values = Map::new();
                while self.peek()? != Punctuator::CloseBrace.as_str() {
                    let name = self.next()?.to_string();
                    self.expect(Punctuator::Colon)?;
                    if values.insert(name, self.value(depth + 1)?).is_some() {
                        return Err("Duplicate default field".into());
                    }
                }
                self.next()?;
                Ok(Value::Object(values))
            }
            token if token.is_empty() => Err("Missing schema default".into()),
            token => serde_json::from_str(token).or_else(|_| {
                if token
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    && token.as_bytes()[0].is_ascii_alphabetic()
                {
                    Ok(Value::String(token.into()))
                } else {
                    Err("Invalid schema default".into())
                }
            }),
        }
    }

    fn argument(&mut self) -> Result<Argument> {
        self.expect(Punctuator::Colon)?;
        let kind = self.kind(0)?;
        let default = if self.peek()? == Punctuator::Equals.as_str() {
            self.next()?;
            Some(self.value(0)?)
        } else {
            None
        };
        Ok(Argument { kind, default })
    }

    fn kind(&mut self, depth: usize) -> Result<TypeRef> {
        if depth >= super::MAX_DEPTH {
            return Err("Schema type is too deep".into());
        }
        let token = self.next()?;
        let (name, list) = if token == Punctuator::OpenBracket.as_str() {
            let item = self.kind(depth + 1)?;
            self.expect(Punctuator::CloseBracket)?;
            (String::new(), Some(Box::new(item)))
        } else {
            if token.is_empty()
                || !token
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            {
                return Err("Expected schema type name".into());
            }
            (token.into(), None)
        };
        let required = self.peek()? == Punctuator::Bang.as_str();
        if required {
            self.next()?;
        }
        Ok(TypeRef {
            name,
            required,
            list,
        })
    }
}

impl Schema {
    /// Parses object, input, enum and scalar declarations with defaults.
    pub fn parse(source: &str) -> Result<Self> {
        let mut tokens = Tokens {
            source,
            position: 0,
        };
        let mut types = BTreeMap::new();
        let mut inputs = BTreeMap::new();
        let mut enums = BTreeMap::new();
        let mut scalars: BTreeSet<String> =
            ["String", "ID", "Int", "Float", "Boolean"]
                .into_iter()
                .map(String::from)
                .collect();
        loop {
            let keyword = tokens.next()?;
            if keyword.is_empty() {
                break;
            }
            match Declaration::of(keyword) {
                Some(Declaration::Scalar) => {
                    let name = tokens.next()?;
                    if name.is_empty() || !scalars.insert(name.into()) {
                        return Err("Invalid or duplicate scalar".into());
                    }
                }
                Some(Declaration::Enum) => {
                    let name = tokens.next()?.to_string();
                    tokens.expect(Punctuator::OpenBrace)?;
                    let mut values = BTreeSet::new();
                    while tokens.peek()? != Punctuator::CloseBrace.as_str() {
                        let value = tokens.next()?;
                        if value.is_empty() || !values.insert(value.into()) {
                            return Err(
                                "Invalid or duplicate enum value".into()
                            );
                        }
                    }
                    tokens.next()?;
                    if values.is_empty() || enums.insert(name, values).is_some()
                    {
                        return Err("Invalid or duplicate enum".into());
                    }
                }
                Some(Declaration::Input) => {
                    let name = tokens.next()?.to_string();
                    tokens.expect(Punctuator::OpenBrace)?;
                    let mut fields = BTreeMap::new();
                    while tokens.peek()? != Punctuator::CloseBrace.as_str() {
                        let field = tokens.next()?.to_string();
                        if field.is_empty()
                            || fields
                                .insert(field, tokens.argument()?)
                                .is_some()
                        {
                            return Err(
                                "Invalid or duplicate input field".into()
                            );
                        }
                    }
                    tokens.next()?;
                    if inputs.insert(name, fields).is_some() {
                        return Err("Duplicate input type".into());
                    }
                }
                Some(Declaration::Type) => {
                    let name = tokens.next()?.to_string();
                    tokens.expect(Punctuator::OpenBrace)?;
                    let mut fields = BTreeMap::new();
                    while tokens.peek()? != Punctuator::CloseBrace.as_str() {
                        let name = tokens.next()?.to_string();
                        if name.is_empty() {
                            return Err("Incomplete schema type".into());
                        }
                        let mut arguments = BTreeMap::new();
                        if tokens.peek()? == Punctuator::OpenParen.as_str() {
                            tokens.next()?;
                            while tokens.peek()?
                                != Punctuator::CloseParen.as_str()
                            {
                                let argument = tokens.next()?.to_string();
                                let argument_type = tokens.argument()?;
                                if arguments
                                    .insert(argument, argument_type)
                                    .is_some()
                                {
                                    return Err(
                                        "Duplicate schema argument".into()
                                    );
                                }
                            }
                            tokens.next()?;
                        }
                        tokens.expect(Punctuator::Colon)?;
                        if fields
                            .insert(
                                name,
                                Definition {
                                    kind: tokens.kind(0)?,
                                    arguments,
                                },
                            )
                            .is_some()
                        {
                            return Err("Duplicate schema field".into());
                        }
                    }
                    tokens.next()?;
                    if types.insert(name, fields).is_some() {
                        return Err("Duplicate schema type".into());
                    }
                }
                None => {
                    return Err(format!("Unknown schema definition {keyword}"));
                }
            }
        }
        let mut names = scalars.clone();
        for name in types.keys().chain(inputs.keys()).chain(enums.keys()) {
            if !names.insert(name.clone()) {
                return Err(format!("Duplicate schema type {name}"));
            }
        }
        let schema = Self {
            types,
            scalars,
            inputs,
            enums,
        };
        for fields in schema.inputs.values() {
            for argument in fields.values() {
                schema.input_type(&argument.kind)?;
                if let Some(default) = &argument.default {
                    schema.coerce(&argument.kind, default.clone())?;
                }
            }
        }
        for fields in schema.types.values() {
            for definition in fields.values() {
                if !names.contains(named_type(&definition.kind)) {
                    return Err("Unknown output type".into());
                }
                for argument in definition.arguments.values() {
                    schema.input_type(&argument.kind)?;
                    if let Some(default) = &argument.default {
                        schema.coerce(&argument.kind, default.clone())?;
                    }
                }
            }
        }
        Ok(schema)
    }

    pub(super) fn validate_document(&self, document: &Document) -> Result<()> {
        for operation in &document.operations {
            let parent = match operation.kind {
                OperationKind::Query => "Query",
                OperationKind::Mutation => "Mutation",
                OperationKind::Subscription => "Subscription",
            };
            for variable in &operation.variables {
                self.input_type(&variable.kind)?;
                if let Some(default) = &variable.default_input {
                    self.input(default, &variable.kind, false, &[])?;
                }
            }
            self.selection(
                document,
                parent,
                &operation.selection,
                &operation.variables,
                &mut BTreeSet::new(),
                0,
            )?;
            let mut budget = super::MAX_FIELDS;
            self.conflicts(
                document,
                operation.selection.iter().collect(),
                0,
                &mut budget,
            )?;
        }
        Ok(())
    }

    fn conflicts<'a>(
        &self,
        document: &'a Document,
        mut pending: Vec<&'a Selection>,
        depth: usize,
        budget: &mut usize,
    ) -> Result<()> {
        if depth >= super::MAX_DEPTH {
            return Err("GraphQL selection is too deep".into());
        }
        let mut fragments = BTreeSet::new();
        let mut fields: BTreeMap<&str, Vec<&RawField>> = BTreeMap::new();
        while let Some(selected) = pending.pop() {
            if *budget == 0 {
                return Err("Too many expanded GraphQL fields".into());
            }
            *budget -= 1;
            match selected {
                Selection::Field(field) => {
                    let key = field.alias.as_deref().unwrap_or(&field.name);
                    let previous = fields.entry(key).or_default();
                    if previous.first().is_some_and(|previous| {
                        previous.name != field.name
                            || previous.arguments != field.arguments
                    }) {
                        return Err(format!(
                            "Conflicting selections for {key}"
                        ));
                    }
                    previous.push(field);
                }
                Selection::Inline(_, _, selection) => {
                    pending.extend(selection);
                }
                Selection::Spread(name, _) => {
                    if fragments.insert(name) {
                        let fragment =
                            document.fragments.get(name).ok_or_else(|| {
                                format!("Unknown fragment {name}")
                            })?;
                        pending.extend(&fragment.selection);
                    }
                }
            }
        }
        for fields in fields.values() {
            let selection: Vec<_> =
                fields.iter().flat_map(|field| &field.selection).collect();
            if !selection.is_empty() {
                self.conflicts(document, selection, depth + 1, budget)?;
            }
        }
        Ok(())
    }

    fn input_type(&self, kind: &TypeRef) -> Result<()> {
        if let Some(item) = &kind.list {
            return self.input_type(item);
        }
        if !self.scalars.contains(&kind.name)
            && !self.inputs.contains_key(&kind.name)
            && !self.enums.contains_key(&kind.name)
        {
            return Err(format!("Unknown input type {}", kind.name));
        }
        Ok(())
    }

    fn input(
        &self,
        input: &InputValue,
        kind: &TypeRef,
        default: bool,
        variables: &[Variable],
    ) -> Result<()> {
        if let InputValue::Variable(name) = input {
            let variable = variables
                .iter()
                .find(|item| &item.name == name)
                .ok_or_else(|| format!("Undefined variable ${name}"))?;
            let has_default = variable
                .default
                .as_ref()
                .is_some_and(|value| !value.is_null());
            if !compatible(&variable.kind, kind, default || has_default) {
                return Err(format!(
                    "Variable ${name} has an incompatible type"
                ));
            }
            return Ok(());
        }
        if let Some(item) = &kind.list {
            if let InputValue::List(values) = input {
                for value in values {
                    self.input(value, item, false, variables)?;
                }
                return Ok(());
            }
            if !matches!(input, InputValue::Literal(Value::Null)) {
                return self.input(input, item, false, variables);
            }
        }
        if let Some(fields) = self.inputs.get(&kind.name) {
            if let InputValue::Object(values) = input {
                for (name, value) in values {
                    let field = fields.get(name).ok_or_else(|| {
                        format!("Unknown input field {}.{name}", kind.name)
                    })?;
                    self.input(
                        value,
                        &field.kind,
                        field.default.is_some(),
                        variables,
                    )?;
                }
                for (name, field) in fields {
                    if field.kind.required
                        && field.default.is_none()
                        && !values.contains_key(name)
                    {
                        return Err(format!(
                            "Missing input field {}.{name}",
                            kind.name
                        ));
                    }
                }
                return Ok(());
            }
            if !matches!(input, InputValue::Literal(Value::Null)) {
                return Err(format!("{} requires an input object", kind.name));
            }
        }
        if self.enums.contains_key(&kind.name)
            && !matches!(
                input,
                InputValue::Enum(_) | InputValue::Literal(Value::Null)
            )
        {
            return Err(format!("{} requires an enum literal", kind.name));
        }
        if matches!(input, InputValue::Enum(_))
            && matches!(
                kind.name.as_str(),
                "String" | "ID" | "Int" | "Float" | "Boolean" | "Long"
            )
        {
            return Err(format!("Enum literal does not match {}", kind.name));
        }
        if matches!(input, InputValue::List(_) | InputValue::Object(_)) {
            if matches!(kind.name.as_str(), "JSON" | "JSONObject") {
                return Ok(());
            }
            return Err(format!("Input value does not match {}", kind.name));
        }
        let value = input
            .resolve(&BTreeMap::new())
            .map_err(|error| error.message)?
            .unwrap_or(Value::Null);
        self.coerce(kind, value).map(|_| ())
    }

    fn selection(
        &self,
        document: &Document,
        parent: &str,
        selection: &[Selection],
        variables: &[Variable],
        fragments: &mut BTreeSet<(String, String)>,
        depth: usize,
    ) -> Result<()> {
        if depth >= super::MAX_DEPTH {
            return Err("GraphQL selection is too deep".into());
        }
        let definitions = self
            .types
            .get(parent)
            .ok_or_else(|| format!("Unknown type {parent}"))?;
        for selected in selection {
            let directives = match selected {
                Selection::Field(field) => &field.directives,
                Selection::Spread(_, directives)
                | Selection::Inline(_, directives, _) => directives,
            };
            let boolean = TypeRef {
                name: "Boolean".into(),
                list: None,
                required: true,
            };
            for directive in directives {
                self.input(&directive.condition, &boolean, false, variables)?;
            }
            match selected {
                Selection::Field(field) => {
                    if field.name == super::TYPENAME {
                        if !field.arguments.is_empty()
                            || !field.selection.is_empty()
                        {
                            return Err(
                                "__typename accepts no arguments or selection"
                                    .into(),
                            );
                        }
                        continue;
                    }
                    let definition =
                        definitions.get(&field.name).ok_or_else(|| {
                            format!("Unknown field {parent}.{}", field.name)
                        })?;
                    for (name, input) in &field.arguments {
                        let argument = definition
                            .arguments
                            .get(name)
                            .ok_or_else(|| {
                                format!(
                                    "Unknown argument {}.{name}",
                                    field.name
                                )
                            })?;
                        self.input(
                            input,
                            &argument.kind,
                            argument.default.is_some(),
                            variables,
                        )?;
                    }
                    for (name, argument) in &definition.arguments {
                        if argument.kind.required
                            && argument.default.is_none()
                            && !field.arguments.contains_key(name)
                        {
                            return Err(format!(
                                "Missing required argument {}.{name}",
                                field.name
                            ));
                        }
                    }
                    let name = named_type(&definition.kind);
                    let object = self.types.contains_key(name);
                    if object && field.selection.is_empty() {
                        return Err(format!(
                            "{} requires a selection",
                            field.name
                        ));
                    }
                    if !object && !field.selection.is_empty() {
                        return Err(format!(
                            "{} cannot have a selection",
                            field.name
                        ));
                    }
                    if object {
                        self.selection(
                            document,
                            name,
                            &field.selection,
                            variables,
                            fragments,
                            depth + 1,
                        )?;
                    }
                }
                Selection::Inline(condition, _, selection) => {
                    if condition.as_ref().is_some_and(|name| name != parent) {
                        return Err(format!(
                            "Fragment cannot apply to {parent}"
                        ));
                    }
                    self.selection(
                        document,
                        parent,
                        selection,
                        variables,
                        fragments,
                        depth + 1,
                    )?;
                }
                Selection::Spread(name, _) => {
                    let fragment = document
                        .fragments
                        .get(name)
                        .ok_or_else(|| format!("Unknown fragment {name}"))?;
                    if fragment.type_condition != parent {
                        return Err(format!(
                            "Fragment cannot apply to {parent}"
                        ));
                    }
                    if fragments.insert((name.clone(), parent.into())) {
                        self.selection(
                            document,
                            parent,
                            &fragment.selection,
                            variables,
                            fragments,
                            depth + 1,
                        )?;
                    }
                }
            }
        }
        Ok(())
    }

    fn coerce(&self, kind: &TypeRef, value: Value) -> Result<Value> {
        self.coerce_at(kind, value, 0)
    }

    fn coerce_at(
        &self,
        kind: &TypeRef,
        value: Value,
        depth: usize,
    ) -> Result<Value> {
        if depth >= super::MAX_DEPTH {
            return Err("Input value is too deep".into());
        }
        if value.is_null() {
            return kind.coerce(value).map_err(|error| error.message);
        }
        if let Some(item) = &kind.list {
            let values = match value {
                Value::Array(values) => values,
                value => vec![value],
            };
            return values
                .into_iter()
                .map(|value| self.coerce_at(item, value, depth + 1))
                .collect::<Result<Vec<_>>>()
                .map(Value::Array);
        }
        if let Some(fields) = self.inputs.get(&kind.name) {
            let Value::Object(mut values) = value else {
                return Err(format!("{} requires an input object", kind.name));
            };
            for name in values.keys() {
                if !fields.contains_key(name) {
                    return Err(format!(
                        "Unknown input field {}.{name}",
                        kind.name
                    ));
                }
            }
            let mut output = Map::new();
            for (name, field) in fields {
                let value =
                    values.remove(name).or_else(|| field.default.clone());
                if value.is_some() || field.kind.required {
                    output.insert(
                        name.clone(),
                        self.coerce_at(
                            &field.kind,
                            value.unwrap_or(Value::Null),
                            depth + 1,
                        )?,
                    );
                }
            }
            return Ok(Value::Object(output));
        }
        if let Some(choices) = self.enums.get(&kind.name) {
            if !value.as_str().is_some_and(|value| choices.contains(value)) {
                return Err(format!("Invalid {} enum value", kind.name));
            }
        }
        if matches!(kind.name.as_str(), "Long" | "Revision")
            && !value.is_i64()
            && !value.is_u64()
        {
            return Err(format!("{} requires a 64-bit integer", kind.name));
        }
        if kind.name == "JSONObject" && !value.is_object() {
            return Err("JSONObject requires an object".into());
        }
        kind.coerce(value).map_err(|error| error.message)
    }

    /// Coerces arguments and validates selection types after directive
    /// expansion.
    pub fn validate(&self, parent: &str, fields: &mut [Field]) -> Result<()> {
        self.validate_fields(parent, fields, true)
    }

    /// Coerces active fields after a complete document has been validated.
    pub fn validate_selected(
        &self,
        parent: &str,
        fields: &mut [Field],
    ) -> Result<()> {
        self.validate_fields(parent, fields, false)
    }

    fn validate_fields(
        &self,
        parent: &str,
        fields: &mut [Field],
        require_selection: bool,
    ) -> Result<()> {
        let definitions = self
            .types
            .get(parent)
            .ok_or_else(|| format!("Unknown type {parent}"))?;
        for field in fields {
            if field
                .type_conditions
                .iter()
                .any(|condition| condition != parent)
            {
                return Err(format!("Fragment cannot apply to {parent}"));
            }
            if field.name == super::TYPENAME {
                if !field.selection.is_empty() || !field.arguments.is_empty() {
                    return Err(
                        "__typename accepts no arguments or selection".into()
                    );
                }
                continue;
            }
            let definition = definitions.get(&field.name).ok_or_else(|| {
                format!("Unknown field {parent}.{}", field.name)
            })?;
            for name in field.arguments.keys() {
                if !definition.arguments.contains_key(name) {
                    return Err(format!(
                        "Unknown argument {}.{name}",
                        field.name
                    ));
                }
            }
            for (name, argument) in &definition.arguments {
                if !field.arguments.contains_key(name) {
                    if let Some(default) = &argument.default {
                        field.arguments.insert(name.clone(), default.clone());
                    }
                }
                if let Some(value) = field.arguments.get_mut(name) {
                    *value = self.coerce(&argument.kind, value.take())?;
                } else if argument.kind.required {
                    return Err(format!(
                        "Missing required argument {}.{name}",
                        field.name
                    ));
                }
            }
            let name = named_type(&definition.kind);
            let object = self.types.contains_key(name);
            if object && require_selection && field.selection.is_empty() {
                return Err(format!("{} requires a selection", field.name));
            }
            if !object && !field.selection.is_empty() {
                return Err(format!("{} cannot have a selection", field.name));
            }
            if object {
                self.validate_fields(
                    name,
                    &mut field.selection,
                    require_selection,
                )?;
            }
        }
        Ok(())
    }

    /// Returns whether a failed field invalidates its parent object.
    pub fn required(&self, parent: &str, field: &Field) -> bool {
        field.name == super::TYPENAME
            || self
                .types
                .get(parent)
                .and_then(|fields| fields.get(&field.name))
                .is_some_and(|definition| definition.kind.required)
    }

    /// Selects requested fields and verifies scalar, list and non-null results.
    pub fn project(
        &self,
        parent: &str,
        field: &Field,
        value: &Value,
    ) -> Result<Value> {
        if field.name == super::TYPENAME {
            return Ok(Value::String(parent.into()));
        }
        let definition = self
            .types
            .get(parent)
            .and_then(|fields| fields.get(&field.name))
            .ok_or_else(|| String::from("Invalid projection"))?;
        self.project_value(&definition.kind, &field.selection, value)
    }

    /// Completes a response field, retaining errors at nullable boundaries.
    pub fn complete(
        &self,
        parent: &str,
        field: &Field,
        value: &Value,
    ) -> (Value, Vec<Value>) {
        let mut errors = Vec::new();
        let mut path = alloc::vec![Value::String(field.response_key().into())];
        let value = self
            .complete_field(parent, field, value, &mut path, &mut errors)
            .unwrap_or(Value::Null);
        (value, errors)
    }

    fn complete_field(
        &self,
        parent: &str,
        field: &Field,
        value: &Value,
        path: &mut Vec<Value>,
        errors: &mut Vec<Value>,
    ) -> core::result::Result<Value, ()> {
        if field.name == super::TYPENAME {
            return Ok(Value::String(parent.into()));
        }
        let Some(definition) = self
            .types
            .get(parent)
            .and_then(|fields| fields.get(&field.name))
        else {
            errors.push(json!({"message": "Invalid projection", "path": path}));
            return Err(());
        };
        self.complete_value(
            &definition.kind,
            &field.selection,
            value,
            path,
            errors,
        )
    }

    fn complete_value(
        &self,
        kind: &TypeRef,
        fields: &[Field],
        value: &Value,
        path: &mut Vec<Value>,
        errors: &mut Vec<Value>,
    ) -> core::result::Result<Value, ()> {
        let result = (|| {
            if value.is_null() {
                if kind.required {
                    errors.push(json!({"message": "A non-null result cannot be null", "path": path}));
                    return Err(());
                }
                return Ok(Value::Null);
            }
            if let Some(item) = &kind.list {
                let Some(values) = value.as_array() else {
                    errors.push(json!({"message": "Expected list result", "path": path}));
                    return Err(());
                };
                let mut output = Vec::with_capacity(values.len());
                for (index, value) in values.iter().enumerate() {
                    path.push(json!(index));
                    let value =
                        self.complete_value(item, fields, value, path, errors);
                    path.pop();
                    output.push(value?);
                }
                return Ok(Value::Array(output));
            }
            if !self.types.contains_key(&kind.name) {
                return self.coerce(kind, value.clone()).map_err(|message| {
                    errors.push(json!({"message": message, "path": path}));
                });
            }
            let Some(object) = value.as_object() else {
                errors.push(
                    json!({"message": "Expected object result", "path": path}),
                );
                return Err(());
            };
            let mut output = Map::new();
            for field in fields {
                let value = object.get(&field.name).unwrap_or(&Value::Null);
                path.push(Value::String(field.response_key().into()));
                let value =
                    self.complete_field(&kind.name, field, value, path, errors);
                path.pop();
                output.insert(field.response_key().into(), value?);
            }
            Ok(Value::Object(output))
        })();
        match result {
            Err(()) if !kind.required => Ok(Value::Null),
            result => result,
        }
    }

    fn project_value(
        &self,
        kind: &TypeRef,
        fields: &[Field],
        value: &Value,
    ) -> Result<Value> {
        if value.is_null() {
            return if kind.required {
                Err("A non-null result cannot be null".into())
            } else {
                Ok(Value::Null)
            };
        }
        if let Some(item) = &kind.list {
            let values = value
                .as_array()
                .ok_or_else(|| String::from("Expected list result"))?;
            return values
                .iter()
                .map(|value| self.project_value(item, fields, value))
                .collect::<Result<Vec<_>>>()
                .map(Value::Array);
        }
        if !self.types.contains_key(&kind.name) {
            return self.coerce(kind, value.clone());
        }
        let object = value
            .as_object()
            .ok_or_else(|| String::from("Expected object result"))?;
        let mut output = Map::new();
        for field in fields {
            let value = object.get(&field.name).unwrap_or(&Value::Null);
            output.insert(
                field.response_key().into(),
                self.project(&kind.name, field, value)?,
            );
        }
        Ok(Value::Object(output))
    }
}

fn named_type(kind: &TypeRef) -> &str {
    match &kind.list {
        Some(item) => named_type(item),
        None => &kind.name,
    }
}

fn compatible(variable: &TypeRef, argument: &TypeRef, default: bool) -> bool {
    if argument.required && !variable.required && !default {
        return false;
    }
    match (&variable.list, &argument.list) {
        (Some(variable), Some(argument)) => {
            compatible(variable, argument, false)
        }
        (None, None) => variable.name == argument.name,
        _ => false,
    }
}
