//! SQL catalog relations derived from stored objects.

use alloc::{
    collections::BTreeSet, format, string::String, sync::Arc, vec, vec::Vec,
};

use crate::{
    model::{Catalog, Column, Table, Value},
    syntax::{DataType, TableConstraint},
};

pub fn query_catalog(
    catalog: &Catalog,
    query: &crate::syntax::Query,
) -> Catalog {
    let mut pending = crate::query::referenced_relations(query);
    let mut needed = BTreeSet::new();
    let mut metadata = false;
    while let Some(name) = pending.pop() {
        if !needed.insert(name.clone()) {
            continue;
        }
        metadata |= name.starts_with("information_schema.");
        if let Some(view) = catalog.views.get(&name) {
            pending.extend(crate::query::referenced_relations(view));
        }
    }
    let mut selected = Catalog {
        name: catalog.name.clone(),
        context: catalog.context.clone(),
        ..Catalog::default()
    };
    for (name, table) in &catalog.tables {
        if needed.contains(name) {
            selected.tables.insert(name.clone(), Arc::clone(table));
        } else if metadata {
            selected.tables.insert(
                name.clone(),
                Arc::new(Table {
                    columns: table.columns.clone(),
                    rows: Vec::new(),
                    constraints: table.constraints.clone(),
                }),
            );
        }
    }
    for (name, view) in &catalog.views {
        if needed.contains(name) || metadata {
            selected.views.insert(name.clone(), view.clone());
        }
    }
    for (name, index) in &catalog.indexes {
        if needed.contains(&index.table) {
            selected.indexes.insert(name.clone(), index.clone());
        }
    }
    selected
}

fn text(value: &str) -> Value {
    Value::Text(value.into())
}
fn number(value: usize) -> Value {
    Value::Int(i64::try_from(value).unwrap_or(i64::MAX))
}
fn yes(value: bool) -> Value {
    text(if value { "YES" } else { "NO" })
}
fn object(name: &str) -> (String, String) {
    let parts =
        crate::model::name_parts(name).unwrap_or_else(|_| vec![name.into()]);
    match parts.as_slice() {
        [schema, name] => (schema.clone(), name.clone()),
        _ => ("public".into(), parts.last().cloned().unwrap_or_default()),
    }
}

fn table(names: &[(&str, DataType)], rows: Vec<Vec<Value>>) -> Table {
    Table {
        columns: names
            .iter()
            .map(|(name, data_type)| Column {
                name: (*name).into(),
                data_type: data_type.clone(),
                nullable: true,
                default: None,
            })
            .collect(),
        rows,
        constraints: Vec::new(),
    }
}

fn named_columns<'a>(names: &[&'a str]) -> Vec<(&'a str, DataType)> {
    names.iter().map(|name| (*name, DataType::Text)).collect()
}

fn constraint_name(
    table: &str,
    position: usize,
    constraint: &TableConstraint,
) -> String {
    let name = match constraint {
        TableConstraint::PrimaryKey { name, .. }
        | TableConstraint::Unique { name, .. }
        | TableConstraint::Check { name, .. }
        | TableConstraint::ForeignKey { name, .. } => name,
    };
    name.clone()
        .unwrap_or_else(|| format!("{table}_constraint_{}", position + 1))
}

fn type_name(data_type: &DataType) -> &'static str {
    match data_type {
        DataType::Boolean => "BOOLEAN",
        DataType::Integer => "BIGINT",
        DataType::Real => "DOUBLE PRECISION",
        DataType::Decimal { .. } => "DECIMAL",
        DataType::Text | DataType::VarChar(_) => "CHARACTER VARYING",
        DataType::Char(_) => "CHARACTER",
        DataType::Blob => "BINARY LARGE OBJECT",
        DataType::Date => "DATE",
        DataType::Time => "TIME",
        DataType::Timestamp => "TIMESTAMP",
    }
}

pub fn relation(catalog: &Catalog, name: &str) -> Option<Table> {
    let name = name.strip_prefix("information_schema.")?;
    let db = || text(&catalog.name);
    match View::of(name) {
        Some(View::Schemata) => {
            let mut schemas = BTreeSet::from([
                String::from("public"),
                String::from("information_schema"),
            ]);
            for name in catalog.tables.keys().chain(catalog.views.keys()) {
                schemas.insert(object(name).0);
            }
            Some(table(
                &named_columns(&[
                    "catalog_name",
                    "schema_name",
                    "schema_owner",
                ]),
                schemas
                    .into_iter()
                    .map(|schema| {
                        vec![db(), text(&schema), text(&catalog.context.user)]
                    })
                    .collect(),
            ))
        }
        Some(View::Tables) => {
            let rows = catalog
                .tables
                .keys()
                .map(|name| (name, "BASE TABLE"))
                .chain(catalog.views.keys().map(|name| (name, "VIEW")))
                .map(|(name, kind)| {
                    let (schema, name) = object(name);
                    vec![db(), text(&schema), text(&name), text(kind)]
                })
                .collect();
            Some(table(
                &named_columns(&[
                    "table_catalog",
                    "table_schema",
                    "table_name",
                    "table_type",
                ]),
                rows,
            ))
        }
        Some(View::Columns) => {
            let mut rows = Vec::new();
            for (name, relation) in &catalog.tables {
                let (schema, name) = object(name);
                for (position, column) in relation.columns.iter().enumerate() {
                    let length = match column.data_type {
                        DataType::Char(Some(length))
                        | DataType::VarChar(Some(length)) => {
                            Value::Int(i64::from(length))
                        }
                        _ => Value::Null,
                    };
                    let precision = match column.data_type {
                        DataType::Integer => Value::Int(64),
                        DataType::Real => Value::Int(53),
                        DataType::Decimal { precision, .. } => {
                            Value::Int(i64::from(precision.unwrap_or(38)))
                        }
                        _ => Value::Null,
                    };
                    let scale = match column.data_type {
                        DataType::Integer => Value::Int(0),
                        DataType::Decimal { scale, .. } => {
                            Value::Int(i64::from(scale))
                        }
                        _ => Value::Null,
                    };
                    rows.push(vec![
                        db(),
                        text(&schema),
                        text(&name),
                        text(&column.name),
                        number(position + 1),
                        column
                            .default
                            .as_ref()
                            .map(|value| {
                                text(&crate::syntax::render_expr(value))
                            })
                            .unwrap_or(Value::Null),
                        yes(column.nullable),
                        text(type_name(&column.data_type)),
                        length,
                        precision,
                        scale,
                    ]);
                }
            }
            let mut names = named_columns(&[
                "table_catalog",
                "table_schema",
                "table_name",
                "column_name",
                "ordinal_position",
                "column_default",
                "is_nullable",
                "data_type",
                "character_maximum_length",
                "numeric_precision",
                "numeric_scale",
            ]);
            for index in [4, 8, 9, 10] {
                names[index].1 = DataType::Integer;
            }
            Some(table(&names, rows))
        }
        Some(View::Views) => {
            let rows = catalog
                .views
                .iter()
                .map(|(name, query)| {
                    let (schema, name) = object(name);
                    vec![
                        db(),
                        text(&schema),
                        text(&name),
                        text(&crate::syntax::render_query(query)),
                        text("NONE"),
                        text("NO"),
                    ]
                })
                .collect();
            Some(table(
                &named_columns(&[
                    "table_catalog",
                    "table_schema",
                    "table_name",
                    "view_definition",
                    "check_option",
                    "is_updatable",
                ]),
                rows,
            ))
        }
        Some(View::TableConstraints) => {
            let mut rows = Vec::new();
            for (full_name, relation) in &catalog.tables {
                let (schema, name) = object(full_name);
                for (index, constraint) in
                    relation.constraints.iter().enumerate()
                {
                    let kind = match constraint {
                        TableConstraint::PrimaryKey { .. } => "PRIMARY KEY",
                        TableConstraint::Unique { .. } => "UNIQUE",
                        TableConstraint::Check { .. } => "CHECK",
                        TableConstraint::ForeignKey { .. } => "FOREIGN KEY",
                    };
                    rows.push(vec![
                        db(),
                        text(&schema),
                        text(&constraint_name(&name, index, constraint)),
                        db(),
                        text(&schema),
                        text(&name),
                        text(kind),
                        text("NO"),
                        text("NO"),
                    ]);
                }
            }
            Some(table(
                &named_columns(&[
                    "constraint_catalog",
                    "constraint_schema",
                    "constraint_name",
                    "table_catalog",
                    "table_schema",
                    "table_name",
                    "constraint_type",
                    "is_deferrable",
                    "initially_deferred",
                ]),
                rows,
            ))
        }
        Some(View::KeyColumnUsage) => {
            let mut rows = Vec::new();
            for (full_name, relation) in &catalog.tables {
                let (schema, name) = object(full_name);
                for (index, constraint) in
                    relation.constraints.iter().enumerate()
                {
                    let columns = match constraint {
                        TableConstraint::PrimaryKey { columns, .. }
                        | TableConstraint::Unique { columns, .. }
                        | TableConstraint::ForeignKey { columns, .. } => {
                            columns
                        }
                        TableConstraint::Check { .. } => continue,
                    };
                    for (position, column) in columns.iter().enumerate() {
                        rows.push(vec![
                            db(),
                            text(&schema),
                            text(&constraint_name(&name, index, constraint)),
                            db(),
                            text(&schema),
                            text(&name),
                            text(column),
                            number(position + 1),
                        ]);
                    }
                }
            }
            let mut names = named_columns(&[
                "constraint_catalog",
                "constraint_schema",
                "constraint_name",
                "table_catalog",
                "table_schema",
                "table_name",
                "column_name",
                "ordinal_position",
            ]);
            names[7].1 = DataType::Integer;
            Some(table(&names, rows))
        }
        Some(View::ReferentialConstraints) => {
            let mut rows = Vec::new();
            for (full_name, relation) in &catalog.tables {
                let (schema, name) = object(full_name);
                for (index, constraint) in
                    relation.constraints.iter().enumerate()
                {
                    if let TableConstraint::ForeignKey {
                        foreign_table,
                        referred_columns,
                        on_update,
                        on_delete,
                        ..
                    } = constraint
                    {
                        let (foreign_schema, foreign_name) =
                            object(foreign_table);
                        let target = catalog
                            .tables
                            .get(foreign_table)
                            .and_then(|target| {
                                target.constraints.iter().enumerate().find(
                                    |(_, key)| match key {
                                        TableConstraint::PrimaryKey {
                                            columns,
                                            ..
                                        }
                                        | TableConstraint::Unique {
                                            columns,
                                            ..
                                        } => columns == referred_columns,
                                        _ => false,
                                    },
                                )
                            });
                        let unique = target
                            .map(|(position, key)| {
                                text(&constraint_name(
                                    &foreign_name,
                                    position,
                                    key,
                                ))
                            })
                            .unwrap_or(Value::Null);
                        rows.push(vec![
                            db(),
                            text(&schema),
                            text(&constraint_name(&name, index, constraint)),
                            db(),
                            text(&foreign_schema),
                            unique,
                            text("NONE"),
                            text(action(on_update)),
                            text(action(on_delete)),
                        ]);
                    }
                }
            }
            Some(table(
                &named_columns(&[
                    "constraint_catalog",
                    "constraint_schema",
                    "constraint_name",
                    "unique_constraint_catalog",
                    "unique_constraint_schema",
                    "unique_constraint_name",
                    "match_option",
                    "update_rule",
                    "delete_rule",
                ]),
                rows,
            ))
        }
        None => None,
    }
}

fn action(value: &crate::syntax::ReferentialAction) -> &'static str {
    use crate::syntax::ReferentialAction::*;
    match value {
        NoAction => "NO ACTION",
        Restrict => "RESTRICT",
        Cascade => "CASCADE",
        SetNull => "SET NULL",
        SetDefault => "SET DEFAULT",
    }
}

/// A view of `information_schema`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum View {
    Schemata,
    Tables,
    Columns,
    Views,
    TableConstraints,
    KeyColumnUsage,
    ReferentialConstraints,
}

impl View {
    /// The view `name` names.
    fn of(name: &str) -> Option<Self> {
        match name {
            "schemata" => Some(Self::Schemata),
            "tables" => Some(Self::Tables),
            "columns" => Some(Self::Columns),
            "views" => Some(Self::Views),
            "table_constraints" => Some(Self::TableConstraints),
            "key_column_usage" => Some(Self::KeyColumnUsage),
            "referential_constraints" => Some(Self::ReferentialConstraints),
            _ => None,
        }
    }
}
