use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet, VecDeque},
    format,
    string::{String, ToString},
    sync::Arc,
    vec,
    vec::Vec,
};
use core::cmp::Ordering;

use serde::{Deserialize, Serialize};
use wasm_direct_core::primitive::U64Primitive;

use crate::{
    model::{
        Catalog, Column, Index, ResultSet, SqlError, SqlResult,
        StatementResult, Table, Value, encode_name, name_parts, relation_key,
    },
    query,
    syntax::{
        self, AlterColumnAction, AlterTableAction, DropBehavior, DropObject,
        Expr, InsertSource, Query, ReferentialAction, Select, SelectItem,
        SetExpr, Statement, TableAlias, TableConstraint, TableFactor,
        TableWithJoins,
    },
};

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Savepoint {
    name: String,
    catalog: Catalog,
    changed: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Transaction {
    base: Catalog,
    savepoints: Vec<Savepoint>,
    changed: bool,
    failed: bool,
    read_only: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Prepared {
    types: Vec<syntax::DataType>,
    statement: Arc<Statement>,
    parameters: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Engine {
    catalog: Catalog,
    committed: Catalog,
    transaction: Option<Transaction>,
    dirty: bool,
    #[serde(default)]
    prepared: BTreeMap<String, Prepared>,
    #[serde(default)]
    session_revision: u64,
    #[serde(skip)]
    commands: Option<Arc<VecDeque<Command>>>,
}

/// One command text the engine parsed, with the statements it parsed into.
type Command = (String, Arc<Vec<Statement>>);

/// The clauses of one `UPDATE` statement.
struct Update<'a> {
    name: &'a str,
    alias: Option<&'a str>,
    assignments: &'a [syntax::Assignment],
    from: &'a [syntax::TableWithJoins],
    selection: Option<&'a Expr>,
    returning: &'a [SelectItem],
}

impl Default for Engine {
    fn default() -> Self {
        Self::new(Catalog::default())
    }
}

impl Engine {
    pub fn new(catalog: Catalog) -> Self {
        Self {
            committed: catalog.clone(),
            catalog,
            transaction: None,
            dirty: false,
            prepared: BTreeMap::new(),
            session_revision: 0,
            commands: None,
        }
    }

    pub fn catalog(&self) -> &Catalog {
        &self.catalog
    }

    pub fn committed_catalog(&self) -> &Catalog {
        &self.committed
    }

    pub fn into_catalog(self) -> Catalog {
        self.catalog
    }

    pub fn in_transaction(&self) -> bool {
        self.transaction.is_some()
    }

    pub fn transaction_failed(&self) -> bool {
        self.transaction.as_ref().is_some_and(|t| t.failed)
    }

    pub fn has_changes(&self) -> bool {
        self.dirty
    }

    pub fn has_session_state(&self) -> bool {
        self.in_transaction() || !self.prepared.is_empty()
    }

    pub fn session_revision(&self) -> u64 {
        self.session_revision
    }

    pub fn acknowledge_commit(&mut self) {
        self.dirty = false;
    }

    pub fn abort_statement(&mut self) {
        if let Some(transaction) = &mut self.transaction {
            transaction.failed = true;
        }
    }

    pub fn synchronize(&mut self, catalog: Catalog) -> SqlResult<()> {
        if self.transaction.is_some() {
            return Err(SqlError::new(
                "25001",
                "active transaction owns the session catalog",
            ));
        }
        if self.dirty {
            return Err(SqlError::new(
                "25000",
                "persist the committed catalog before synchronization",
            ));
        }
        self.committed = catalog.clone();
        self.catalog = catalog;
        Ok(())
    }

    pub fn execute(
        &mut self,
        sql: &str,
        params: &[Value],
    ) -> SqlResult<Vec<StatementResult>> {
        self.execute_in(sql, params, None)
    }

    pub fn execute_with_rings(
        &mut self,
        sql: &str,
        params: &[Value],
        rings: &query::RingContext<'_>,
    ) -> SqlResult<Vec<StatementResult>> {
        self.execute_in(sql, params, Some(rings))
    }

    fn execute_in(
        &mut self,
        sql: &str,
        params: &[Value],
        rings: Option<&query::RingContext<'_>>,
    ) -> SqlResult<Vec<StatementResult>> {
        let retained = self.commands.as_ref().and_then(|commands| {
            commands
                .iter()
                .find(|(source, _)| source == sql)
                .map(|(_, statements)| Arc::clone(statements))
        });
        let mut parsed = Vec::new();
        let statements = if let Some(statements) = &retained {
            statements.as_slice()
        } else {
            parsed = match syntax::parse(sql) {
                Ok(statements) => statements,
                Err(error) => {
                    if let Some(transaction) = &mut self.transaction {
                        transaction.failed = true;
                    }
                    return Err(error);
                }
            };
            parsed.as_slice()
        };
        let mut results = Vec::with_capacity(statements.len());
        for statement in statements {
            results.push(self.execute_statement_in(statement, params, rings)?);
        }
        if retained.is_none() && sql.len() <= 4096 {
            let commands = Arc::make_mut(
                self.commands
                    .get_or_insert_with(|| Arc::new(VecDeque::new())),
            );
            if commands.len() == 32 {
                commands.pop_front();
            }
            commands.push_back((sql.to_string(), Arc::new(parsed)));
        }
        Ok(results)
    }

    pub fn copy_rows(
        &mut self,
        name: &str,
        columns: &[String],
        rows: Vec<Vec<Value>>,
        params: &[Value],
    ) -> SqlResult<StatementResult> {
        if self.transaction_failed() {
            return Err(SqlError::new(
                "25P02",
                "restore the transaction with ROLLBACK or ROLLBACK TO SAVEPOINT",
            ));
        }
        let before = self.clone();
        let result = (|| {
            if self
                .transaction
                .as_ref()
                .is_some_and(|transaction| transaction.read_only)
            {
                return Err(SqlError::new(
                    "25006",
                    "COPY requires a read-write transaction",
                ));
            }
            let name = relation_key(name)?;
            let original = self.table(&name)?.clone();
            ensure_distinct_names(columns, "42701", "COPY column")?;
            let targets = if columns.is_empty() {
                (0..original.columns.len()).collect()
            } else {
                column_indices(&original, columns)?
            };
            let mut incoming = Vec::with_capacity(rows.len());
            for values in rows {
                if values.len() != targets.len() {
                    return Err(SqlError::new(
                        "22P04",
                        "COPY row width requires its target columns",
                    ));
                }
                let mut row = vec![Value::Null; original.columns.len()];
                let mut provided = vec![false; row.len()];
                for (&column, value) in targets.iter().zip(values) {
                    row[column] = query::coerce(
                        &value,
                        &original.columns[column].data_type,
                    )?;
                    provided[column] = true;
                }
                for (column, definition) in original.columns.iter().enumerate()
                {
                    if !provided[column] {
                        row[column] = self.default_value(definition, params)?;
                    }
                }
                incoming.push(row);
            }
            let count = incoming.len();
            if count > 0 {
                Arc::make_mut(
                    self.catalog.tables.get_mut(&name).expect("COPY table"),
                )
                .rows
                .extend(incoming);
                self.check_table(&name, params)?;
                self.refresh_indexes(&before.catalog)?;
            }
            let result = self.command("COPY", count, None, count > 0);
            if self.transaction.is_none() && self.dirty {
                self.committed = self.catalog.clone();
            }
            Ok(result)
        })();
        if result.is_err() {
            *self = before;
            self.abort_statement();
        }
        result
    }

    pub fn execute_statement(
        &mut self,
        statement: &Statement,
        params: &[Value],
    ) -> SqlResult<StatementResult> {
        self.execute_statement_in(statement, params, None)
    }

    fn execute_statement_in(
        &mut self,
        statement: &Statement,
        params: &[Value],
        rings: Option<&query::RingContext<'_>>,
    ) -> SqlResult<StatementResult> {
        if self.transaction_failed()
            && !matches!(
                statement,
                Statement::Rollback | Statement::RollbackTo(_)
            )
        {
            return Err(SqlError::new(
                "25P02",
                "restore the transaction with ROLLBACK or ROLLBACK TO SAVEPOINT",
            ));
        }
        if let Statement::Query(query) = statement {
            let result = match rings {
                Some(rings) => {
                    query::run_with_rings(&self.catalog, query, params, rings)
                }
                None => query::run(&self.catalog, query, params),
            };
            if result.is_err() {
                self.abort_statement();
            }
            return result.map(|data| {
                self.command("SELECT", data.rows.len(), Some(data), false)
            });
        }
        if let Statement::Execute { name, arguments } = statement {
            let result = self.execute_prepared(name, arguments, params, rings);
            if result.is_err() {
                self.abort_statement();
            }
            return result;
        }
        if let Statement::Copy {
            table,
            columns,
            source: Some(source),
            delimiter,
            quote,
            header,
            null,
        } = statement
        {
            let result = (|| {
                let devices = rings
                    .and_then(|rings| rings.comparison)
                    .ok_or_else(|| {
                        SqlError::new(
                            "55000",
                            "COPY file source requires its device ring",
                        )
                    })?;
                let mut decoder = crate::copy::Decoder::new(
                    *delimiter, *quote, *header, null,
                );
                devices.read_source(source, |bytes| decoder.push(bytes))?;
                self.copy_rows(table, columns, decoder.finish()?, params)
            })();
            if result.is_err() {
                self.abort_statement();
            }
            return result;
        }
        let before = self.clone();
        let mut result =
            if self.transaction.as_ref().is_some_and(|t| t.read_only)
                && writes_catalog(statement)
            {
                Err(SqlError::new(
                    "25006",
                    "statement requires a read-write transaction",
                ))
            } else if writes_catalog(statement) {
                canonical_statement(statement)
                    .and_then(|statement| self.dispatch(&statement, params))
            } else {
                self.dispatch(statement, params)
            };
        if result.is_ok() && writes_catalog(statement) {
            result = self.refresh_indexes(&before.catalog).and(result);
            if result.is_ok() && self.transaction.is_none() && self.dirty {
                self.committed = self.catalog.clone();
            }
        }
        if result.is_err() {
            *self = before;
            if let Some(transaction) = &mut self.transaction {
                transaction.failed = true;
            }
        }
        result
    }

    fn dispatch(
        &mut self,
        statement: &Statement,
        params: &[Value],
    ) -> SqlResult<StatementResult> {
        for name in written_relations(statement) {
            if name.starts_with("information_schema.") {
                return Err(SqlError::new(
                    "42501",
                    "information_schema relations require read-only access",
                ));
            }
        }
        match statement {
            Statement::Copy { .. } => Err(SqlError::new(
                "55000",
                "COPY FROM STDIN uses the HTTP request data field",
            )),
            Statement::Query(query) => {
                let data = query::run(&self.catalog, query, params)?;
                Ok(self.command("SELECT", data.rows.len(), Some(data), false))
            }
            Statement::CreateTable {
                name,
                if_not_exists,
                columns,
                constraints,
            } => {
                if self.catalog.tables.contains_key(name)
                    || self.catalog.views.contains_key(name)
                {
                    if *if_not_exists {
                        return Ok(self.command(
                            "CREATE TABLE",
                            0,
                            None,
                            false,
                        ));
                    }
                    return Err(SqlError::new(
                        "42P07",
                        format!("relation {name} already exists"),
                    ));
                }
                let mut table = Table {
                    columns: columns.clone(),
                    rows: Vec::new(),
                    constraints: constraints.clone(),
                };
                prepare_table(name, &mut table)?;
                for column in &table.columns {
                    if let Some(expression) = &column.default {
                        query::bind_expression(
                            &self.catalog,
                            expression,
                            &[],
                            &[],
                        )?;
                    }
                }
                self.catalog.tables.insert(name.clone(), Arc::new(table));
                self.resolve_foreign_keys(name)?;
                self.check_table(name, params)?;
                Ok(self.command("CREATE TABLE", 0, None, true))
            }
            Statement::CreateView {
                name,
                or_replace,
                columns,
                query: definition,
            } => {
                if self.catalog.tables.contains_key(name)
                    || (self.catalog.views.contains_key(name) && !or_replace)
                {
                    return Err(SqlError::new(
                        "42P07",
                        format!("relation {name} already exists"),
                    ));
                }
                ensure_storable_query(definition)?;
                if query::referenced_relations(definition)
                    .iter()
                    .any(|relation| relation == name)
                {
                    return Err(SqlError::new(
                        "42P17",
                        "view definition forms a direct cycle",
                    ));
                }
                let mut stored = definition.clone();
                let output = query::run(&self.catalog, &stored, &[])?;
                if !columns.is_empty() {
                    if columns.len() != output.columns.len() {
                        return Err(SqlError::new(
                            "42601",
                            "view column count differs from its query",
                        ));
                    }
                    ensure_distinct_names(columns, "42701", "view column")?;
                    stored = named_view_query(stored, columns);
                } else {
                    ensure_distinct_names(
                        &output.columns,
                        "42701",
                        "view column",
                    )?;
                }
                if let Some(previous) = self.catalog.views.get(name) {
                    let old = query::run(&self.catalog, previous, &[])?;
                    let replacement = if columns.is_empty() {
                        &output.columns
                    } else {
                        columns
                    };
                    if &old.columns != replacement {
                        return Err(SqlError::new(
                            "42P16",
                            "replacement view requires the existing output columns",
                        ));
                    }
                }
                self.catalog.views.insert(name.clone(), stored);
                ensure_view_acyclic(&self.catalog, name, &mut BTreeSet::new())?;
                Ok(self.command("CREATE VIEW", 0, None, true))
            }
            Statement::Insert {
                table,
                columns,
                source,
                conflict,
                returning,
            } => self.insert(
                table,
                columns,
                source,
                conflict.as_ref(),
                returning,
                params,
            ),
            Statement::Update {
                table,
                alias,
                assignments,
                from,
                selection,
                returning,
            } => self.update(
                Update {
                    name: table,
                    alias: alias.as_deref(),
                    assignments,
                    from,
                    selection: selection.as_ref(),
                    returning,
                },
                params,
            ),
            Statement::Delete {
                table,
                alias,
                using,
                selection,
                returning,
            } => self.delete(
                table,
                alias.as_deref(),
                using,
                selection.as_ref(),
                returning,
                params,
            ),
            Statement::Merge {
                table,
                alias,
                source,
                on,
                clauses,
            } => {
                self.merge(table, alias.as_deref(), source, on, clauses, params)
            }
            Statement::AlterTable { name, actions } => {
                self.alter_table(name, actions, params)
            }
            Statement::Drop {
                object,
                names,
                if_exists,
                behavior,
            } => self.drop_objects(*object, names, *if_exists, *behavior),
            Statement::Begin { read_only } => {
                if self.transaction.is_some() {
                    return Err(SqlError::new(
                        "25001",
                        "session already has an active transaction",
                    ));
                }
                self.transaction = Some(Transaction {
                    base: self.catalog.clone(),
                    savepoints: Vec::new(),
                    changed: false,
                    failed: false,
                    read_only: read_only.unwrap_or(false),
                });
                Ok(self.command("BEGIN", 0, None, false))
            }
            Statement::Commit => {
                let transaction = self.transaction.take().ok_or_else(|| {
                    SqlError::new(
                        "25P01",
                        "COMMIT requires an active transaction",
                    )
                })?;
                if transaction.changed {
                    self.committed = self.catalog.clone();
                    self.dirty = true;
                }
                Ok(self.command("COMMIT", 0, None, false))
            }
            Statement::Rollback => {
                let transaction = self.transaction.take().ok_or_else(|| {
                    SqlError::new(
                        "25P01",
                        "ROLLBACK requires an active transaction",
                    )
                })?;
                self.catalog = transaction.base;
                Ok(self.command("ROLLBACK", 0, None, false))
            }
            Statement::Savepoint(name) => {
                let transaction =
                    self.transaction.as_mut().ok_or_else(|| {
                        SqlError::new(
                            "25P01",
                            "SAVEPOINT requires an active transaction",
                        )
                    })?;
                transaction.savepoints.push(Savepoint {
                    name: name.clone(),
                    catalog: self.catalog.clone(),
                    changed: transaction.changed,
                });
                Ok(self.command("SAVEPOINT", 0, None, false))
            }
            Statement::ReleaseSavepoint(name) => {
                let transaction =
                    self.transaction.as_mut().ok_or_else(|| {
                        SqlError::new(
                            "25P01",
                            "RELEASE SAVEPOINT requires an active transaction",
                        )
                    })?;
                let index = transaction
                    .savepoints
                    .iter()
                    .rposition(|point| point.name == *name)
                    .ok_or_else(|| {
                        SqlError::new(
                            "3B001",
                            format!("savepoint {name} is undefined"),
                        )
                    })?;
                transaction.savepoints.truncate(index);
                Ok(self.command("RELEASE", 0, None, false))
            }
            Statement::RollbackTo(name) => {
                let transaction =
                    self.transaction.as_mut().ok_or_else(|| {
                        SqlError::new(
                            "25P01",
                            "ROLLBACK TO requires an active transaction",
                        )
                    })?;
                let index = transaction
                    .savepoints
                    .iter()
                    .rposition(|point| point.name == *name)
                    .ok_or_else(|| {
                        SqlError::new(
                            "3B001",
                            format!("savepoint {name} is undefined"),
                        )
                    })?;
                let point = &transaction.savepoints[index];
                self.catalog = point.catalog.clone();
                transaction.changed = point.changed;
                transaction.failed = false;
                transaction.savepoints.truncate(index + 1);
                Ok(self.command("ROLLBACK", 0, None, false))
            }
            Statement::CreateIndex {
                name,
                table,
                columns,
                unique,
                if_not_exists,
            } => {
                if self.catalog.indexes.contains_key(name)
                    || self.catalog.tables.contains_key(name)
                    || self.catalog.views.contains_key(name)
                {
                    if *if_not_exists {
                        return Ok(self.command(
                            "CREATE INDEX",
                            0,
                            None,
                            false,
                        ));
                    }
                    return Err(SqlError::new(
                        "42P07",
                        format!("object {name} already exists"),
                    ));
                }
                ensure_distinct_names(columns, "42701", "index column")?;
                column_indices(self.table(table)?, columns)?;
                if name_parts(name)?[0] != name_parts(table)?[0] {
                    return Err(SqlError::new(
                        "42P15",
                        "index and table require the same schema",
                    ));
                }
                self.catalog.indexes.insert(
                    name.clone(),
                    Index {
                        table: table.clone(),
                        columns: columns.clone(),
                        unique: *unique,
                        rows: Arc::new(Vec::new()),
                        integer_columns: Arc::new(Vec::new()),
                        integer_ranges: Arc::new(Vec::new()),
                    },
                );
                Ok(self.command("CREATE INDEX", 0, None, true))
            }
            Statement::DropIndex { names, if_exists } => {
                let mut changed = false;
                for name in names {
                    if self.catalog.indexes.remove(name).is_some() {
                        changed = true;
                    } else if !if_exists {
                        return Err(SqlError::new(
                            "42704",
                            format!("index {name} requires a catalog entry"),
                        ));
                    }
                }
                Ok(self.command("DROP INDEX", 0, None, changed))
            }
            Statement::Truncate { names, behavior } => {
                self.truncate(names, *behavior)
            }
            Statement::CreateTableAs {
                name,
                if_not_exists,
                columns,
                query: definition,
                with_data,
            } => {
                if self.catalog.tables.contains_key(name)
                    || self.catalog.views.contains_key(name)
                    || self.catalog.indexes.contains_key(name)
                {
                    if *if_not_exists {
                        return Ok(self.command(
                            "CREATE TABLE AS",
                            0,
                            None,
                            false,
                        ));
                    }
                    return Err(SqlError::new(
                        "42P07",
                        format!("object {name} already exists"),
                    ));
                }
                let data = query::run(&self.catalog, definition, params)?;
                let width = data.columns.len();
                let names = if columns.is_empty() {
                    data.columns
                } else {
                    columns.clone()
                };
                if names.len() != width {
                    return Err(SqlError::new(
                        "42601",
                        "table columns require the query width",
                    ));
                }
                ensure_distinct_names(&names, "42701", "table column")?;
                let columns = names
                    .into_iter()
                    .enumerate()
                    .map(|(position, name)| Column {
                        name,
                        nullable: true,
                        default: None,
                        data_type: data
                            .rows
                            .iter()
                            .filter_map(|row| row.get(position))
                            .find(|value| !value.is_null())
                            .map(value_type)
                            .unwrap_or(syntax::DataType::Text),
                    })
                    .collect();
                let rows = if *with_data { data.rows } else { Vec::new() };
                let count = rows.len();
                self.catalog.tables.insert(
                    name.clone(),
                    Arc::new(Table {
                        columns,
                        rows,
                        constraints: Vec::new(),
                    }),
                );
                Ok(self.command("CREATE TABLE AS", count, None, true))
            }
            Statement::Prepare {
                name,
                types,
                statement,
            } => {
                if self.prepared.contains_key(name) {
                    return Err(SqlError::new(
                        "42P05",
                        format!("prepared statement {name} already exists"),
                    ));
                }
                if !matches!(
                    statement.as_ref(),
                    Statement::Query(_)
                        | Statement::Insert { .. }
                        | Statement::Update { .. }
                        | Statement::Delete { .. }
                        | Statement::Merge { .. }
                ) {
                    return Err(SqlError::new(
                        "0A000",
                        "PREPARE supports query and row mutation statements",
                    ));
                }
                let parameters = parameter_count(statement);
                if !types.is_empty() && types.len() < parameters {
                    return Err(SqlError::new(
                        "42P02",
                        "declared types require every parameter position",
                    ));
                }
                self.prepared.insert(
                    name.clone(),
                    Prepared {
                        types: types.clone(),
                        statement: Arc::new(statement.as_ref().clone()),
                        parameters,
                    },
                );
                self.session_revision = self.session_revision.wrapping_add(1);
                Ok(self.command("PREPARE", 0, None, false))
            }
            Statement::Execute { name, arguments } => {
                self.execute_prepared(name, arguments, params, None)
            }
            Statement::Deallocate(name) => {
                if let Some(name) = name {
                    if self.prepared.remove(name).is_none() {
                        return Err(SqlError::new(
                            "26000",
                            format!(
                                "prepared statement {name} requires PREPARE"
                            ),
                        ));
                    }
                } else {
                    self.prepared.clear();
                }
                self.session_revision = self.session_revision.wrapping_add(1);
                Ok(self.command("DEALLOCATE", 0, None, false))
            }
            Statement::Explain {
                query: definition,
                analyze,
            } => {
                let mut rows = query::explain(&self.catalog, definition)?;
                if *analyze {
                    let data = query::run(&self.catalog, definition, params)?;
                    rows.push(vec![Value::Text(format!(
                        "Actual Rows: {}",
                        data.rows.len()
                    ))]);
                }
                let data = ResultSet {
                    columns: vec!["QUERY PLAN".into()],
                    rows,
                };
                Ok(self.command("EXPLAIN", data.rows.len(), Some(data), false))
            }
        }
    }

    fn execute_prepared(
        &mut self,
        name: &str,
        arguments: &[Expr],
        params: &[Value],
        rings: Option<&query::RingContext<'_>>,
    ) -> SqlResult<StatementResult> {
        let prepared = self.prepared.get(name).cloned().ok_or_else(|| {
            SqlError::new(
                "26000",
                format!("prepared statement {name} requires PREPARE"),
            )
        })?;
        let expected = prepared.parameters.max(prepared.types.len());
        if arguments.len() != expected {
            return Err(SqlError::new(
                "42601",
                format!("prepared statement requires {expected} arguments"),
            ));
        }
        let values = arguments
            .iter()
            .enumerate()
            .map(|(index, argument)| {
                let value =
                    query::evaluate(&self.catalog, argument, &[], &[], params)?;
                match prepared.types.get(index) {
                    Some(kind) => query::coerce(&value, kind),
                    None => Ok(value),
                }
            })
            .collect::<SqlResult<Vec<_>>>()?;
        self.execute_statement_in(&prepared.statement, &values, rings)
    }

    fn insert(
        &mut self,
        name: &str,
        columns: &[String],
        source: &InsertSource,
        conflict: Option<&syntax::Conflict>,
        returning: &[SelectItem],
        params: &[Value],
    ) -> SqlResult<StatementResult> {
        let original = self.table(name)?.clone();
        let target_columns = if columns.is_empty() {
            (0..original.columns.len()).collect()
        } else {
            ensure_distinct_names(columns, "42701", "INSERT column")?;
            column_indices(&original, columns)?
        };
        let expressions = match source {
            InsertSource::DefaultValues => {
                Some(vec![vec![Expr::Default; target_columns.len()]])
            }
            InsertSource::Query(source)
                if source.with.is_empty()
                    && source.order_by.is_empty()
                    && source.limit.is_none()
                    && source.offset.is_none() =>
            {
                match &source.body {
                    SetExpr::Values(rows) => Some(rows.clone()),
                    _ => None,
                }
            }
            _ => None,
        };
        let mut inserted = Vec::new();
        if let Some(rows) = expressions {
            for expressions in rows {
                if expressions.len() != target_columns.len() {
                    return Err(SqlError::new(
                        "42601",
                        "INSERT value count differs from target columns",
                    ));
                }
                let mut row = vec![Value::Null; original.columns.len()];
                let mut provided = vec![false; row.len()];
                for (&index, expression) in
                    target_columns.iter().zip(expressions)
                {
                    row[index] = if expression == Expr::Default {
                        self.default_value(&original.columns[index], params)?
                    } else {
                        query::coerce(
                            &query::evaluate(
                                &self.catalog,
                                &expression,
                                &[],
                                &[],
                                params,
                            )?,
                            &original.columns[index].data_type,
                        )?
                    };
                    provided[index] = true;
                }
                for (index, column) in original.columns.iter().enumerate() {
                    if !provided[index] {
                        row[index] = self.default_value(column, params)?;
                    }
                }
                inserted.push(row);
            }
        } else if let InsertSource::Query(source) = source {
            let data = query::run(&self.catalog, source, params)?;
            if data.columns.len() != target_columns.len() {
                return Err(SqlError::new(
                    "42601",
                    "INSERT query width differs from target columns",
                ));
            }
            for values in data.rows {
                if values.len() != target_columns.len() {
                    return Err(SqlError::new(
                        "21000",
                        "INSERT query row width differs from its columns",
                    ));
                }
                let mut row = vec![Value::Null; original.columns.len()];
                let mut provided = vec![false; row.len()];
                for (&index, value) in target_columns.iter().zip(values) {
                    row[index] = query::coerce(
                        &value,
                        &original.columns[index].data_type,
                    )?;
                    provided[index] = true;
                }
                for (index, column) in original.columns.iter().enumerate() {
                    if !provided[index] {
                        row[index] = self.default_value(column, params)?;
                    }
                }
                inserted.push(row);
            }
        }
        if let Some(conflict) = conflict {
            inserted =
                self.upsert(name, &original, inserted, conflict, params)?;
        }
        let count = inserted.len();
        if count > 0 {
            if conflict.is_none() {
                let table = Arc::make_mut(
                    self.catalog
                        .tables
                        .get_mut(name)
                        .expect("table obtained above"),
                );
                table.rows.extend(inserted.iter().cloned());
            }
            self.check_table(name, params)?;
        }
        let data =
            self.returning(name, &original, &inserted, returning, params)?;
        Ok(self.command("INSERT", count, data, count > 0))
    }

    fn update(
        &mut self,
        update: Update<'_>,
        params: &[Value],
    ) -> SqlResult<StatementResult> {
        let Update {
            name,
            alias,
            assignments,
            from,
            selection,
            returning,
        } = update;
        let original = self.table(name)?.clone();
        ensure_distinct_names(
            &assignments
                .iter()
                .map(|a| a.column.clone())
                .collect::<Vec<_>>(),
            "42701",
            "UPDATE column",
        )?;
        let indices = assignments
            .iter()
            .map(|a| column_index(&original, &a.column))
            .collect::<SqlResult<Vec<_>>>()?;
        let qualifier = alias
            .map(|alias| encode_name(&[alias.into()]))
            .unwrap_or_else(|| name.into());
        let scope = row_columns(&qualifier, &original)?;
        let input = query::mutation_input(&self.catalog, from, &scope, params)?;
        if let Some(expression) = selection {
            input.bind(&self.catalog, expression, params)?;
        }
        for assignment in assignments {
            if assignment.value != Expr::Default {
                input.bind(&self.catalog, &assignment.value, params)?;
            }
        }
        let mut updated = original.clone();
        let mut changed = Vec::new();
        let mut returned = Vec::new();
        let mut events = VecDeque::new();
        for (index, row) in original.rows.iter().enumerate() {
            let mut matched = None;
            for source in &input.rows {
                let values =
                    row.iter().chain(source).cloned().collect::<Vec<_>>();
                if selection
                    .map(|expr| {
                        input.predicate(&self.catalog, expr, &values, params)
                    })
                    .transpose()?
                    .unwrap_or(true)
                {
                    matched = Some(values);
                    break;
                }
            }
            let Some(values) = matched else {
                continue;
            };
            let mut next = row.clone();
            for (assignment, &column) in assignments.iter().zip(&indices) {
                next[column] = if assignment.value == Expr::Default {
                    self.default_value(&original.columns[column], params)?
                } else {
                    query::coerce(
                        &input.value(
                            &self.catalog,
                            &assignment.value,
                            &values,
                            params,
                        )?,
                        &original.columns[column].data_type,
                    )?
                };
            }
            updated.rows[index] = next.clone();
            if !returning.is_empty() {
                returned.push(
                    next.iter()
                        .chain(&values[original.columns.len()..])
                        .cloned()
                        .collect(),
                );
            }
            events.push_back(RowChange {
                table: name.into(),
                old: row.clone(),
                new: Some(next.clone()),
            });
            changed.push(next);
        }
        let count = changed.len();
        if count > 0 {
            self.catalog.tables.insert(name.into(), Arc::new(updated));
            let affected = self.cascade_changes(events, params)?;
            self.check_relations(
                core::iter::once(name).chain(
                    affected
                        .iter()
                        .map(String::as_str)
                        .filter(|table| *table != name),
                ),
                params,
            )?;
        }
        let data =
            input.returning(&self.catalog, returning, &returned, params)?;
        Ok(self.command("UPDATE", count, data, count > 0))
    }

    fn delete(
        &mut self,
        name: &str,
        alias: Option<&str>,
        using: &[syntax::TableWithJoins],
        selection: Option<&Expr>,
        returning: &[SelectItem],
        params: &[Value],
    ) -> SqlResult<StatementResult> {
        let original = self.table(name)?.clone();
        let qualifier = alias
            .map(|alias| encode_name(&[alias.into()]))
            .unwrap_or_else(|| name.into());
        let scope = row_columns(&qualifier, &original)?;
        let input =
            query::mutation_input(&self.catalog, using, &scope, params)?;
        if let Some(expression) = selection {
            input.bind(&self.catalog, expression, params)?;
        }
        let mut remaining = Vec::new();
        let mut deleted = Vec::new();
        let mut returned = Vec::new();
        let mut events = VecDeque::new();
        for row in &original.rows {
            let mut selected = false;
            for source in &input.rows {
                let values =
                    row.iter().chain(source).cloned().collect::<Vec<_>>();
                if selection
                    .map(|expr| {
                        input.predicate(&self.catalog, expr, &values, params)
                    })
                    .transpose()?
                    .unwrap_or(true)
                {
                    if !returning.is_empty() {
                        returned.push(values);
                    }
                    selected = true;
                    break;
                }
            }
            if selected {
                deleted.push(row.clone());
                events.push_back(RowChange {
                    table: name.into(),
                    old: row.clone(),
                    new: None,
                });
            } else {
                remaining.push(row.clone());
            }
        }
        let data =
            input.returning(&self.catalog, returning, &returned, params)?;
        let count = deleted.len();
        if count > 0 {
            let table = Arc::make_mut(
                self.catalog
                    .tables
                    .get_mut(name)
                    .expect("table obtained above"),
            );
            table.rows = remaining;
            let affected = self.cascade_changes(events, params)?;
            self.check_relations(
                core::iter::once(name).chain(
                    affected
                        .iter()
                        .map(String::as_str)
                        .filter(|table| *table != name),
                ),
                params,
            )?;
        }
        Ok(self.command("DELETE", count, data, count > 0))
    }

    fn merge(
        &mut self,
        name: &str,
        alias: Option<&str>,
        source: &syntax::TableFactor,
        on: &Expr,
        clauses: &[syntax::MergeClause],
        params: &[Value],
    ) -> SqlResult<StatementResult> {
        use syntax::{MergeAction, MergeMatch, TableWithJoins};
        let original = self.table(name)?.clone();
        let qualifier = alias
            .map(|alias| encode_name(&[alias.into()]))
            .unwrap_or_else(|| name.into());
        let scope = row_columns(&qualifier, &original)?;
        let input = query::mutation_input(
            &self.catalog,
            &[TableWithJoins {
                relation: source.clone(),
                joins: Vec::new(),
            }],
            &scope,
            params,
        )?;
        input.bind(&self.catalog, on, params)?;
        for clause in clauses {
            if let Some(condition) = &clause.condition {
                input.bind(&self.catalog, condition, params)?;
            }
            match &clause.action {
                MergeAction::Update(assignments) => {
                    ensure_distinct_names(
                        &assignments
                            .iter()
                            .map(|a| a.column.clone())
                            .collect::<Vec<_>>(),
                        "42701",
                        "MERGE column",
                    )?;
                    for assignment in assignments {
                        column_index(&original, &assignment.column)?;
                        if assignment.value != Expr::Default {
                            input.bind(
                                &self.catalog,
                                &assignment.value,
                                params,
                            )?;
                        }
                    }
                }
                MergeAction::Insert { columns, values } => {
                    ensure_distinct_names(columns, "42701", "MERGE column")?;
                    let width = if columns.is_empty() {
                        original.columns.len()
                    } else {
                        column_indices(&original, columns)?.len()
                    };
                    if !values.is_empty() && values.len() != width {
                        return Err(SqlError::new(
                            "42601",
                            "MERGE INSERT width differs from target columns",
                        ));
                    }
                    for value in values {
                        if *value != Expr::Default {
                            input.bind(&self.catalog, value, params)?;
                        }
                    }
                }
                _ => {}
            }
        }
        let mut candidates = Vec::new();
        let mut matched = BTreeSet::new();
        let null_target = vec![Value::Null; original.columns.len()];
        for source in &input.rows {
            let mut found = false;
            for (position, target) in original.rows.iter().enumerate() {
                let values =
                    target.iter().chain(source).cloned().collect::<Vec<_>>();
                if input.predicate(&self.catalog, on, &values, params)? {
                    found = true;
                    matched.insert(position);
                    candidates.push((
                        MergeMatch::Matched,
                        Some(position),
                        values,
                    ));
                }
            }
            if !found {
                candidates.push((
                    MergeMatch::Target,
                    None,
                    null_target.iter().chain(source).cloned().collect(),
                ));
            }
        }
        if clauses
            .iter()
            .any(|clause| clause.kind == MergeMatch::Source)
        {
            let source_width =
                input.rows.first().map(Vec::len).unwrap_or_else(|| {
                    input.source_width(original.columns.len())
                });
            for (position, target) in original.rows.iter().enumerate() {
                if !matched.contains(&position) {
                    let mut values = target.clone();
                    values.extend(core::iter::repeat_n(
                        Value::Null,
                        source_width,
                    ));
                    candidates.push((
                        MergeMatch::Source,
                        Some(position),
                        values,
                    ));
                }
            }
        }
        let mut rows =
            original.rows.iter().cloned().map(Some).collect::<Vec<_>>();
        let mut inserted = Vec::new();
        let mut touched = BTreeSet::new();
        let mut events = VecDeque::new();
        let mut count = 0;
        for (kind, position, values) in candidates {
            for clause in clauses.iter().filter(|clause| clause.kind == kind) {
                if let Some(condition) = &clause.condition
                    && !input.predicate(
                        &self.catalog,
                        condition,
                        &values,
                        params,
                    )?
                {
                    continue;
                }
                if !matches!(clause.action, MergeAction::Nothing) {
                    if let Some(position) = position
                        && !touched.insert(position)
                    {
                        return Err(SqlError::new(
                            "21000",
                            "MERGE requires one mutation per target row",
                        ));
                    }
                    count += 1;
                }
                match &clause.action {
                    MergeAction::Nothing => {}
                    MergeAction::Delete => {
                        let position = position.ok_or_else(|| {
                            SqlError::new(
                                "42601",
                                "MERGE DELETE requires a target row",
                            )
                        })?;
                        rows[position] = None;
                        events.push_back(RowChange {
                            table: name.into(),
                            old: original.rows[position].clone(),
                            new: None,
                        });
                    }
                    MergeAction::Update(assignments) => {
                        let position = position.ok_or_else(|| {
                            SqlError::new(
                                "42601",
                                "MERGE UPDATE requires a target row",
                            )
                        })?;
                        let mut next = original.rows[position].clone();
                        for assignment in assignments {
                            let column =
                                column_index(&original, &assignment.column)?;
                            next[column] = if assignment.value == Expr::Default
                            {
                                self.default_value(
                                    &original.columns[column],
                                    params,
                                )?
                            } else {
                                query::coerce(
                                    &input.value(
                                        &self.catalog,
                                        &assignment.value,
                                        &values,
                                        params,
                                    )?,
                                    &original.columns[column].data_type,
                                )?
                            };
                        }
                        events.push_back(RowChange {
                            table: name.into(),
                            old: original.rows[position].clone(),
                            new: Some(next.clone()),
                        });
                        rows[position] = Some(next);
                    }
                    MergeAction::Insert {
                        columns,
                        values: expressions,
                    } => {
                        let columns = if columns.is_empty() {
                            (0..original.columns.len()).collect()
                        } else {
                            column_indices(&original, columns)?
                        };
                        let mut next =
                            vec![Value::Null; original.columns.len()];
                        let mut provided = vec![false; original.columns.len()];
                        for (&column, expression) in
                            columns.iter().zip(expressions)
                        {
                            if *expression != Expr::Default {
                                next[column] = query::coerce(
                                    &input.value(
                                        &self.catalog,
                                        expression,
                                        &values,
                                        params,
                                    )?,
                                    &original.columns[column].data_type,
                                )?;
                                provided[column] = true;
                            }
                        }
                        for (index, column) in
                            original.columns.iter().enumerate()
                        {
                            if !provided[index] {
                                next[index] =
                                    self.default_value(column, params)?;
                            }
                        }
                        inserted.push(next);
                    }
                }
                break;
            }
        }
        if count > 0 {
            let mut table = original;
            table.rows = rows.into_iter().flatten().chain(inserted).collect();
            self.catalog.tables.insert(name.into(), Arc::new(table));
            let affected = self.cascade_changes(events, params)?;
            self.check_relations(
                core::iter::once(name).chain(
                    affected
                        .iter()
                        .map(String::as_str)
                        .filter(|table| *table != name),
                ),
                params,
            )?;
        }
        Ok(self.command("MERGE", count, None, count > 0))
    }

    fn upsert(
        &mut self,
        name: &str,
        original: &Table,
        incoming: Vec<Vec<Value>>,
        conflict: &syntax::Conflict,
        params: &[Value],
    ) -> SqlResult<Vec<Vec<Value>>> {
        let mut keys = Vec::new();
        for constraint in &original.constraints {
            if let TableConstraint::PrimaryKey { columns, .. }
            | TableConstraint::Unique { columns, .. } = constraint
                && conflict.constraint.as_deref().is_none_or(|name| {
                    constraint_name(constraint) == Some(name)
                })
                && (conflict.columns.is_empty()
                    || same_columns(columns, &conflict.columns))
            {
                keys.push(column_indices(original, columns)?);
            }
        }
        if conflict.constraint.is_none() {
            for index in self
                .catalog
                .indexes
                .values()
                .filter(|index| index.unique && index.table == name)
            {
                if conflict.columns.is_empty()
                    || same_columns(&index.columns, &conflict.columns)
                {
                    keys.push(column_indices(original, &index.columns)?);
                }
            }
        }
        let update =
            matches!(conflict.action, syntax::ConflictAction::Update { .. });
        if (!conflict.columns.is_empty()
            || conflict.constraint.is_some()
            || update)
            && keys.is_empty()
        {
            return Err(SqlError::new(
                "42P10",
                "ON CONFLICT target requires a unique key",
            ));
        }
        if update
            && conflict.columns.is_empty()
            && conflict.constraint.is_none()
        {
            return Err(SqlError::new(
                "42601",
                "DO UPDATE requires a conflict target",
            ));
        }
        let mut target = original.clone();
        let mut answer = Vec::new();
        let mut touched = BTreeSet::new();
        let mut events = VecDeque::new();
        let mut scope = row_columns(name, original)?;
        scope.extend(row_columns("excluded", original)?);
        if let syntax::ConflictAction::Update {
            assignments,
            selection,
        } = &conflict.action
        {
            ensure_distinct_names(
                &assignments
                    .iter()
                    .map(|a| a.column.clone())
                    .collect::<Vec<_>>(),
                "42701",
                "UPDATE column",
            )?;
            for assignment in assignments {
                column_index(original, &assignment.column)?;
                if assignment.value != Expr::Default {
                    query::conflict_expression(
                        &self.catalog,
                        &assignment.value,
                        &scope,
                        None,
                        params,
                    )?;
                }
            }
            if let Some(selection) = selection {
                query::conflict_expression(
                    &self.catalog,
                    selection,
                    &scope,
                    None,
                    params,
                )?;
            }
        }
        for incoming in incoming {
            let mut found = None;
            for columns in &keys {
                if columns.iter().any(|column| incoming[*column].is_null()) {
                    continue;
                }
                for (position, row) in target.rows.iter().enumerate() {
                    if keys_equal(row, columns, &incoming, columns)? {
                        found = Some(position);
                        break;
                    }
                }
                if found.is_some() {
                    break;
                }
            }
            if let Some(position) = found {
                let syntax::ConflictAction::Update {
                    assignments,
                    selection,
                } = &conflict.action
                else {
                    continue;
                };
                let old = target.rows[position].clone();
                let values =
                    old.iter().chain(&incoming).cloned().collect::<Vec<_>>();
                if let Some(selection) = selection
                    && query::conflict_expression(
                        &self.catalog,
                        selection,
                        &scope,
                        Some(&values),
                        params,
                    )? != Value::Bool(true)
                {
                    continue;
                }
                if !touched.insert(position) {
                    return Err(SqlError::new(
                        "21000",
                        "DO UPDATE requires a single change per target row",
                    ));
                }
                let mut row = old.clone();
                for assignment in assignments {
                    let column = column_index(original, &assignment.column)?;
                    row[column] = if assignment.value == Expr::Default {
                        self.default_value(&original.columns[column], params)?
                    } else {
                        query::coerce(
                            &query::conflict_expression(
                                &self.catalog,
                                &assignment.value,
                                &scope,
                                Some(&values),
                                params,
                            )?,
                            &original.columns[column].data_type,
                        )?
                    };
                }
                target.rows[position] = row.clone();
                events.push_back(RowChange {
                    table: name.into(),
                    old,
                    new: Some(row.clone()),
                });
                answer.push(row);
            } else {
                touched.insert(target.rows.len());
                target.rows.push(incoming.clone());
                answer.push(incoming);
            }
        }
        if !answer.is_empty() {
            self.catalog.tables.insert(name.into(), Arc::new(target));
            let affected = self.cascade_changes(events, params)?;
            self.check_relations(
                core::iter::once(name).chain(
                    affected
                        .iter()
                        .map(String::as_str)
                        .filter(|table| *table != name),
                ),
                params,
            )?;
        }
        Ok(answer)
    }

    fn truncate(
        &mut self,
        names: &[String],
        behavior: DropBehavior,
    ) -> SqlResult<StatementResult> {
        let mut targets = names.iter().cloned().collect::<BTreeSet<_>>();
        for name in names {
            self.table(name)?;
        }
        loop {
            let mut additional = Vec::new();
            for (name, table) in &self.catalog.tables {
                if targets.contains(name) {
                    continue;
                }
                if table.constraints.iter().any(|key| matches!(key, TableConstraint::ForeignKey { foreign_table, .. } if targets.contains(foreign_table))) {
                    if behavior == DropBehavior::Restrict { return Err(SqlError::new("2BP01", format!("TRUNCATE requires referencing table {name} or CASCADE"))); }
                    additional.push(name.clone());
                }
            }
            if additional.is_empty() {
                break;
            }
            targets.extend(additional);
        }
        let mut count = 0;
        for name in targets {
            let table = Arc::make_mut(
                self.catalog.tables.get_mut(&name).expect("stored table"),
            );
            count += table.rows.len();
            table.rows.clear();
        }
        Ok(self.command("TRUNCATE", count, None, count > 0))
    }

    fn refresh_indexes(&mut self, before: &Catalog) -> SqlResult<()> {
        self.catalog
            .indexes
            .retain(|_, index| self.catalog.tables.contains_key(&index.table));
        let mut domains = BTreeMap::new();
        for (name, index) in &mut self.catalog.indexes {
            let table = self
                .catalog
                .tables
                .get(&index.table)
                .expect("stored index table");
            if before
                .tables
                .get(&index.table)
                .is_some_and(|old| Arc::ptr_eq(old, table))
                && before.indexes.get(name).is_some_and(|old| {
                    old.columns == index.columns && old.unique == index.unique
                })
            {
                continue;
            }
            let columns = column_indices(table, &index.columns)?;
            let rows = index_rows(table, &columns)?;
            let integer_columns =
                domains.entry(index.table.clone()).or_insert_with(|| {
                    if before
                        .tables
                        .get(&index.table)
                        .is_some_and(|old| Arc::ptr_eq(old, table))
                        && let Some(stored) =
                            before.indexes.values().find(|stored| {
                                stored.table == index.table
                                    && stored.integer_columns.len()
                                        == table.columns.len()
                            })
                    {
                        return stored.integer_columns.clone();
                    }
                    let mut columns = vec![true; table.columns.len()];
                    for row in &table.rows {
                        for (column, integer) in columns.iter_mut().enumerate()
                        {
                            *integer &= matches!(
                                row.get(column),
                                Some(Value::Int(_) | Value::Null)
                            );
                        }
                    }
                    Arc::new(columns)
                });
            if index.unique {
                for pair in rows.windows(2) {
                    let left = &table.rows[pair[0]];
                    let right = &table.rows[pair[1]];
                    if columns.iter().all(|column| {
                        !left[*column].is_null() && !right[*column].is_null()
                    }) && keys_equal(left, &columns, right, &columns)?
                    {
                        return Err(SqlError::new(
                            "23505",
                            format!(
                                "unique index {name} requires distinct keys"
                            ),
                        ));
                    }
                }
            }
            let mut ranges = Vec::<(i64, usize, usize)>::new();
            if columns.first().is_some_and(|column| {
                integer_columns.get(*column).copied().unwrap_or(false)
            }) {
                let column = columns[0];
                for (position, &row) in rows.iter().enumerate() {
                    let Value::Int(value) = table.rows[row][column] else {
                        break;
                    };
                    match ranges.last_mut() {
                        Some((stored, _, end)) if *stored == value => {
                            *end = position + 1
                        }
                        _ => ranges.push((value, position, position + 1)),
                    }
                }
            }
            index.rows = Arc::new(rows);
            index.integer_columns = integer_columns.clone();
            index.integer_ranges = Arc::new(ranges);
        }
        Ok(())
    }

    fn default_value(
        &self,
        column: &Column,
        params: &[Value],
    ) -> SqlResult<Value> {
        let value = match &column.default {
            Some(expr) => {
                query::evaluate(&self.catalog, expr, &[], &[], params)?
            }
            None => Value::Null,
        };
        query::coerce(&value, &column.data_type)
    }

    fn returning(
        &self,
        name: &str,
        table: &Table,
        rows: &[Vec<Value>],
        items: &[SelectItem],
        params: &[Value],
    ) -> SqlResult<Option<ResultSet>> {
        if items.is_empty() {
            return Ok(None);
        }
        let scope = row_columns(name, table)?;
        let qualifier_parts = name_parts(name)?;
        let mut expressions = Vec::new();
        let mut columns = Vec::new();
        for item in items {
            match &item.expr {
                Expr::Wildcard | Expr::QualifiedWildcard(_) => {
                    if let Expr::QualifiedWildcard(qualifier) = &item.expr
                        && !qualifier_matches(qualifier, &qualifier_parts)
                    {
                        return Err(SqlError::new(
                            "42P01",
                            "RETURNING qualifier requires the target relation",
                        ));
                    }
                    for column in &table.columns {
                        columns.push(column.name.clone());
                        expressions
                            .push(Expr::Identifier(vec![column.name.clone()]));
                    }
                }
                expression => {
                    query::bind_expression(
                        &self.catalog,
                        expression,
                        &scope,
                        params,
                    )?;
                    columns.push(item.alias.clone().unwrap_or_else(|| {
                        match expression {
                            Expr::Identifier(parts) => parts
                                .last()
                                .cloned()
                                .unwrap_or_else(|| "column".into()),
                            _ => format!("column{}", columns.len() + 1),
                        }
                    }));
                    expressions.push(expression.clone());
                }
            }
        }
        let mut result_rows = Vec::with_capacity(rows.len());
        for row in rows {
            result_rows.push(
                expressions
                    .iter()
                    .map(|expr| {
                        query::evaluate(
                            &self.catalog,
                            expr,
                            &scope,
                            row,
                            params,
                        )
                    })
                    .collect::<SqlResult<Vec<_>>>()?,
            );
        }
        Ok(Some(ResultSet {
            columns,
            rows: result_rows,
        }))
    }

    fn resolve_foreign_keys(&mut self, name: &str) -> SqlResult<()> {
        let mut table = self.table(name)?.clone();
        for constraint in &mut table.constraints {
            if let TableConstraint::ForeignKey {
                columns,
                foreign_table,
                referred_columns,
                ..
            } = constraint
            {
                let parent = self
                    .catalog
                    .tables
                    .get(foreign_table)
                    .ok_or_else(|| {
                        SqlError::new(
                            "42P01",
                            format!(
                                "referenced table {foreign_table} is undefined"
                            ),
                        )
                    })?;
                if referred_columns.is_empty() {
                    *referred_columns = parent.constraints.iter().find_map(|constraint| match constraint {
                        TableConstraint::PrimaryKey { columns, .. } => Some(columns.clone()), _ => None,
                    }).ok_or_else(|| SqlError::new("42830", format!("referenced table {foreign_table} requires a primary key")))?;
                }
                if columns.is_empty() || columns.len() != referred_columns.len()
                {
                    return Err(SqlError::new(
                        "42830",
                        "foreign key column counts must match",
                    ));
                }
                ensure_distinct_names(columns, "42701", "foreign key column")?;
                ensure_distinct_names(
                    referred_columns,
                    "42701",
                    "referenced column",
                )?;
                let mut local_indices = Vec::new();
                for column in columns.iter() {
                    local_indices.push(table.columns.iter().position(|c| &c.name == column)
                        .ok_or_else(|| SqlError::new("42703", format!("foreign key column {column} is undefined")))?);
                }
                let parent_indices = column_indices(parent, referred_columns)?;
                if !has_unique_key(parent, referred_columns) {
                    return Err(SqlError::new(
                        "42830",
                        format!(
                            "referenced columns in {foreign_table} require a unique key"
                        ),
                    ));
                }
                for (local, remote) in
                    local_indices.into_iter().zip(parent_indices)
                {
                    if !compatible_types(
                        &table.columns[local].data_type,
                        &parent.columns[remote].data_type,
                    ) {
                        return Err(SqlError::new(
                            "42804",
                            "foreign key columns require compatible data types",
                        ));
                    }
                }
            }
        }
        self.catalog.tables.insert(name.into(), Arc::new(table));
        Ok(())
    }

    fn check_table(&self, name: &str, params: &[Value]) -> SqlResult<()> {
        self.check_relations(core::iter::once(name), params)
    }

    fn check_relations<'a>(
        &self,
        names: impl IntoIterator<Item = &'a str>,
        params: &[Value],
    ) -> SqlResult<()> {
        let mut indexes = KeyIndexes::new();
        for name in names {
            self.check_table_with_indexes(name, params, &mut indexes)?;
        }
        Ok(())
    }

    fn check_table_with_indexes(
        &self,
        name: &str,
        params: &[Value],
        indexes: &mut KeyIndexes,
    ) -> SqlResult<()> {
        let table = self.table(name)?;
        let scope = row_columns(name, table)?;
        for row in &table.rows {
            if row.len() != table.columns.len() {
                return Err(SqlError::new(
                    "21000",
                    format!("relation {name} has a row with a different width"),
                ));
            }
            for (value, column) in row.iter().zip(&table.columns) {
                if value.is_null() && !column.nullable {
                    return Err(SqlError::new(
                        "23502",
                        format!(
                            "column {name}.{} requires a value",
                            column.name
                        ),
                    ));
                }
            }
        }
        for constraint in &table.constraints {
            match constraint {
                TableConstraint::PrimaryKey {
                    name: constraint_name,
                    columns,
                } => {
                    check_unique(
                        name,
                        table,
                        columns,
                        true,
                        constraint_name.as_deref(),
                        indexes,
                    )?;
                }
                TableConstraint::Unique {
                    name: constraint_name,
                    columns,
                } => {
                    check_unique(
                        name,
                        table,
                        columns,
                        false,
                        constraint_name.as_deref(),
                        indexes,
                    )?;
                }
                TableConstraint::Check {
                    name: constraint_name,
                    expr,
                } => {
                    ensure_row_expression(expr, &scope, true)?;
                    query::bind_expression(&self.catalog, expr, &scope, &[])?;
                    for row in &table.rows {
                        match query::evaluate(
                            &self.catalog,
                            expr,
                            &scope,
                            row,
                            params,
                        )? {
                            Value::Null | Value::Bool(true) => {}
                            Value::Bool(false) => {
                                return Err(SqlError::new(
                                    "23514",
                                    format!(
                                        "row violates {} on {name}",
                                        constraint_name
                                            .as_deref()
                                            .unwrap_or("CHECK")
                                    ),
                                ));
                            }
                            _ => {
                                return Err(SqlError::new(
                                    "42804",
                                    "CHECK expression requires a boolean result",
                                ));
                            }
                        }
                    }
                    if table.rows.is_empty() {
                        match query::evaluate(
                            &self.catalog,
                            expr,
                            &scope,
                            &vec![Value::Null; scope.len()],
                            &[],
                        )? {
                            Value::Null | Value::Bool(_) => {}
                            _ => {
                                return Err(SqlError::new(
                                    "42804",
                                    "CHECK expression requires a boolean result",
                                ));
                            }
                        }
                    }
                }
                TableConstraint::ForeignKey {
                    name: constraint_name,
                    columns,
                    foreign_table,
                    referred_columns,
                    ..
                } => {
                    let local_columns = column_indices(table, columns)?;
                    let parent = self.table(foreign_table)?;
                    let parent_columns =
                        column_indices(parent, referred_columns)?;
                    if !has_unique_key(parent, referred_columns) {
                        return Err(SqlError::new(
                            "42830",
                            "foreign key target requires a unique key",
                        ));
                    }
                    let sorted = indexed_keys(
                        indexes,
                        foreign_table,
                        parent,
                        &parent_columns,
                        false,
                    )?;
                    for row in &table.rows {
                        if local_columns
                            .iter()
                            .any(|&column| row[column].is_null())
                        {
                            continue;
                        }
                        if !find_key(
                            parent,
                            sorted,
                            &parent_columns,
                            row,
                            &local_columns,
                        )? {
                            return Err(SqlError::new(
                                "23503",
                                format!(
                                    "row violates {} on {name}",
                                    constraint_name
                                        .as_deref()
                                        .unwrap_or("FOREIGN KEY")
                                ),
                            ));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn cascade_changes(
        &mut self,
        mut events: VecDeque<RowChange>,
        params: &[Value],
    ) -> SqlResult<BTreeSet<String>> {
        let mut affected = BTreeSet::new();
        while !events.is_empty() {
            let batch = events.drain(..).collect::<Vec<_>>();
            let mut by_parent: BTreeMap<&str, Vec<&RowChange>> =
                BTreeMap::new();
            for event in &batch {
                by_parent
                    .entry(event.table.as_str())
                    .or_default()
                    .push(event);
            }
            let snapshot = self.catalog.clone();
            let mut indexes = KeyIndexes::new();
            for (child_name, child) in &snapshot.tables {
                let relevant = child.constraints.iter().filter(|constraint| {
                    matches!(constraint, TableConstraint::ForeignKey { foreign_table, .. } if by_parent.contains_key(foreign_table.as_str()))
                }).collect::<Vec<_>>();
                if relevant.is_empty() {
                    continue;
                }
                affected.insert(child_name.clone());
                let mut rows =
                    child.rows.iter().cloned().map(Some).collect::<Vec<_>>();
                let mut assigned = vec![BTreeSet::new(); rows.len()];
                for constraint in relevant {
                    let TableConstraint::ForeignKey {
                        name,
                        columns,
                        foreign_table,
                        referred_columns,
                        on_delete,
                        on_update,
                    } = constraint
                    else {
                        continue;
                    };
                    let parent = snapshot
                        .tables
                        .get(foreign_table)
                        .ok_or_else(|| {
                            SqlError::new(
                                "42P01",
                                "referential action requires its parent table",
                            )
                        })?;
                    let remote_columns =
                        column_indices(parent, referred_columns)?;
                    let local_columns = column_indices(child, columns)?;
                    let parent_events = by_parent
                        .get(foreign_table.as_str())
                        .expect("referenced event group");
                    let mut mutations = Vec::new();
                    for event in parent_events {
                        if remote_columns
                            .iter()
                            .any(|&column| event.old[column].is_null())
                        {
                            continue;
                        }
                        if let Some(next) = &event.new
                            && keys_equal(
                                &event.old,
                                &remote_columns,
                                next,
                                &remote_columns,
                            )?
                        {
                            continue;
                        }
                        let action = if event.new.is_some() {
                            *on_update
                        } else {
                            *on_delete
                        };
                        if action == ReferentialAction::NoAction {
                            continue;
                        }
                        mutations.push((*event, action));
                    }
                    if mutations.is_empty() {
                        continue;
                    }
                    let sorted = indexed_keys(
                        &mut indexes,
                        child_name,
                        child,
                        &local_columns,
                        false,
                    )?;
                    for (event, action) in mutations {
                        let matching = key_range(
                            child,
                            sorted,
                            &local_columns,
                            &event.old,
                            &remote_columns,
                        )?;
                        for &index in &sorted[matching] {
                            if rows[index].is_none() {
                                continue;
                            }
                            if action == ReferentialAction::Restrict {
                                return Err(SqlError::new(
                                    "23503",
                                    format!(
                                        "{} on {child_name} restricts the referenced row change",
                                        name.as_deref()
                                            .unwrap_or("FOREIGN KEY")
                                    ),
                                ));
                            }
                            if action == ReferentialAction::Cascade
                                && event.new.is_none()
                            {
                                rows[index] = None;
                                continue;
                            }
                            let next = rows[index]
                                .as_mut()
                                .expect("selected cascade row");
                            for (&local, &remote) in
                                local_columns.iter().zip(&remote_columns)
                            {
                                let value = match action {
                                    ReferentialAction::Cascade => {
                                        query::coerce(
                                            &event
                                                .new
                                                .as_ref()
                                                .expect("update cascade")
                                                [remote],
                                            &child.columns[local].data_type,
                                        )?
                                    }
                                    ReferentialAction::SetNull => Value::Null,
                                    ReferentialAction::SetDefault => self
                                        .default_value(
                                            &child.columns[local],
                                            params,
                                        )?,
                                    _ => {
                                        return Err(SqlError::new(
                                            "XX000",
                                            "referential action requires a mutation branch",
                                        ));
                                    }
                                };
                                if assigned[index].contains(&local)
                                    && next[local] != value
                                {
                                    return Err(SqlError::new(
                                        "23503",
                                        "cascading references assign competing values to a column",
                                    ));
                                }
                                assigned[index].insert(local);
                                next[local] = value;
                            }
                        }
                    }
                }
                let mut modified = false;
                for (old, new) in child.rows.iter().zip(&rows) {
                    if new.as_ref() != Some(old) {
                        modified = true;
                        events.push_back(RowChange {
                            table: child_name.clone(),
                            old: old.clone(),
                            new: new.clone(),
                        });
                    }
                }
                if modified {
                    let table = Arc::make_mut(
                        self.catalog
                            .tables
                            .get_mut(child_name)
                            .expect("referencing table"),
                    );
                    table.rows = rows.into_iter().flatten().collect();
                }
            }
        }
        Ok(affected)
    }

    fn drop_objects(
        &mut self,
        object: DropObject,
        names: &[String],
        if_exists: bool,
        behavior: DropBehavior,
    ) -> SqlResult<StatementResult> {
        let mut targets = BTreeSet::new();
        for name in names {
            let exists = match object {
                DropObject::Table => self.catalog.tables.contains_key(name),
                DropObject::View => self.catalog.views.contains_key(name),
            };
            let other = match object {
                DropObject::Table => self.catalog.views.contains_key(name),
                DropObject::View => self.catalog.tables.contains_key(name),
            };
            if other {
                return Err(SqlError::new(
                    "42809",
                    format!("relation {name} has a different object kind"),
                ));
            }
            if exists {
                targets.insert(name.clone());
            } else if !if_exists {
                return Err(SqlError::new(
                    "42P01",
                    format!("relation {name} is undefined"),
                ));
            }
        }
        let mut dependents = BTreeSet::new();
        for target in &targets {
            self.dependent_views(target, &mut dependents);
        }
        dependents.retain(|name| !targets.contains(name));
        if behavior == DropBehavior::Restrict && !dependents.is_empty() {
            return Err(SqlError::new(
                "2BP01",
                "dependent views require DROP CASCADE",
            ));
        }
        if object == DropObject::Table {
            let mut replacements = Vec::new();
            for (name, table) in &self.catalog.tables {
                if targets.contains(name) {
                    continue;
                }
                let mut remaining = Vec::new();
                for constraint in &table.constraints {
                    let dependent = matches!(constraint, TableConstraint::ForeignKey { foreign_table, .. } if targets.contains(foreign_table));
                    if dependent && behavior == DropBehavior::Restrict {
                        return Err(SqlError::new(
                            "2BP01",
                            format!(
                                "foreign key on {name} requires DROP CASCADE"
                            ),
                        ));
                    }
                    if !dependent {
                        remaining.push(constraint.clone());
                    }
                }
                if remaining.len() != table.constraints.len() {
                    replacements.push((name.clone(), remaining));
                }
            }
            for (name, constraints) in replacements {
                Arc::make_mut(
                    self.catalog
                        .tables
                        .get_mut(&name)
                        .expect("dependent table"),
                )
                .constraints = constraints;
            }
        }
        for name in &dependents {
            self.catalog.views.remove(name);
        }
        for name in &targets {
            match object {
                DropObject::Table => {
                    self.catalog.tables.remove(name);
                }
                DropObject::View => {
                    self.catalog.views.remove(name);
                }
            }
        }
        Ok(self.command(
            match object {
                DropObject::Table => "DROP TABLE",
                DropObject::View => "DROP VIEW",
            },
            0,
            None,
            !targets.is_empty(),
        ))
    }

    fn dependent_views(&self, name: &str, found: &mut BTreeSet<String>) {
        let direct = self
            .catalog
            .views
            .iter()
            .filter_map(|(view, definition)| {
                if view != name
                    && query::referenced_relations(definition)
                        .iter()
                        .any(|relation| relation == name)
                {
                    Some(view.clone())
                } else {
                    None
                }
            })
            .collect::<Vec<_>>();
        for view in direct {
            if found.insert(view.clone()) {
                self.dependent_views(&view, found);
            }
        }
    }

    fn require_view_free_alter(&self, name: &str) -> SqlResult<()> {
        let mut views = BTreeSet::new();
        self.dependent_views(name, &mut views);
        if views.is_empty() {
            Ok(())
        } else {
            Err(SqlError::new(
                "0A000",
                "recreate dependent view definitions to alter referenced names or column types",
            ))
        }
    }

    fn alter_table(
        &mut self,
        name: &str,
        actions: &[AlterTableAction],
        params: &[Value],
    ) -> SqlResult<StatementResult> {
        self.table(name)?;
        let mut relation = name.to_string();
        let mut changed = false;
        for action in actions {
            match action {
                AlterTableAction::AddColumn {
                    column,
                    constraints,
                } => {
                    let mut table = self.table(&relation)?.clone();
                    if table.columns.iter().any(|c| c.name == column.name) {
                        return Err(SqlError::new(
                            "42701",
                            format!("column {} already exists", column.name),
                        ));
                    }
                    if let Some(expression) = &column.default {
                        ensure_default_expression(expression)?;
                    }
                    if let Some(expression) = &column.default {
                        query::bind_expression(
                            &self.catalog,
                            expression,
                            &[],
                            &[],
                        )?;
                    }
                    for row in &mut table.rows {
                        row.push(self.default_value(column, params)?);
                    }
                    table.columns.push(column.clone());
                    table.constraints.extend(constraints.iter().cloned());
                    prepare_table(&relation, &mut table)?;
                    self.catalog
                        .tables
                        .insert(relation.clone(), Arc::new(table));
                    changed = true;
                }
                AlterTableAction::DropColumn {
                    name,
                    if_exists,
                    behavior,
                } => {
                    let mut table = self.table(&relation)?.clone();
                    let index = match column_index(&table, name) {
                        Ok(index) => index,
                        Err(_) if *if_exists => continue,
                        Err(error) => return Err(error),
                    };
                    if table.columns.len() == 1 {
                        return Err(SqlError::new(
                            "0A000",
                            "a stored relation requires at least one column",
                        ));
                    }
                    let mut dependent_views = BTreeSet::new();
                    self.dependent_views(&relation, &mut dependent_views);
                    if !dependent_views.is_empty()
                        && *behavior == DropBehavior::Restrict
                    {
                        return Err(SqlError::new(
                            "2BP01",
                            "dependent views require DROP COLUMN CASCADE",
                        ));
                    }
                    self.remove_incoming_keys(
                        &relation,
                        |referred| referred.iter().any(|column| column == name),
                        *behavior,
                    )?;
                    for view in dependent_views {
                        self.catalog.views.remove(&view);
                    }
                    table = self.table(&relation)?.clone();
                    table.columns.remove(index);
                    for row in &mut table.rows {
                        row.remove(index);
                    }
                    table.constraints.retain(|constraint| {
                        !constraint_uses_column(constraint, name)
                    });
                    self.catalog.indexes.retain(|_, index| {
                        index.table != relation || !index.columns.contains(name)
                    });
                    self.catalog
                        .tables
                        .insert(relation.clone(), Arc::new(table));
                    changed = true;
                }
                AlterTableAction::RenameColumn { old, new } => {
                    self.require_view_free_alter(&relation)?;
                    let mut table = self.table(&relation)?.clone();
                    let index = column_index(&table, old)?;
                    if table.columns.iter().any(|column| &column.name == new) {
                        return Err(SqlError::new(
                            "42701",
                            format!("column {new} already exists"),
                        ));
                    }
                    table.columns[index].name = new.clone();
                    for index in self
                        .catalog
                        .indexes
                        .values_mut()
                        .filter(|index| index.table == relation)
                    {
                        for column in &mut index.columns {
                            if column == old {
                                *column = new.clone();
                            }
                        }
                    }
                    for constraint in &mut table.constraints {
                        match constraint {
                            TableConstraint::PrimaryKey { columns, .. }
                            | TableConstraint::Unique { columns, .. }
                            | TableConstraint::ForeignKey { columns, .. } => {
                                for column in columns {
                                    if column == old {
                                        *column = new.clone();
                                    }
                                }
                            }
                            TableConstraint::Check { expr, .. } => {
                                visit_expr(expr, &mut |expr| {
                                    if let Expr::Identifier(parts) = expr
                                        && parts.last() == Some(old)
                                        && let Some(last) = parts.last_mut()
                                    {
                                        *last = new.clone();
                                    }
                                });
                            }
                        }
                    }
                    self.catalog
                        .tables
                        .insert(relation.clone(), Arc::new(table));
                    for table in self.catalog.tables.values_mut() {
                        let needs_change = table.constraints.iter().any(|constraint| matches!(constraint, TableConstraint::ForeignKey { foreign_table, referred_columns, .. } if foreign_table == &relation && referred_columns.contains(old)));
                        if needs_change {
                            for constraint in
                                &mut Arc::make_mut(table).constraints
                            {
                                if let TableConstraint::ForeignKey {
                                    foreign_table,
                                    referred_columns,
                                    ..
                                } = constraint
                                    && foreign_table == &relation
                                {
                                    for column in referred_columns {
                                        if column == old {
                                            *column = new.clone();
                                        }
                                    }
                                }
                            }
                        }
                    }
                    changed = true;
                }
                AlterTableAction::RenameTable { name } => {
                    for index in self
                        .catalog
                        .indexes
                        .values_mut()
                        .filter(|index| index.table == relation)
                    {
                        index.table = name.clone();
                    }
                    self.require_view_free_alter(&relation)?;
                    if name.starts_with("information_schema.") {
                        return Err(SqlError::new(
                            "42501",
                            "information_schema relations require read-only access",
                        ));
                    }
                    if self.catalog.tables.contains_key(name)
                        || self.catalog.views.contains_key(name)
                    {
                        return Err(SqlError::new(
                            "42P07",
                            format!("relation {name} already exists"),
                        ));
                    }
                    let old_parts = name_parts(&relation)?;
                    let new_parts = name_parts(name)?;
                    let mut table = self
                        .catalog
                        .tables
                        .remove(&relation)
                        .expect("table obtained above");
                    for constraint in &mut Arc::make_mut(&mut table).constraints
                    {
                        if let TableConstraint::Check { expr, .. } = constraint
                        {
                            visit_expr(expr, &mut |expr| {
                                if let Expr::Identifier(parts) = expr
                                    && parts.len() > 1
                                    && qualifier_matches(
                                        &parts[..parts.len() - 1],
                                        &old_parts,
                                    )
                                {
                                    let last = parts
                                        .last()
                                        .cloned()
                                        .unwrap_or_default();
                                    *parts = new_parts.clone();
                                    parts.push(last);
                                }
                            });
                        }
                    }
                    self.catalog.tables.insert(name.clone(), table);
                    for table in self.catalog.tables.values_mut() {
                        if table.constraints.iter().any(|constraint| matches!(constraint, TableConstraint::ForeignKey { foreign_table, .. } if foreign_table == &relation)) {
                            for constraint in &mut Arc::make_mut(table).constraints {
                                if let TableConstraint::ForeignKey { foreign_table, .. } = constraint && foreign_table == &relation { *foreign_table = name.clone(); }
                            }
                        }
                    }
                    relation = name.clone();
                    changed = true;
                }
                AlterTableAction::AlterColumn { column, action } => {
                    let mut table = self.table(&relation)?.clone();
                    let index = column_index(&table, column)?;
                    match action {
                        AlterColumnAction::SetDefault(expression) => {
                            ensure_default_expression(expression)?;
                            query::bind_expression(
                                &self.catalog,
                                expression,
                                &[],
                                &[],
                            )?;
                            table.columns[index].default =
                                Some(expression.clone());
                        }
                        AlterColumnAction::DropDefault => {
                            table.columns[index].default = None
                        }
                        AlterColumnAction::SetNotNull => {
                            table.columns[index].nullable = false
                        }
                        AlterColumnAction::DropNotNull => {
                            if table.constraints.iter().any(|constraint| matches!(constraint, TableConstraint::PrimaryKey { columns, .. } if columns.contains(column))) {
                                return Err(SqlError::new("42P16", "primary key columns require values"));
                            }
                            table.columns[index].nullable = true;
                        }
                        AlterColumnAction::SetDataType(data_type) => {
                            self.require_view_free_alter(&relation)?;
                            for row in &mut table.rows {
                                row[index] =
                                    query::coerce(&row[index], data_type)?;
                            }
                            table.columns[index].data_type = data_type.clone();
                        }
                    }
                    self.catalog
                        .tables
                        .insert(relation.clone(), Arc::new(table));
                    changed = true;
                }
                AlterTableAction::AddConstraint(constraint) => {
                    let mut table = self.table(&relation)?.clone();
                    table.constraints.push(constraint.clone());
                    prepare_table(&relation, &mut table)?;
                    self.catalog
                        .tables
                        .insert(relation.clone(), Arc::new(table));
                    changed = true;
                }
                AlterTableAction::DropConstraint {
                    name,
                    if_exists,
                    behavior,
                } => {
                    let table = self.table(&relation)?;
                    let index =
                        match table.constraints.iter().position(|constraint| {
                            constraint_name(constraint) == Some(name.as_str())
                        }) {
                            Some(index) => index,
                            None if *if_exists => continue,
                            None => {
                                return Err(SqlError::new(
                                    "42704",
                                    format!("constraint {name} is undefined"),
                                ));
                            }
                        };
                    let mut table = table.clone();
                    let removed = table.constraints.remove(index);
                    self.catalog
                        .tables
                        .insert(relation.clone(), Arc::new(table));
                    if let TableConstraint::PrimaryKey { columns, .. }
                    | TableConstraint::Unique { columns, .. } = removed
                        && !has_unique_key(self.table(&relation)?, &columns)
                    {
                        self.remove_incoming_keys(
                            &relation,
                            |referred| same_columns(referred, &columns),
                            *behavior,
                        )?;
                    }
                    changed = true;
                }
            }
            let tables =
                self.catalog.tables.keys().cloned().collect::<Vec<_>>();
            for name in &tables {
                self.resolve_foreign_keys(name)?;
            }
            self.check_relations(tables.iter().map(String::as_str), params)?;
        }
        Ok(self.command("ALTER TABLE", 0, None, changed))
    }

    fn remove_incoming_keys(
        &mut self,
        parent: &str,
        matches_columns: impl Fn(&[String]) -> bool,
        behavior: DropBehavior,
    ) -> SqlResult<()> {
        let mut changes = Vec::new();
        for (name, table) in &self.catalog.tables {
            let mut remaining = Vec::new();
            for constraint in &table.constraints {
                let dependent = matches!(constraint, TableConstraint::ForeignKey { foreign_table, referred_columns, .. } if foreign_table == parent && matches_columns(referred_columns));
                if dependent && behavior == DropBehavior::Restrict {
                    return Err(SqlError::new(
                        "2BP01",
                        format!("foreign key on {name} requires CASCADE"),
                    ));
                }
                if !dependent {
                    remaining.push(constraint.clone());
                }
            }
            if remaining.len() != table.constraints.len() {
                changes.push((name.clone(), remaining));
            }
        }
        for (name, constraints) in changes {
            Arc::make_mut(
                self.catalog
                    .tables
                    .get_mut(&name)
                    .expect("dependent relation"),
            )
            .constraints = constraints;
        }
        Ok(())
    }

    fn command(
        &mut self,
        command: &str,
        affected_rows: usize,
        data: Option<ResultSet>,
        changed: bool,
    ) -> StatementResult {
        if changed {
            if let Some(transaction) = &mut self.transaction {
                transaction.changed = true;
            } else {
                self.committed = self.catalog.clone();
                self.dirty = true;
            }
        }
        StatementResult {
            command: command.into(),
            affected_rows: affected_rows.to_u64(),
            data,
        }
    }

    fn table(&self, name: &str) -> SqlResult<&Table> {
        self.catalog
            .tables
            .get(name)
            .map(AsRef::as_ref)
            .ok_or_else(|| {
                SqlError::new(
                    "42P01",
                    format!("relation {name} requires a stored table"),
                )
            })
    }
}

fn column_index(table: &Table, name: &str) -> SqlResult<usize> {
    table
        .columns
        .iter()
        .position(|column| column.name == name)
        .ok_or_else(|| {
            SqlError::new("42703", format!("column {name} is undefined"))
        })
}

fn column_indices(table: &Table, names: &[String]) -> SqlResult<Vec<usize>> {
    names.iter().map(|name| column_index(table, name)).collect()
}

fn row_columns(name: &str, table: &Table) -> SqlResult<Vec<String>> {
    let qualifier = name_parts(name)?;
    Ok(table
        .columns
        .iter()
        .map(|column| {
            let mut parts = qualifier.clone();
            parts.push(column.name.clone());
            encode_name(&parts)
        })
        .collect())
}

fn qualifier_matches(requested: &[String], qualifier: &[String]) -> bool {
    requested == qualifier
        || (qualifier.len() == 2
            && qualifier[0] == "public"
            && requested == &qualifier[1..])
}

fn values_equal(left: &Value, right: &Value) -> SqlResult<bool> {
    Ok(matches!(
        query::compare_values(left, right)?,
        Some(Ordering::Equal)
    ))
}

fn keys_equal(
    left: &[Value],
    left_columns: &[usize],
    right: &[Value],
    right_columns: &[usize],
) -> SqlResult<bool> {
    for (&l, &r) in left_columns.iter().zip(right_columns) {
        if !values_equal(&left[l], &right[r])? {
            return Ok(false);
        }
    }
    Ok(true)
}

struct RowChange {
    table: String,
    old: Vec<Value>,
    new: Option<Vec<Value>>,
}

fn value_type(value: &Value) -> syntax::DataType {
    use syntax::DataType;
    match value {
        Value::Null | Value::Text(_) => DataType::Text,
        Value::Bool(_) => DataType::Boolean,
        Value::Int(_) => DataType::Integer,
        Value::Real(_) => DataType::Real,
        Value::Decimal { scale, .. } => DataType::Decimal {
            precision: None,
            scale: *scale,
        },
        Value::Bytes(_) => DataType::Blob,
    }
}

fn parameter_count(statement: &Statement) -> usize {
    let mut count = 0;
    let mut visitor = |expr: &mut Expr| {
        if let Expr::Parameter(index) = expr {
            count = count.max(*index);
        }
    };
    let mut statement = statement.clone();
    match &mut statement {
        Statement::Query(query) => visit_query(query, &mut visitor),
        Statement::Insert {
            source,
            conflict,
            returning,
            ..
        } => {
            if let InsertSource::Query(query) = source {
                visit_query(query, &mut visitor);
            }
            if let Some(syntax::Conflict {
                action:
                    syntax::ConflictAction::Update {
                        assignments,
                        selection,
                    },
                ..
            }) = conflict
            {
                for assignment in assignments {
                    visit_expr(&mut assignment.value, &mut visitor);
                }
                if let Some(selection) = selection {
                    visit_expr(selection, &mut visitor);
                }
            }
            for item in returning {
                visit_expr(&mut item.expr, &mut visitor);
            }
        }
        Statement::Update {
            assignments,
            from,
            selection,
            returning,
            ..
        } => {
            for assignment in assignments {
                visit_expr(&mut assignment.value, &mut visitor);
            }
            for table in from {
                visit_table(table, &mut visitor);
            }
            if let Some(selection) = selection {
                visit_expr(selection, &mut visitor);
            }
            for item in returning {
                visit_expr(&mut item.expr, &mut visitor);
            }
        }
        Statement::Delete {
            using,
            selection,
            returning,
            ..
        } => {
            for table in using {
                visit_table(table, &mut visitor);
            }
            if let Some(selection) = selection {
                visit_expr(selection, &mut visitor);
            }
            for item in returning {
                visit_expr(&mut item.expr, &mut visitor);
            }
        }
        Statement::Merge {
            source,
            on,
            clauses,
            ..
        } => {
            visit_factor(source, &mut visitor);
            visit_expr(on, &mut visitor);
            for clause in clauses {
                if let Some(condition) = &mut clause.condition {
                    visit_expr(condition, &mut visitor);
                }
                match &mut clause.action {
                    syntax::MergeAction::Update(assignments) => {
                        for assignment in assignments {
                            visit_expr(&mut assignment.value, &mut visitor);
                        }
                    }
                    syntax::MergeAction::Insert { values, .. } => {
                        for value in values {
                            visit_expr(value, &mut visitor);
                        }
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
    count
}

fn index_rows(table: &Table, columns: &[usize]) -> SqlResult<Vec<usize>> {
    let mut rows = (0..table.rows.len()).collect::<Vec<_>>();
    let mut failure = None;
    rows.sort_unstable_by(|left, right| {
        for column in columns {
            let left = &table.rows[*left][*column];
            let right = &table.rows[*right][*column];
            let order = match (left.is_null(), right.is_null()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                _ => match query::compare_values(left, right) {
                    Ok(order) => order.unwrap_or(Ordering::Equal),
                    Err(error) => {
                        failure = Some(error);
                        Ordering::Equal
                    }
                },
            };
            if order != Ordering::Equal {
                return order;
            }
        }
        Ordering::Equal
    });
    if let Some(error) = failure {
        Err(error)
    } else {
        Ok(rows)
    }
}

fn writes_catalog(statement: &Statement) -> bool {
    matches!(
        statement,
        Statement::CreateTable { .. }
            | Statement::CreateView { .. }
            | Statement::Insert { .. }
            | Statement::Update { .. }
            | Statement::Delete { .. }
            | Statement::Merge { .. }
            | Statement::AlterTable { .. }
            | Statement::Drop { .. }
            | Statement::CreateIndex { .. }
            | Statement::DropIndex { .. }
            | Statement::Truncate { .. }
            | Statement::CreateTableAs { .. }
    )
}

fn canonical_statement(statement: &Statement) -> SqlResult<Statement> {
    let mut statement = statement.clone();
    match &mut statement {
        Statement::CreateTable {
            name, constraints, ..
        } => {
            *name = relation_key(name)?;
            for constraint in constraints {
                canonical_constraint(constraint)?;
            }
        }
        Statement::CreateView { name, .. }
        | Statement::CreateTableAs { name, .. } => *name = relation_key(name)?,
        Statement::CreateIndex { name, table, .. } => {
            *table = relation_key(table)?;
            let mut parts = name_parts(name)?;
            if parts.len() == 1 {
                parts.insert(0, name_parts(table)?[0].clone());
            }
            *name = relation_key(&encode_name(&parts))?;
        }
        Statement::Insert { table, .. }
        | Statement::Update { table, .. }
        | Statement::Delete { table, .. }
        | Statement::Merge { table, .. } => *table = relation_key(table)?,
        Statement::Drop { names, .. }
        | Statement::DropIndex { names, .. }
        | Statement::Truncate { names, .. } => {
            for name in names {
                *name = relation_key(name)?;
            }
        }
        Statement::AlterTable { name, actions } => {
            *name = relation_key(name)?;
            let mut relation = name.clone();
            for action in actions {
                match action {
                    AlterTableAction::AddColumn { constraints, .. } => {
                        for constraint in constraints {
                            canonical_constraint(constraint)?;
                        }
                    }
                    AlterTableAction::AddConstraint(constraint) => {
                        canonical_constraint(constraint)?
                    }
                    AlterTableAction::RenameTable { name } => {
                        let mut parts = name_parts(name)?;
                        if parts.len() == 1 {
                            parts.insert(0, name_parts(&relation)?[0].clone());
                        }
                        *name = relation_key(&encode_name(&parts))?;
                        relation = name.clone();
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
    Ok(statement)
}

fn canonical_constraint(constraint: &mut TableConstraint) -> SqlResult<()> {
    if let TableConstraint::ForeignKey { foreign_table, .. } = constraint {
        *foreign_table = relation_key(foreign_table)?;
    }
    Ok(())
}

fn written_relations(statement: &Statement) -> Vec<&str> {
    match statement {
        Statement::CreateTable { name, .. }
        | Statement::CreateView { name, .. }
        | Statement::AlterTable { name, .. }
        | Statement::CreateTableAs { name, .. } => vec![name],
        Statement::CreateIndex { name, table, .. } => vec![name, table],
        Statement::Insert { table, .. }
        | Statement::Update { table, .. }
        | Statement::Delete { table, .. }
        | Statement::Merge { table, .. } => vec![table],
        Statement::Drop { names, .. }
        | Statement::DropIndex { names, .. }
        | Statement::Truncate { names, .. } => {
            names.iter().map(String::as_str).collect()
        }
        _ => Vec::new(),
    }
}

fn ensure_distinct_names(
    names: &[String],
    code: &str,
    kind: &str,
) -> SqlResult<()> {
    let mut seen = BTreeSet::new();
    for name in names {
        if !seen.insert(name) {
            return Err(SqlError::new(
                code,
                format!("duplicate {kind} {name}"),
            ));
        }
    }
    Ok(())
}

fn constraint_name(constraint: &TableConstraint) -> Option<&str> {
    match constraint {
        TableConstraint::PrimaryKey { name, .. }
        | TableConstraint::Unique { name, .. }
        | TableConstraint::Check { name, .. }
        | TableConstraint::ForeignKey { name, .. } => name.as_deref(),
    }
}

fn prepare_table(name: &str, table: &mut Table) -> SqlResult<()> {
    let relation_parts = name_parts(name)?;
    let relation_name = relation_parts.last().ok_or_else(|| {
        SqlError::new("42601", "table requires a relation name")
    })?;
    if table.columns.is_empty() {
        return Err(SqlError::new("42601", "CREATE TABLE requires columns"));
    }
    ensure_distinct_names(
        &table
            .columns
            .iter()
            .map(|column| column.name.clone())
            .collect::<Vec<_>>(),
        "42701",
        "column",
    )?;
    let mut names = BTreeSet::new();
    for constraint in &table.constraints {
        if let Some(name) = constraint_name(constraint)
            && !names.insert(name.to_string())
        {
            return Err(SqlError::new(
                "42710",
                format!("constraint {name} already exists"),
            ));
        }
    }
    for column in &table.columns {
        if let Some(expression) = &column.default {
            ensure_default_expression(expression)?;
        }
        match column.data_type {
            syntax::DataType::Decimal {
                precision: Some(precision),
                scale,
            } if precision == 0 || precision > 38 || scale > precision => {
                return Err(SqlError::new(
                    "22023",
                    "DECIMAL requires precision 1..38 and scale within precision",
                ));
            }
            syntax::DataType::Decimal { scale, .. } if scale > 38 => {
                return Err(SqlError::new(
                    "22023",
                    "DECIMAL scale must fit 0..38",
                ));
            }
            syntax::DataType::Char(Some(0))
            | syntax::DataType::VarChar(Some(0)) => {
                return Err(SqlError::new(
                    "22023",
                    "character length requires a positive value",
                ));
            }
            _ => {}
        }
    }
    let mut primary_keys = 0;
    for constraint in &mut table.constraints {
        let (slot, suffix) = match constraint {
            TableConstraint::PrimaryKey {
                name: constraint_name,
                columns,
            } => {
                primary_keys += 1;
                for key in columns.iter() {
                    let column = table
                        .columns
                        .iter_mut()
                        .find(|column| &column.name == key)
                        .ok_or_else(|| {
                            SqlError::new(
                                "42703",
                                format!(
                                    "primary key column {key} is undefined"
                                ),
                            )
                        })?;
                    column.nullable = false;
                }
                (constraint_name, "pkey".to_string())
            }
            TableConstraint::Unique {
                name: constraint_name,
                columns,
            } => (constraint_name, format!("{}_key", columns.join("_"))),
            TableConstraint::ForeignKey {
                name: constraint_name,
                columns,
                ..
            } => (constraint_name, format!("{}_fkey", columns.join("_"))),
            TableConstraint::Check {
                name: constraint_name,
                ..
            } => (constraint_name, "check".to_string()),
        };
        if slot.is_none() {
            let base = format!("{relation_name}_{suffix}");
            let mut candidate = base.clone();
            let mut serial = 1;
            while names.contains(&candidate) {
                serial += 1;
                candidate = format!("{base}{serial}");
            }
            names.insert(candidate.clone());
            *slot = Some(candidate);
        }
    }
    if primary_keys > 1 {
        return Err(SqlError::new("42P16", "table accepts one primary key"));
    }
    for constraint in &table.constraints {
        match constraint {
            TableConstraint::PrimaryKey { columns, .. }
            | TableConstraint::Unique { columns, .. }
            | TableConstraint::ForeignKey { columns, .. } => {
                if columns.is_empty() {
                    return Err(SqlError::new(
                        "42601",
                        "key constraint requires columns",
                    ));
                }
                ensure_distinct_names(columns, "42701", "key column")?;
                column_indices(table, columns)?;
            }
            TableConstraint::Check { expr, .. } => {
                ensure_row_expression(expr, &row_columns(name, table)?, true)?
            }
        }
    }
    Ok(())
}

fn same_columns(left: &[String], right: &[String]) -> bool {
    left.len() == right.len()
        && left.iter().all(|column| right.contains(column))
}

fn has_unique_key(table: &Table, columns: &[String]) -> bool {
    table.constraints.iter().any(|constraint| match constraint {
        TableConstraint::PrimaryKey { columns: keys, .. }
        | TableConstraint::Unique { columns: keys, .. } => {
            same_columns(keys, columns)
        }
        _ => false,
    })
}

fn compatible_types(left: &syntax::DataType, right: &syntax::DataType) -> bool {
    use syntax::DataType::*;
    left == right
        || matches!(
            (left, right),
            (
                Integer | Decimal { .. } | Real,
                Integer | Decimal { .. } | Real
            ) | (Text | Char(_) | VarChar(_), Text | Char(_) | VarChar(_))
        )
}

fn compare_keys(
    left: &[Value],
    left_columns: &[usize],
    right: &[Value],
    right_columns: &[usize],
) -> SqlResult<Ordering> {
    for (&left_index, &right_index) in left_columns.iter().zip(right_columns) {
        let ordering =
            query::compare_values(&left[left_index], &right[right_index])?
                .ok_or_else(|| {
                    SqlError::new(
                        "22004",
                        "key comparison requires non-null values",
                    )
                })?;
        if ordering != Ordering::Equal {
            return Ok(ordering);
        }
    }
    Ok(Ordering::Equal)
}

fn sorted_keys(
    table: &Table,
    columns: &[usize],
    primary: bool,
) -> SqlResult<Vec<usize>> {
    let mut indices = Vec::new();
    for (index, row) in table.rows.iter().enumerate() {
        if columns.iter().any(|&column| row[column].is_null()) {
            if primary {
                return Err(SqlError::new(
                    "23502",
                    "primary key requires values in every component",
                ));
            }
        } else {
            indices.push(index);
        }
    }
    let mut error = None;
    indices.sort_unstable_by(|left, right| {
        match compare_keys(
            &table.rows[*left],
            columns,
            &table.rows[*right],
            columns,
        ) {
            Ok(ordering) => ordering,
            Err(problem) => {
                if error.is_none() {
                    error = Some(problem);
                }
                Ordering::Equal
            }
        }
    });
    if let Some(error) = error {
        return Err(error);
    }
    Ok(indices)
}

type KeyIndexes = BTreeMap<(String, Vec<usize>), Vec<usize>>;

fn indexed_keys<'a>(
    indexes: &'a mut KeyIndexes,
    relation: &str,
    table: &Table,
    columns: &[usize],
    primary: bool,
) -> SqlResult<&'a [usize]> {
    let sorted = match indexes.entry((relation.into(), columns.to_vec())) {
        alloc::collections::btree_map::Entry::Occupied(entry) => {
            entry.into_mut()
        }
        alloc::collections::btree_map::Entry::Vacant(entry) => {
            entry.insert(sorted_keys(table, columns, primary)?)
        }
    };
    if primary && sorted.len() != table.rows.len() {
        return Err(SqlError::new(
            "23502",
            "primary key requires values in every component",
        ));
    }
    Ok(sorted)
}

fn check_unique(
    relation: &str,
    table: &Table,
    columns: &[String],
    primary: bool,
    name: Option<&str>,
    indexes: &mut KeyIndexes,
) -> SqlResult<()> {
    let columns = column_indices(table, columns)?;
    let sorted = indexed_keys(indexes, relation, table, &columns, primary)?;
    for pair in sorted.windows(2) {
        if compare_keys(
            &table.rows[pair[0]],
            &columns,
            &table.rows[pair[1]],
            &columns,
        )? == Ordering::Equal
        {
            return Err(SqlError::new(
                "23505",
                format!(
                    "duplicate key violates {} on {relation}",
                    name.unwrap_or("UNIQUE")
                ),
            ));
        }
    }
    Ok(())
}

fn find_key(
    parent: &Table,
    sorted: &[usize],
    parent_columns: &[usize],
    row: &[Value],
    columns: &[usize],
) -> SqlResult<bool> {
    let mut low = 0;
    let mut high = sorted.len();
    while low < high {
        let middle = low + (high - low) / 2;
        match compare_keys(
            &parent.rows[sorted[middle]],
            parent_columns,
            row,
            columns,
        )? {
            Ordering::Less => low = middle + 1,
            Ordering::Greater => high = middle,
            Ordering::Equal => return Ok(true),
        }
    }
    Ok(false)
}

fn key_range(
    table: &Table,
    sorted: &[usize],
    indexed_columns: &[usize],
    row: &[Value],
    columns: &[usize],
) -> SqlResult<core::ops::Range<usize>> {
    let mut low = 0;
    let mut high = sorted.len();
    while low < high {
        let middle = low + (high - low) / 2;
        if compare_keys(
            &table.rows[sorted[middle]],
            indexed_columns,
            row,
            columns,
        )? == Ordering::Less
        {
            low = middle + 1;
        } else {
            high = middle;
        }
    }
    let start = low;
    high = sorted.len();
    while low < high {
        let middle = low + (high - low) / 2;
        if compare_keys(
            &table.rows[sorted[middle]],
            indexed_columns,
            row,
            columns,
        )? == Ordering::Greater
        {
            high = middle;
        } else {
            low = middle + 1;
        }
    }
    Ok(start..low)
}

fn aggregate_function(name: &str) -> bool {
    matches!(
        name.to_ascii_uppercase().as_str(),
        "COUNT"
            | "SUM"
            | "AVG"
            | "MIN"
            | "MAX"
            | "EVERY"
            | "ANY"
            | "SOME"
            | "BOOL_AND"
            | "BOOL_OR"
            | "STRING_AGG"
            | "ARRAY_AGG"
    )
}

fn ensure_default_expression(expression: &Expr) -> SqlResult<()> {
    let mut failure = None;
    visit_expr(&mut expression.clone(), &mut |expr| {
        let issue = match expr {
            Expr::Identifier(_) => Some((
                "0A000",
                "DEFAULT expression requires row-independent inputs",
            )),
            Expr::Parameter(_) => Some((
                "42P02",
                "stored DEFAULT expression requires fixed inputs",
            )),
            Expr::Subquery(_)
            | Expr::Exists { .. }
            | Expr::InSubquery { .. } => {
                Some(("0A000", "DEFAULT expression requires scalar inputs"))
            }
            Expr::Wildcard | Expr::QualifiedWildcard(_) | Expr::Default => {
                Some(("42601", "DEFAULT expression requires a scalar value"))
            }
            Expr::Function { name, .. } if aggregate_function(name) => {
                Some(("42803", "DEFAULT expression requires a scalar function"))
            }
            _ => None,
        };
        if failure.is_none()
            && let Some((code, message)) = issue
        {
            failure = Some(SqlError::new(code, message));
        }
    });
    match failure {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

fn ensure_row_expression(
    expression: &Expr,
    columns: &[String],
    stored: bool,
) -> SqlResult<()> {
    let column_parts = columns
        .iter()
        .map(|column| name_parts(column))
        .collect::<SqlResult<Vec<_>>>()?;
    let mut failure = None;
    visit_expr(&mut expression.clone(), &mut |expr| {
        let issue = match expr {
            Expr::Identifier(parts) => {
                let name = encode_name(parts);
                let count = column_parts
                    .iter()
                    .filter(|column| {
                        parts.last() == column.last()
                            && (parts.len() == 1
                                || (parts.len() > 1
                                    && column.len() > 1
                                    && qualifier_matches(
                                        &parts[..parts.len() - 1],
                                        &column[..column.len() - 1],
                                    )))
                    })
                    .count();
                if count == 0 {
                    Some(SqlError::new(
                        "42703",
                        format!("column {name} is undefined"),
                    ))
                } else if count > 1 {
                    Some(SqlError::new(
                        "42702",
                        format!("column {name} is ambiguous"),
                    ))
                } else {
                    None
                }
            }
            Expr::Parameter(_) if stored => Some(SqlError::new(
                "42P02",
                "stored expression requires fixed inputs",
            )),
            Expr::Subquery(_)
            | Expr::Exists { .. }
            | Expr::InSubquery { .. }
                if stored =>
            {
                Some(SqlError::new(
                    "0A000",
                    "CHECK expression requires row-local inputs",
                ))
            }
            Expr::Function { name, .. } if aggregate_function(name) => {
                Some(SqlError::new(
                    "42803",
                    "row expression requires scalar functions",
                ))
            }
            Expr::Wildcard | Expr::QualifiedWildcard(_) | Expr::Default => {
                Some(SqlError::new(
                    "42601",
                    "row expression requires a scalar value",
                ))
            }
            _ => None,
        };
        if failure.is_none() {
            failure = issue;
        }
    });
    match failure {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

fn constraint_uses_column(constraint: &TableConstraint, column: &str) -> bool {
    match constraint {
        TableConstraint::PrimaryKey { columns, .. }
        | TableConstraint::Unique { columns, .. }
        | TableConstraint::ForeignKey { columns, .. } => {
            columns.iter().any(|name| name == column)
        }
        TableConstraint::Check { expr, .. } => {
            let mut found = false;
            visit_expr(&mut expr.clone(), &mut |expr| {
                if matches!(expr, Expr::Identifier(parts) if parts.last().is_some_and(|name| name == column))
                {
                    found = true;
                }
            });
            found
        }
    }
}

fn named_view_query(query: Query, columns: &[String]) -> Query {
    Query {
        with: Vec::new(),
        recursive: false,
        body: SetExpr::Select(Box::new(Select {
            distinct: false,
            projection: vec![SelectItem {
                expr: Expr::Wildcard,
                alias: None,
            }],
            from: vec![TableWithJoins {
                relation: TableFactor::Derived {
                    subquery: Box::new(query),
                    alias: Some(TableAlias {
                        name: "_view_source".into(),
                        columns: columns.to_vec(),
                    }),
                },
                joins: Vec::new(),
            }],
            selection: None,
            group_by: Vec::new(),
            having: None,
        })),
        order_by: Vec::new(),
        limit: None,
        offset: None,
    }
}

fn ensure_storable_query(query: &Query) -> SqlResult<()> {
    let mut parameters = false;
    visit_query(&mut query.clone(), &mut |expr| {
        if matches!(expr, Expr::Parameter(_)) {
            parameters = true;
        }
    });
    if parameters {
        Err(SqlError::new("42P02", "stored view requires fixed inputs"))
    } else {
        Ok(())
    }
}

fn ensure_view_acyclic(
    catalog: &Catalog,
    name: &str,
    active: &mut BTreeSet<String>,
) -> SqlResult<()> {
    if !active.insert(name.into()) {
        return Err(SqlError::new("42P17", "view definitions form a cycle"));
    }
    if let Some(query) = catalog.views.get(name) {
        for referenced in query::referenced_relations(query) {
            if catalog.views.contains_key(&referenced) {
                ensure_view_acyclic(catalog, &referenced, active)?;
            }
        }
    }
    active.remove(name);
    Ok(())
}

pub(crate) fn visit_expr(
    expression: &mut Expr,
    visitor: &mut impl FnMut(&mut Expr),
) {
    match expression {
        Expr::Unary { expr, .. }
        | Expr::IsNull { expr, .. }
        | Expr::IsTruth { expr, .. }
        | Expr::Cast { expr, .. } => visit_expr(expr, visitor),
        Expr::Binary { left, right, .. }
        | Expr::IsDistinct { left, right, .. } => {
            visit_expr(left, visitor);
            visit_expr(right, visitor);
        }
        Expr::Between {
            expr, low, high, ..
        } => {
            visit_expr(expr, visitor);
            visit_expr(low, visitor);
            visit_expr(high, visitor);
        }
        Expr::InList { expr, list, .. } => {
            visit_expr(expr, visitor);
            for item in list {
                visit_expr(item, visitor);
            }
        }
        Expr::InSubquery { expr, query, .. } => {
            visit_expr(expr, visitor);
            visit_query(query, visitor);
        }
        Expr::Like {
            expr,
            pattern,
            escape,
            ..
        } => {
            visit_expr(expr, visitor);
            visit_expr(pattern, visitor);
            if let Some(escape) = escape {
                visit_expr(escape, visitor);
            }
        }
        Expr::Case {
            operand,
            conditions,
            results,
            else_result,
        } => {
            if let Some(operand) = operand {
                visit_expr(operand, visitor);
            }
            for condition in conditions {
                visit_expr(condition, visitor);
            }
            for result in results {
                visit_expr(result, visitor);
            }
            if let Some(result) = else_result {
                visit_expr(result, visitor);
            }
        }
        Expr::Function { args, filter, .. } => {
            for argument in args {
                visit_expr(argument, visitor);
            }
            if let Some(filter) = filter {
                visit_expr(filter, visitor);
            }
        }
        Expr::Window {
            function,
            specification,
        } => {
            visit_expr(function, visitor);
            for expr in &mut specification.partition_by {
                visit_expr(expr, visitor);
            }
            for order in &mut specification.order_by {
                visit_expr(&mut order.expr, visitor);
            }
        }
        Expr::Exists { query, .. } | Expr::Subquery(query) => {
            visit_query(query, visitor)
        }
        Expr::Tuple(expressions) => {
            for expr in expressions {
                visit_expr(expr, visitor);
            }
        }
        _ => {}
    }
    visitor(expression);
}

fn visit_query(query: &mut Query, visitor: &mut impl FnMut(&mut Expr)) {
    for cte in &mut query.with {
        visit_query(&mut cte.query, visitor);
    }
    visit_set(&mut query.body, visitor);
    for order in &mut query.order_by {
        visit_expr(&mut order.expr, visitor);
    }
    if let Some(limit) = &mut query.limit {
        visit_expr(limit, visitor);
    }
    if let Some(offset) = &mut query.offset {
        visit_expr(offset, visitor);
    }
}

fn visit_set(set: &mut SetExpr, visitor: &mut impl FnMut(&mut Expr)) {
    match set {
        SetExpr::Select(select) => {
            for item in &mut select.projection {
                visit_expr(&mut item.expr, visitor);
            }
            for table in &mut select.from {
                visit_table(table, visitor);
            }
            if let Some(selection) = &mut select.selection {
                visit_expr(selection, visitor);
            }
            for expression in &mut select.group_by {
                visit_expr(expression, visitor);
            }
            if let Some(having) = &mut select.having {
                visit_expr(having, visitor);
            }
        }
        SetExpr::Values(rows) => {
            for row in rows {
                for expression in row {
                    visit_expr(expression, visitor);
                }
            }
        }
        SetExpr::Query(query) => visit_query(query, visitor),
        SetExpr::SetOperation { left, right, .. } => {
            visit_set(left, visitor);
            visit_set(right, visitor);
        }
    }
}

fn visit_table(
    table: &mut TableWithJoins,
    visitor: &mut impl FnMut(&mut Expr),
) {
    visit_factor(&mut table.relation, visitor);
    for join in &mut table.joins {
        visit_factor(&mut join.relation, visitor);
        if let syntax::JoinConstraint::On(expression) = &mut join.constraint {
            visit_expr(expression, visitor);
        }
    }
}

fn visit_factor(factor: &mut TableFactor, visitor: &mut impl FnMut(&mut Expr)) {
    match factor {
        TableFactor::Derived { subquery, .. } => visit_query(subquery, visitor),
        TableFactor::NestedJoin { table, .. } => visit_table(table, visitor),
        TableFactor::Table { .. } => {}
    }
}
