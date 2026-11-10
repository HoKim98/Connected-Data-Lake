use core::{cell::Cell, ops::Range};

use serde::Serialize;

use super::*;

struct Segment {
    first: usize,
    values: Vec<Value>,
}

pub struct Partition<'a> {
    name: String,
    fields: Vec<Field>,
    columns: Vec<&'a [Value]>,
    cached: Vec<Vec<Segment>>,
    rows: usize,
}

#[derive(Copy, Clone, Debug, Default, Serialize)]
pub struct Reads {
    pub cached: usize,
    pub backing: usize,
}

pub struct Selection<'a, 'data> {
    source: &'a Partition<'data>,
    positions: Vec<usize>,
    evaluations: usize,
    reads: Reads,
}

pub struct Projection<'a> {
    pub positions: &'a [usize],
    pub rows: Vec<Vec<&'a Value>>,
    pub reads: Reads,
}

struct Scope<'a, 'data> {
    source: &'a Partition<'data>,
    fields: &'a [Field],
    position: usize,
    reads: &'a Cell<Reads>,
}

impl scalar::Input for Scope<'_, '_> {
    fn cell(&self, column: usize) -> Option<&Value> {
        let mut reads = self.reads.get();
        let value = self.source.cell(column, self.position, &mut reads);
        self.reads.set(reads);
        value
    }

    fn original(
        &self,
        expression: &Expr,
        executor: &Executor<'_>,
    ) -> SqlResult<Value> {
        let row = (0..self.source.columns.len())
            .map(|column| self.cell(column).cloned().unwrap_or(Value::Null))
            .collect::<Vec<_>>();
        eval(
            expression,
            executor,
            &RowScope {
                fields: self.fields,
                row: &row,
                group: None,
                grouped_by: &[],
            },
        )
    }
}

impl<'data> Partition<'data> {
    pub fn new(
        name: &str,
        names: &[String],
        columns: Vec<&'data [Value]>,
    ) -> SqlResult<Self> {
        if names.is_empty() || names.len() != columns.len() {
            return Err(err(
                "21000",
                "One source column per field is required",
            ));
        }
        let rows = columns[0].len();
        if columns.iter().any(|column| column.len() != rows) {
            return Err(err("21000", "Source columns share one row domain"));
        }
        let name = relation_key(name)?;
        let mut fields = input_fields(names)?;
        for field in &mut fields {
            field.qualifier = Some(name.clone());
        }
        Ok(Self {
            name,
            fields,
            cached: (0..columns.len()).map(|_| Vec::new()).collect(),
            columns,
            rows,
        })
    }

    pub fn cache(
        &mut self,
        column: usize,
        rows: Range<usize>,
    ) -> SqlResult<()> {
        let Some(source) = self.columns.get(column) else {
            return Err(err("42703", "Cache column is outside the source"));
        };
        let values = source
            .get(rows.clone())
            .ok_or_else(|| err("22003", "Cache range is outside the source"))?;
        if rows.is_empty() {
            return Ok(());
        }
        let segments = &mut self.cached[column];
        let at = segments.partition_point(|segment| segment.first < rows.start);
        if at > 0
            && segments[at - 1].first + segments[at - 1].values.len()
                > rows.start
            || segments.get(at).is_some_and(|next| next.first < rows.end)
        {
            return Err(err(
                "22023",
                "Cache ranges require disjoint row domains",
            ));
        }
        segments.insert(
            at,
            Segment {
                first: rows.start,
                values: values.to_vec(),
            },
        );
        Ok(())
    }

    fn cell(
        &self,
        column: usize,
        row: usize,
        reads: &mut Reads,
    ) -> Option<&Value> {
        let source = self.columns.get(column)?;
        let segments = &self.cached[column];
        let at = segments.partition_point(|segment| segment.first <= row);
        if at > 0 {
            let segment = &segments[at - 1];
            if let Some(value) = segment.values.get(row - segment.first) {
                reads.cached += 1;
                return Some(value);
            }
        }
        let value = source.get(row)?;
        reads.backing += 1;
        Some(value)
    }

    pub fn select<'a>(
        &'a self,
        catalog: &Catalog,
        expression: Option<&Expr>,
        params: &[Value],
    ) -> SqlResult<Selection<'a, 'data>> {
        self.select_fields(catalog, expression, params, &self.fields)
    }

    pub fn scan(
        &self,
        catalog: &Catalog,
        selection: &Select,
        params: &[Value],
    ) -> SqlResult<(ResultSet, usize, Reads, Reads)> {
        if selection.distinct
            || !selection.group_by.is_empty()
            || selection.having.is_some()
        {
            return Err(err(
                "0A000",
                "Partition scan consumes a filtering projection",
            ));
        }
        let [source] = selection.from.as_slice() else {
            return Err(err(
                "0A000",
                "Partition scan consumes one source relation",
            ));
        };
        if !source.joins.is_empty()
            || !matches!(&source.relation, TableFactor::Table { .. })
        {
            return Err(err(
                "0A000",
                "Partition scan consumes one source relation",
            ));
        }
        let TableFactor::Table { name, alias } = &source.relation else {
            unreachable!()
        };
        if relation_key(name)? != self.name {
            return Err(err(
                "42P01",
                "Scan source requires its original relation",
            ));
        }
        let qualifier = alias
            .as_ref()
            .map(|alias| encode_name(core::slice::from_ref(&alias.name)))
            .unwrap_or_else(|| self.name.clone());
        let mut fields = self.fields.clone();
        for field in &mut fields {
            field.qualifier = Some(qualifier.clone());
        }
        let mut relation = Relation {
            fields,
            rows: Vec::new(),
        };
        if let Some(alias) = alias {
            rename_columns(&mut relation, &alias.columns)?;
        }
        let mut indices = Vec::new();
        let mut names = Vec::new();
        for item in &selection.projection {
            if matches!(item.expr, Expr::Wildcard | Expr::QualifiedWildcard(_))
            {
                if let Expr::QualifiedWildcard(qualifier) = &item.expr
                    && !qualifier_matches(
                        relation.fields[0].qualifier.as_deref().unwrap(),
                        qualifier,
                    )?
                {
                    return Err(err(
                        "42P01",
                        "Wildcard source requires the scanned relation",
                    ));
                }
                indices.extend(0..relation.fields.len());
                names.extend(
                    relation.fields.iter().map(|field| field.name.clone()),
                );
            } else if let Expr::Identifier(parts) = &item.expr {
                let column =
                    resolve(&relation.fields, parts)?.ok_or_else(|| {
                        err("42703", "Projection requires a source column")
                    })?;
                indices.push(column);
                names.push(
                    item.alias.clone().unwrap_or_else(|| {
                        relation.fields[column].name.clone()
                    }),
                );
            } else {
                return Err(err(
                    "0A000",
                    "Partition projection consumes source columns",
                ));
            }
        }
        let selected = self.select_fields(
            catalog,
            selection.selection.as_ref(),
            params,
            &relation.fields,
        )?;
        let projected = selected.project(&indices)?;
        let result = ResultSet {
            columns: names,
            rows: projected
                .rows
                .iter()
                .map(|row| row.iter().map(|value| (*value).clone()).collect())
                .collect(),
        };
        Ok((
            result,
            selected.evaluations,
            selected.reads,
            projected.reads,
        ))
    }

    fn select_fields<'a>(
        &'a self,
        catalog: &Catalog,
        expression: Option<&Expr>,
        params: &[Value],
        fields: &[Field],
    ) -> SqlResult<Selection<'a, 'data>> {
        let executor = Executor {
            catalog,
            params,
            ctes: BTreeMap::new(),
            outer: Vec::new(),
            depth: 0,
            rings: None,
        };
        let program = expression
            .map(|expression| {
                bind(expression, &executor, fields, false, false)?;
                scalar::compile(expression, fields, &executor)
                    .map(scalar::Program::capture)
            })
            .transpose()?;
        let reads = Cell::new(Reads::default());
        let mut positions = Vec::new();
        let mut evaluations = 0;
        for position in 0..self.rows {
            let selected = if let Some(program) = &program {
                evaluations += 1;
                program.truth(
                    &executor,
                    &Scope {
                        source: self,
                        fields,
                        position,
                        reads: &reads,
                    },
                )? == Some(true)
            } else {
                true
            };
            if selected {
                positions.push(position);
            }
        }
        Ok(Selection {
            source: self,
            positions,
            evaluations,
            reads: reads.get(),
        })
    }
}

impl Selection<'_, '_> {
    pub fn positions(&self) -> &[usize] {
        &self.positions
    }

    pub fn evaluations(&self) -> usize {
        self.evaluations
    }

    pub fn reads(&self) -> Reads {
        self.reads
    }

    pub fn project(&self, columns: &[usize]) -> SqlResult<Projection<'_>> {
        if columns
            .iter()
            .any(|column| *column >= self.source.columns.len())
        {
            return Err(err("42703", "Projection requires source columns"));
        }
        let mut reads = Reads::default();
        let rows = self
            .positions
            .iter()
            .map(|position| {
                columns
                    .iter()
                    .map(|column| {
                        self.source
                            .cell(*column, *position, &mut reads)
                            .unwrap()
                    })
                    .collect()
            })
            .collect();
        Ok(Projection {
            positions: &self.positions,
            rows,
            reads,
        })
    }
}
