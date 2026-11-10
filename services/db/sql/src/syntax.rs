use alloc::{
    boxed::Box,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use serde::{Deserialize, Serialize};

pub use crate::consts::syntax::{
    MAX_SQL_BYTES, MAX_SQL_COMPLEXITY, MAX_SQL_NESTING, MAX_SQL_PARAMETERS,
    MAX_SQL_STATEMENTS, MAX_SQL_TOKENS,
};
use crate::model::{Column, SqlError, SqlResult};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum DataType {
    Boolean,
    Integer,
    Real,
    Decimal { precision: Option<u32>, scale: u32 },
    Text,
    Char(Option<u32>),
    VarChar(Option<u32>),
    Blob,
    Date,
    Time,
    Timestamp,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Expr {
    Identifier(Vec<String>),
    Number(String),
    String(String),
    Bool(bool),
    Null,
    Bytes(Vec<u8>),
    Parameter(usize),
    Wildcard,
    QualifiedWildcard(Vec<String>),
    Default,
    Unary {
        op: UnaryOp,
        expr: Box<Expr>,
    },
    Binary {
        left: Box<Expr>,
        op: BinaryOp,
        right: Box<Expr>,
    },
    IsNull {
        expr: Box<Expr>,
        negated: bool,
    },
    IsTruth {
        expr: Box<Expr>,
        truth: Option<bool>,
        negated: bool,
    },
    IsDistinct {
        left: Box<Expr>,
        right: Box<Expr>,
        negated: bool,
    },
    Between {
        expr: Box<Expr>,
        low: Box<Expr>,
        high: Box<Expr>,
        negated: bool,
    },
    InList {
        expr: Box<Expr>,
        list: Vec<Expr>,
        negated: bool,
    },
    InSubquery {
        expr: Box<Expr>,
        query: Box<Query>,
        negated: bool,
    },
    Like {
        expr: Box<Expr>,
        pattern: Box<Expr>,
        escape: Option<Box<Expr>>,
        negated: bool,
        case_insensitive: bool,
    },
    Case {
        operand: Option<Box<Expr>>,
        conditions: Vec<Expr>,
        results: Vec<Expr>,
        else_result: Option<Box<Expr>>,
    },
    Cast {
        expr: Box<Expr>,
        data_type: DataType,
    },
    Function {
        name: String,
        args: Vec<Expr>,
        distinct: bool,
        filter: Option<Box<Expr>>,
    },
    Window {
        function: Box<Expr>,
        specification: WindowSpec,
    },
    Exists {
        query: Box<Query>,
        negated: bool,
    },
    Subquery(Box<Query>),
    Tuple(Vec<Expr>),
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum UnaryOp {
    Plus,
    Minus,
    Not,
    BitNot,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BinaryOp {
    Add,
    Subtract,
    Multiply,
    Divide,
    Modulo,
    Concat,
    Eq,
    NotEq,
    Lt,
    LtEq,
    Gt,
    GtEq,
    And,
    Or,
    BitAnd,
    BitOr,
    BitXor,
    ShiftLeft,
    ShiftRight,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Query {
    pub with: Vec<Cte>,
    pub recursive: bool,
    pub body: SetExpr,
    pub order_by: Vec<OrderBy>,
    pub limit: Option<Expr>,
    pub offset: Option<Expr>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Cte {
    pub name: String,
    pub columns: Vec<String>,
    pub query: Box<Query>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum SetExpr {
    Select(Box<Select>),
    Values(Vec<Vec<Expr>>),
    Query(Box<Query>),
    SetOperation {
        left: Box<SetExpr>,
        op: SetOperator,
        all: bool,
        right: Box<SetExpr>,
    },
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SetOperator {
    Union,
    Intersect,
    Except,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Select {
    pub distinct: bool,
    pub projection: Vec<SelectItem>,
    pub from: Vec<TableWithJoins>,
    pub selection: Option<Expr>,
    pub group_by: Vec<Expr>,
    pub having: Option<Expr>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SelectItem {
    pub expr: Expr,
    pub alias: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OrderBy {
    pub expr: Expr,
    pub ascending: bool,
    pub nulls_first: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WindowSpec {
    pub partition_by: Vec<Expr>,
    pub order_by: Vec<OrderBy>,
    pub frame: Option<WindowFrame>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WindowFrame {
    pub rows: bool,
    pub start: FrameBound,
    pub end: FrameBound,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum FrameBound {
    UnboundedPreceding,
    Preceding(u32),
    CurrentRow,
    Following(u32),
    UnboundedFollowing,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TableAlias {
    pub name: String,
    pub columns: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum TableFactor {
    Table {
        name: String,
        alias: Option<TableAlias>,
    },
    Derived {
        subquery: Box<Query>,
        alias: Option<TableAlias>,
    },
    NestedJoin {
        table: Box<TableWithJoins>,
        alias: Option<TableAlias>,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TableWithJoins {
    pub relation: TableFactor,
    pub joins: Vec<Join>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Join {
    pub relation: TableFactor,
    pub kind: JoinKind,
    pub constraint: JoinConstraint,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum JoinKind {
    Inner,
    Left,
    Right,
    Full,
    Cross,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum JoinConstraint {
    None,
    On(Expr),
    Using(Vec<String>),
    Natural,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReferentialAction {
    NoAction,
    Restrict,
    Cascade,
    SetNull,
    SetDefault,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum TableConstraint {
    PrimaryKey {
        name: Option<String>,
        columns: Vec<String>,
    },
    Unique {
        name: Option<String>,
        columns: Vec<String>,
    },
    Check {
        name: Option<String>,
        expr: Expr,
    },
    ForeignKey {
        name: Option<String>,
        columns: Vec<String>,
        foreign_table: String,
        referred_columns: Vec<String>,
        on_delete: ReferentialAction,
        on_update: ReferentialAction,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Assignment {
    pub column: String,
    pub value: Expr,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum InsertSource {
    Query(Box<Query>),
    DefaultValues,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum ConflictAction {
    Nothing,
    Update {
        assignments: Vec<Assignment>,
        selection: Option<Expr>,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Conflict {
    pub columns: Vec<String>,
    pub constraint: Option<String>,
    pub action: ConflictAction,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MergeMatch {
    Matched,
    Target,
    Source,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum MergeAction {
    Nothing,
    Update(Vec<Assignment>),
    Delete,
    Insert {
        columns: Vec<String>,
        values: Vec<Expr>,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MergeClause {
    pub kind: MergeMatch,
    pub condition: Option<Expr>,
    pub action: MergeAction,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DropObject {
    Table,
    View,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DropBehavior {
    Restrict,
    Cascade,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum AlterColumnAction {
    SetDefault(Expr),
    DropDefault,
    SetNotNull,
    DropNotNull,
    SetDataType(DataType),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum AlterTableAction {
    AddColumn {
        column: Column,
        constraints: Vec<TableConstraint>,
    },
    DropColumn {
        name: String,
        if_exists: bool,
        behavior: DropBehavior,
    },
    RenameColumn {
        old: String,
        new: String,
    },
    RenameTable {
        name: String,
    },
    AlterColumn {
        column: String,
        action: AlterColumnAction,
    },
    AddConstraint(TableConstraint),
    DropConstraint {
        name: String,
        if_exists: bool,
        behavior: DropBehavior,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Statement {
    Query(Query),
    Copy {
        table: String,
        columns: Vec<String>,
        source: Option<String>,
        delimiter: char,
        quote: Option<char>,
        header: bool,
        null: String,
    },
    CreateTable {
        name: String,
        if_not_exists: bool,
        columns: Vec<Column>,
        constraints: Vec<TableConstraint>,
    },
    CreateView {
        name: String,
        or_replace: bool,
        columns: Vec<String>,
        query: Query,
    },
    Insert {
        table: String,
        columns: Vec<String>,
        source: InsertSource,
        #[serde(default)]
        conflict: Option<Conflict>,
        returning: Vec<SelectItem>,
    },
    Update {
        table: String,
        alias: Option<String>,
        assignments: Vec<Assignment>,
        #[serde(default)]
        from: Vec<TableWithJoins>,
        selection: Option<Expr>,
        returning: Vec<SelectItem>,
    },
    Delete {
        table: String,
        alias: Option<String>,
        #[serde(default)]
        using: Vec<TableWithJoins>,
        selection: Option<Expr>,
        returning: Vec<SelectItem>,
    },
    Merge {
        table: String,
        alias: Option<String>,
        source: TableFactor,
        on: Expr,
        clauses: Vec<MergeClause>,
    },
    AlterTable {
        name: String,
        actions: Vec<AlterTableAction>,
    },
    Drop {
        object: DropObject,
        names: Vec<String>,
        if_exists: bool,
        behavior: DropBehavior,
    },
    Begin {
        read_only: Option<bool>,
    },
    Commit,
    Rollback,
    Savepoint(String),
    ReleaseSavepoint(String),
    RollbackTo(String),
    CreateIndex {
        name: String,
        table: String,
        columns: Vec<String>,
        unique: bool,
        if_not_exists: bool,
    },
    DropIndex {
        names: Vec<String>,
        if_exists: bool,
    },
    Truncate {
        names: Vec<String>,
        behavior: DropBehavior,
    },
    CreateTableAs {
        name: String,
        if_not_exists: bool,
        columns: Vec<String>,
        query: Query,
        with_data: bool,
    },
    Prepare {
        name: String,
        types: Vec<DataType>,
        statement: Box<Statement>,
    },
    Execute {
        name: String,
        arguments: Vec<Expr>,
    },
    Deallocate(Option<String>),
    Explain {
        query: Query,
        analyze: bool,
    },
}

/// A function whose arguments take keyword syntax.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Special {
    Extract,
    Position,
    Substring,
}

impl Special {
    /// The function the lowercase name `name` names.
    fn of(name: &str) -> Option<Self> {
        match name {
            "extract" => Some(Self::Extract),
            "position" => Some(Self::Position),
            "substring" => Some(Self::Substring),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
enum TokenKind {
    Word(String, bool),
    Number(String),
    String(String),
    Bytes(Vec<u8>),
    Parameter(Option<usize>),
    Symbol(char),
    Operator(String),
    End,
}

#[derive(Clone, Debug)]
struct Token {
    kind: TokenKind,
    at: usize,
}

struct Lexer<'a> {
    input: &'a str,
    at: usize,
}

impl<'a> Lexer<'a> {
    fn error(&self, message: &str) -> SqlError {
        SqlError::new("42601", format!("{} at byte {}", message, self.at))
    }

    fn current(&self) -> Option<char> {
        self.input[self.at..].chars().next()
    }

    fn advance(&mut self) -> Option<char> {
        let c = self.current()?;
        self.at += c.len_utf8();
        Some(c)
    }

    fn starts(&self, text: &str) -> bool {
        self.input[self.at..].starts_with(text)
    }

    fn quoted(&mut self, end: char) -> SqlResult<String> {
        self.advance();
        let mut value = String::new();
        loop {
            let c = self
                .advance()
                .ok_or_else(|| self.error("Expected closing quote"))?;
            if c == end {
                if self.current() == Some(end) {
                    self.advance();
                    value.push(end);
                } else {
                    return Ok(value);
                }
            } else {
                value.push(c);
            }
        }
    }

    fn tokens(mut self) -> SqlResult<Vec<Token>> {
        let mut tokens = Vec::new();
        while let Some(c) = self.current() {
            if c.is_whitespace() {
                self.advance();
                continue;
            }
            if self.starts("--") {
                while self.current().is_some_and(|v| v != '\n') {
                    self.advance();
                }
                continue;
            }
            if self.starts("/*") {
                self.at += 2;
                let mut depth = 1usize;
                while depth > 0 {
                    if self.starts("/*") {
                        if depth >= MAX_SQL_NESTING {
                            return Err(SqlError::new(
                                "54001",
                                format!(
                                    "Comment nesting exceeds {} levels",
                                    MAX_SQL_NESTING
                                ),
                            ));
                        }
                        self.at += 2;
                        depth += 1;
                    } else if self.starts("*/") {
                        self.at += 2;
                        depth -= 1;
                    } else if self.advance().is_none() {
                        return Err(
                            self.error("Expected closing block comment")
                        );
                    }
                }
                continue;
            }
            let at = self.at;
            let kind = match c {
                '\'' => TokenKind::String(self.quoted('\'')?),
                '"' => TokenKind::Word(self.quoted('"')?, true),
                '`' => TokenKind::Word(self.quoted('`')?, true),
                '[' => TokenKind::Word(self.quoted(']')?, true),
                '?' => {
                    self.advance();
                    TokenKind::Parameter(None)
                }
                '$' => {
                    self.advance();
                    let start = self.at;
                    while self.current().is_some_and(|v| v.is_ascii_digit()) {
                        self.advance();
                    }
                    if start == self.at {
                        return Err(
                            self.error("Expected parameter number after $")
                        );
                    }
                    let n = self.input[start..self.at]
                        .parse::<usize>()
                        .map_err(|_| {
                            self.error("Parameter number exceeds integer range")
                        })?;
                    if n == 0 {
                        return Err(self.error("Parameter numbers start at 1"));
                    }
                    if n > MAX_SQL_PARAMETERS {
                        return Err(SqlError::new(
                            "54000",
                            format!(
                                "Parameter number exceeds {}",
                                MAX_SQL_PARAMETERS
                            ),
                        ));
                    }
                    TokenKind::Parameter(Some(n))
                }
                '0'..='9' | '.'
                    if c != '.'
                        || self.input[self.at + 1..]
                            .chars()
                            .next()
                            .is_some_and(|v| v.is_ascii_digit()) =>
                {
                    let start = self.at;
                    while self.current().is_some_and(|v| v.is_ascii_digit()) {
                        self.advance();
                    }
                    if self.current() == Some('.') {
                        self.advance();
                        while self.current().is_some_and(|v| v.is_ascii_digit())
                        {
                            self.advance();
                        }
                    }
                    if self.current().is_some_and(|v| v == 'e' || v == 'E') {
                        self.advance();
                        if self.current().is_some_and(|v| v == '+' || v == '-')
                        {
                            self.advance();
                        }
                        let exponent = self.at;
                        while self.current().is_some_and(|v| v.is_ascii_digit())
                        {
                            self.advance();
                        }
                        if exponent == self.at {
                            return Err(self.error("Expected exponent digits"));
                        }
                    }
                    if self
                        .current()
                        .is_some_and(|v| v.is_alphabetic() || v == '_')
                    {
                        return Err(self.error(
                            "Expected separator after numeric literal",
                        ));
                    }
                    TokenKind::Number(self.input[start..self.at].to_string())
                }
                'x' | 'X' if self.input[self.at + 1..].starts_with('\'') => {
                    self.advance();
                    let text = self.quoted('\'')?;
                    if text.len() % 2 != 0 {
                        return Err(self.error(
                            "Hexadecimal literal requires pairs of digits",
                        ));
                    }
                    let mut bytes = Vec::with_capacity(text.len() / 2);
                    for pair in text.as_bytes().as_chunks::<2>().0 {
                        let high =
                            char::from(pair[0]).to_digit(16).ok_or_else(
                                || self.error("Expected hexadecimal digit"),
                            )?;
                        let low = char::from(pair[1]).to_digit(16).ok_or_else(
                            || self.error("Expected hexadecimal digit"),
                        )?;
                        bytes.push(u8::try_from(high * 16 + low).map_err(
                            |_| self.error("Expected hexadecimal digit"),
                        )?);
                    }
                    TokenKind::Bytes(bytes)
                }
                'n' | 'N' if self.input[self.at + 1..].starts_with('\'') => {
                    self.advance();
                    TokenKind::String(self.quoted('\'')?)
                }
                c if c.is_alphabetic() || c == '_' => {
                    self.advance();
                    while self.current().is_some_and(|v| {
                        v.is_alphanumeric() || v == '_' || v == '$'
                    }) {
                        self.advance();
                    }
                    TokenKind::Word(
                        self.input[at..self.at].to_ascii_lowercase(),
                        false,
                    )
                }
                '(' | ')' | ',' | '.' | ';' => {
                    self.advance();
                    TokenKind::Symbol(c)
                }
                '+' | '-' | '*' | '/' | '%' | '=' | '<' | '>' | '!' | '|'
                | '&' | '^' | '~' | ':' => {
                    let pairs =
                        ["<=", ">=", "<>", "!=", "||", "<<", ">>", "::"];
                    if let Some(pair) =
                        pairs.iter().find(|pair| self.starts(pair))
                    {
                        self.at += 2;
                        TokenKind::Operator((*pair).to_string())
                    } else if c == '!' || c == ':' {
                        return Err(
                            self.error("Expected a complete SQL operator")
                        );
                    } else {
                        self.advance();
                        TokenKind::Operator(c.to_string())
                    }
                }
                _ => {
                    return Err(
                        self.error(&format!("Unexpected character {}", c))
                    );
                }
            };
            if tokens.len() >= MAX_SQL_TOKENS {
                return Err(SqlError::new(
                    "54000",
                    format!("SQL token count exceeds {}", MAX_SQL_TOKENS),
                ));
            }
            tokens.push(Token { kind, at });
        }
        tokens.push(Token {
            kind: TokenKind::End,
            at: self.at,
        });
        Ok(tokens)
    }
}

struct Parser {
    tokens: Vec<Token>,
    at: usize,
    parameter: usize,
    depth: usize,
    complexity: usize,
}

impl Parser {
    fn token(&self) -> &Token {
        &self.tokens[self.at]
    }

    fn error(&self, expected: &str) -> SqlError {
        let found = match &self.token().kind {
            TokenKind::Word(s, _)
            | TokenKind::Number(s)
            | TokenKind::Operator(s) => s.clone(),
            TokenKind::String(_) => "string literal".to_string(),
            TokenKind::Bytes(_) => "binary literal".to_string(),
            TokenKind::Parameter(_) => "parameter".to_string(),
            TokenKind::Symbol(c) => c.to_string(),
            TokenKind::End => "end of SQL".to_string(),
        };
        SqlError::new(
            "42601",
            format!(
                "Expected {}; found {} at byte {}",
                expected,
                found,
                self.token().at
            ),
        )
    }

    fn unsupported(&self, feature: &str) -> SqlError {
        SqlError::new(
            "0A000",
            format!(
                "{} requires an additional SQL implementation at byte {}",
                feature,
                self.token().at
            ),
        )
    }

    fn keyword_at(&self, offset: usize, word: &str) -> bool {
        matches!(self.tokens.get(self.at + offset).map(|t| &t.kind), Some(TokenKind::Word(s, false)) if s.eq_ignore_ascii_case(word))
    }

    fn keyword(&self, word: &str) -> bool {
        self.keyword_at(0, word)
    }

    fn eat_keyword(&mut self, word: &str) -> bool {
        if self.keyword(word) {
            self.at += 1;
            true
        } else {
            false
        }
    }

    fn expect_keyword(&mut self, word: &str) -> SqlResult<()> {
        if self.eat_keyword(word) {
            Ok(())
        } else {
            Err(self.error(word))
        }
    }

    fn symbol(&self, c: char) -> bool {
        self.token().kind == TokenKind::Symbol(c)
    }

    fn eat_symbol(&mut self, c: char) -> bool {
        if self.symbol(c) {
            self.at += 1;
            true
        } else {
            false
        }
    }

    fn expect_symbol(&mut self, c: char) -> SqlResult<()> {
        if self.eat_symbol(c) {
            Ok(())
        } else {
            Err(self.error(&c.to_string()))
        }
    }

    fn operator(&self, op: &str) -> bool {
        matches!(&self.token().kind, TokenKind::Operator(s) if s == op)
    }

    fn eat_operator(&mut self, op: &str) -> bool {
        if self.operator(op) {
            self.at += 1;
            true
        } else {
            false
        }
    }

    fn expect_operator(&mut self, op: &str) -> SqlResult<()> {
        if self.eat_operator(op) {
            Ok(())
        } else {
            Err(self.error(op))
        }
    }

    fn enter(&mut self) -> SqlResult<()> {
        if self.depth >= MAX_SQL_NESTING {
            return Err(SqlError::new(
                "54001",
                format!("SQL nesting exceeds {} levels", MAX_SQL_NESTING),
            ));
        }
        self.depth += 1;
        Ok(())
    }

    fn structure(&mut self) -> SqlResult<()> {
        if self.complexity >= MAX_SQL_COMPLEXITY {
            return Err(SqlError::new(
                "54001",
                format!(
                    "Statement structural complexity exceeds {}",
                    MAX_SQL_COMPLEXITY
                ),
            ));
        }
        self.complexity += 1;
        Ok(())
    }

    fn identifier(&mut self) -> SqlResult<String> {
        match self.token().kind.clone() {
            TokenKind::Word(s, quoted) if quoted || !reserved(&s) => {
                if s.is_empty() {
                    return Err(self.error("nonempty identifier"));
                }
                self.at += 1;
                Ok(s)
            }
            _ => Err(self.error("identifier")),
        }
    }

    fn object_name(&mut self) -> SqlResult<String> {
        let mut parts = vec![self.identifier()?];
        while self.eat_symbol('.') {
            parts.push(self.identifier()?);
        }
        Ok(crate::model::encode_name(&parts))
    }

    fn identifiers(&mut self) -> SqlResult<Vec<String>> {
        self.expect_symbol('(')?;
        let mut names = vec![self.identifier()?];
        while self.eat_symbol(',') {
            names.push(self.identifier()?);
        }
        self.expect_symbol(')')?;
        Ok(names)
    }

    fn optional_identifiers(&mut self) -> SqlResult<Vec<String>> {
        if self.symbol('(') {
            self.identifiers()
        } else {
            Ok(Vec::new())
        }
    }

    fn query_start(&self) -> bool {
        let mut i = self.at;
        while matches!(
            self.tokens.get(i).map(|t| &t.kind),
            Some(TokenKind::Symbol('('))
        ) {
            i += 1;
        }
        matches!(self.tokens.get(i).map(|t| &t.kind), Some(TokenKind::Word(s, false)) if s == "select" || s == "with" || s == "values")
    }

    fn optional_alias(&mut self) -> SqlResult<Option<String>> {
        if self.eat_keyword("as") {
            return self.identifier().map(Some);
        }
        match &self.token().kind {
            TokenKind::Word(s, q) if *q || !reserved(s) => {
                self.identifier().map(Some)
            }
            _ => Ok(None),
        }
    }

    fn table_alias(&mut self) -> SqlResult<Option<TableAlias>> {
        self.optional_alias()?
            .map(|name| {
                Ok(TableAlias {
                    name,
                    columns: self.optional_identifiers()?,
                })
            })
            .transpose()
    }

    fn expr(&mut self) -> SqlResult<Expr> {
        self.expr_bp(0)
    }

    fn expr_bp(&mut self, minimum: u8) -> SqlResult<Expr> {
        self.enter()?;
        let result = self.expr_inner(minimum);
        self.depth -= 1;
        result
    }

    fn expr_inner(&mut self, minimum: u8) -> SqlResult<Expr> {
        let mut left = self.prefix()?;
        loop {
            if minimum <= 10 && self.eat_operator("::") {
                self.structure()?;
                left = Expr::Cast {
                    expr: Box::new(left),
                    data_type: self.data_type()?,
                };
                continue;
            }
            if minimum <= 4 && self.eat_keyword("is") {
                self.structure()?;
                let negated = self.eat_keyword("not");
                if self.eat_keyword("null") {
                    left = Expr::IsNull {
                        expr: Box::new(left),
                        negated,
                    };
                } else if self.eat_keyword("true") {
                    left = Expr::IsTruth {
                        expr: Box::new(left),
                        truth: Some(true),
                        negated,
                    };
                } else if self.eat_keyword("false") {
                    left = Expr::IsTruth {
                        expr: Box::new(left),
                        truth: Some(false),
                        negated,
                    };
                } else if self.eat_keyword("unknown") {
                    left = Expr::IsTruth {
                        expr: Box::new(left),
                        truth: None,
                        negated,
                    };
                } else if self.eat_keyword("distinct") {
                    self.expect_keyword("from")?;
                    left = Expr::IsDistinct {
                        left: Box::new(left),
                        right: Box::new(self.expr_bp(5)?),
                        negated,
                    };
                } else {
                    return Err(self.error(
                        "NULL, TRUE, FALSE, UNKNOWN, or DISTINCT FROM",
                    ));
                }
                continue;
            }
            let has_not = self.keyword("not")
                && ["between", "in", "like", "ilike"]
                    .iter()
                    .any(|s| self.keyword_at(1, s));
            if minimum <= 4
                && (has_not
                    || self.keyword("between")
                    || self.keyword("in")
                    || self.keyword("like")
                    || self.keyword("ilike"))
            {
                self.structure()?;
                let negated = self.eat_keyword("not");
                if self.eat_keyword("between") {
                    if self.keyword("symmetric") {
                        return Err(self.unsupported("BETWEEN SYMMETRIC"));
                    }
                    self.eat_keyword("asymmetric");
                    let low = self.expr_bp(5)?;
                    self.expect_keyword("and")?;
                    let high = self.expr_bp(5)?;
                    left = Expr::Between {
                        expr: Box::new(left),
                        low: Box::new(low),
                        high: Box::new(high),
                        negated,
                    };
                } else if self.eat_keyword("in") {
                    self.expect_symbol('(')?;
                    if self.query_start() {
                        let query = self.query()?;
                        self.expect_symbol(')')?;
                        left = Expr::InSubquery {
                            expr: Box::new(left),
                            query: Box::new(query),
                            negated,
                        };
                    } else {
                        let mut list = vec![self.expr()?];
                        while self.eat_symbol(',') {
                            list.push(self.expr()?);
                        }
                        self.expect_symbol(')')?;
                        left = Expr::InList {
                            expr: Box::new(left),
                            list,
                            negated,
                        };
                    }
                } else {
                    let case_insensitive = self.eat_keyword("ilike");
                    if !case_insensitive {
                        self.expect_keyword("like")?;
                    }
                    let pattern = self.expr_bp(5)?;
                    let escape = if self.eat_keyword("escape") {
                        Some(Box::new(self.expr_bp(5)?))
                    } else {
                        None
                    };
                    left = Expr::Like {
                        expr: Box::new(left),
                        pattern: Box::new(pattern),
                        escape,
                        negated,
                        case_insensitive,
                    };
                }
                continue;
            }
            let Some((precedence, op)) = self.binary_operator() else {
                break;
            };
            if precedence < minimum {
                break;
            }
            self.structure()?;
            self.at += 1;
            let right = self.expr_bp(precedence + 1)?;
            left = Expr::Binary {
                left: Box::new(left),
                op,
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn binary_operator(&self) -> Option<(u8, BinaryOp)> {
        if self.keyword("or") {
            return Some((1, BinaryOp::Or));
        }
        if self.keyword("and") {
            return Some((2, BinaryOp::And));
        }
        let TokenKind::Operator(op) = &self.token().kind else {
            return None;
        };
        Some(match op.as_str() {
            "=" => (4, BinaryOp::Eq),
            "<>" | "!=" => (4, BinaryOp::NotEq),
            "<" => (4, BinaryOp::Lt),
            "<=" => (4, BinaryOp::LtEq),
            ">" => (4, BinaryOp::Gt),
            ">=" => (4, BinaryOp::GtEq),
            "||" => (5, BinaryOp::Concat),
            "|" => (6, BinaryOp::BitOr),
            "&" => (6, BinaryOp::BitAnd),
            "^" => (6, BinaryOp::BitXor),
            "<<" => (6, BinaryOp::ShiftLeft),
            ">>" => (6, BinaryOp::ShiftRight),
            "+" => (7, BinaryOp::Add),
            "-" => (7, BinaryOp::Subtract),
            "*" => (8, BinaryOp::Multiply),
            "/" => (8, BinaryOp::Divide),
            "%" => (8, BinaryOp::Modulo),
            _ => return None,
        })
    }

    fn prefix(&mut self) -> SqlResult<Expr> {
        if self.operator("+")
            || self.operator("-")
            || self.operator("~")
            || self.keyword("not")
            || self.keyword("exists")
            || self.keyword("case")
            || self.keyword("cast")
        {
            self.structure()?;
        }
        if self.eat_operator("+") {
            return Ok(Expr::Unary {
                op: UnaryOp::Plus,
                expr: Box::new(self.expr_bp(9)?),
            });
        }
        if self.eat_operator("-") {
            return Ok(Expr::Unary {
                op: UnaryOp::Minus,
                expr: Box::new(self.expr_bp(9)?),
            });
        }
        if self.eat_operator("~") {
            return Ok(Expr::Unary {
                op: UnaryOp::BitNot,
                expr: Box::new(self.expr_bp(9)?),
            });
        }
        if self.eat_keyword("not") {
            return Ok(Expr::Unary {
                op: UnaryOp::Not,
                expr: Box::new(self.expr_bp(3)?),
            });
        }
        if self.eat_keyword("null") {
            return Ok(Expr::Null);
        }
        if self.eat_keyword("true") {
            return Ok(Expr::Bool(true));
        }
        if self.eat_keyword("false") {
            return Ok(Expr::Bool(false));
        }
        if self.eat_keyword("default") {
            return Ok(Expr::Default);
        }
        if self.eat_keyword("exists") {
            self.expect_symbol('(')?;
            let query = self.query()?;
            self.expect_symbol(')')?;
            return Ok(Expr::Exists {
                query: Box::new(query),
                negated: false,
            });
        }
        if self.eat_keyword("case") {
            return self.case_expr();
        }
        if self.eat_keyword("cast") {
            self.expect_symbol('(')?;
            let expr = self.expr()?;
            self.expect_keyword("as")?;
            let data_type = self.data_type()?;
            self.expect_symbol(')')?;
            return Ok(Expr::Cast {
                expr: Box::new(expr),
                data_type,
            });
        }
        if self.eat_operator("*") {
            return Ok(Expr::Wildcard);
        }
        if self.eat_symbol('(') {
            if self.query_start() {
                let query = self.query()?;
                self.expect_symbol(')')?;
                return Ok(Expr::Subquery(Box::new(query)));
            }
            let first = self.expr()?;
            if self.eat_symbol(',') {
                self.structure()?;
                let mut values = vec![first, self.expr()?];
                while self.eat_symbol(',') {
                    values.push(self.expr()?);
                }
                self.expect_symbol(')')?;
                return Ok(Expr::Tuple(values));
            }
            self.expect_symbol(')')?;
            return Ok(first);
        }
        match self.token().kind.clone() {
            TokenKind::Number(n) => {
                self.at += 1;
                Ok(Expr::Number(n))
            }
            TokenKind::String(s) => {
                self.at += 1;
                Ok(Expr::String(s))
            }
            TokenKind::Bytes(b) => {
                self.at += 1;
                Ok(Expr::Bytes(b))
            }
            TokenKind::Parameter(n) => {
                self.at += 1;
                let n = match n {
                    Some(n) => n,
                    None => self.parameter.checked_add(1).ok_or_else(|| {
                        self.error("parameter within integer range")
                    })?,
                };
                self.parameter = self.parameter.max(n);
                if self.parameter > MAX_SQL_PARAMETERS {
                    return Err(SqlError::new(
                        "54000",
                        format!(
                            "Parameter number exceeds {}",
                            MAX_SQL_PARAMETERS
                        ),
                    ));
                }
                Ok(Expr::Parameter(n))
            }
            TokenKind::Word(ref word, false)
                if ["date", "time", "timestamp"].contains(&word.as_str())
                    && matches!(
                        self.tokens.get(self.at + 1).map(|t| &t.kind),
                        Some(TokenKind::String(_))
                    ) =>
            {
                let data_type = match word.as_str() {
                    "date" => DataType::Date,
                    "time" => DataType::Time,
                    _ => DataType::Timestamp,
                };
                self.at += 1;
                let TokenKind::String(value) = self.token().kind.clone() else {
                    return Err(self.error("string literal"));
                };
                self.at += 1;
                Ok(Expr::Cast {
                    expr: Box::new(Expr::String(value)),
                    data_type,
                })
            }
            TokenKind::Word(_, _) => self.identifier_expr(),
            _ => Err(self.error("SQL expression")),
        }
    }

    fn identifier_expr(&mut self) -> SqlResult<Expr> {
        let quoted = matches!(self.token().kind, TokenKind::Word(_, true));
        let mut parts = vec![self.identifier()?];
        while self.eat_symbol('.') {
            if self.eat_operator("*") {
                return Ok(Expr::QualifiedWildcard(parts));
            }
            parts.push(self.identifier()?);
        }
        let name = parts.join(".");
        if !self.eat_symbol('(') {
            if !quoted
                && parts.len() == 1
                && [
                    "current_date",
                    "current_time",
                    "current_timestamp",
                    "current_user",
                    "session_user",
                    "user",
                ]
                .contains(&name.as_str())
            {
                return Ok(Expr::Function {
                    name,
                    args: Vec::new(),
                    distinct: false,
                    filter: None,
                });
            }
            return Ok(Expr::Identifier(parts));
        }
        let distinct = self.eat_keyword("distinct");
        self.structure()?;
        if !distinct {
            self.eat_keyword("all");
        }
        let mut args = Vec::new();
        if !self.eat_symbol(')') {
            let special = Special::of(&name).filter(|_| !quoted);
            if special == Some(Special::Extract) {
                let field = self.identifier()?;
                self.expect_keyword("from")?;
                args.push(Expr::String(field));
                args.push(self.expr()?);
            } else if special == Some(Special::Position) {
                args.push(self.expr_bp(5)?);
                self.expect_keyword("in")?;
                args.push(self.expr()?);
            } else if special == Some(Special::Substring) {
                args.push(self.expr()?);
                if self.eat_keyword("from") {
                    args.push(self.expr()?);
                    if self.eat_keyword("for") {
                        args.push(self.expr()?);
                    }
                } else {
                    while self.eat_symbol(',') {
                        args.push(self.expr()?);
                    }
                }
            } else {
                args.push(self.expr()?);
                while self.eat_symbol(',') {
                    args.push(self.expr()?);
                }
            }
            self.expect_symbol(')')?;
        } else if distinct {
            return Err(self.error("function argument after DISTINCT"));
        }
        let filter = if self.eat_keyword("filter") {
            self.expect_symbol('(')?;
            self.expect_keyword("where")?;
            let expr = self.expr()?;
            self.expect_symbol(')')?;
            Some(Box::new(expr))
        } else {
            None
        };
        let function = Expr::Function {
            name,
            args,
            distinct,
            filter,
        };
        if self.eat_keyword("over") {
            self.expect_symbol('(')?;
            let mut partition_by = Vec::new();
            if self.eat_keyword("partition") {
                self.expect_keyword("by")?;
                partition_by.push(self.expr()?);
                while self.eat_symbol(',') {
                    partition_by.push(self.expr()?);
                }
            }
            let mut order_by = Vec::new();
            if self.eat_keyword("order") {
                self.expect_keyword("by")?;
                loop {
                    let expr = self.expr()?;
                    let ascending = if self.eat_keyword("desc") {
                        false
                    } else {
                        self.eat_keyword("asc");
                        true
                    };
                    let nulls_first = if self.eat_keyword("nulls") {
                        if self.eat_keyword("first") {
                            Some(true)
                        } else {
                            self.expect_keyword("last")?;
                            Some(false)
                        }
                    } else {
                        None
                    };
                    order_by.push(OrderBy {
                        expr,
                        ascending,
                        nulls_first,
                    });
                    if !self.eat_symbol(',') {
                        break;
                    }
                }
            }
            let frame = if self.keyword("rows") || self.keyword("range") {
                let rows = self.eat_keyword("rows");
                if !rows {
                    self.expect_keyword("range")?;
                }
                let (start, end) = if self.eat_keyword("between") {
                    let start = self.frame_bound()?;
                    self.expect_keyword("and")?;
                    (start, self.frame_bound()?)
                } else {
                    (self.frame_bound()?, FrameBound::CurrentRow)
                };
                Some(WindowFrame { rows, start, end })
            } else {
                None
            };
            self.expect_symbol(')')?;
            return Ok(Expr::Window {
                function: Box::new(function),
                specification: WindowSpec {
                    partition_by,
                    order_by,
                    frame,
                },
            });
        }
        Ok(function)
    }

    fn frame_bound(&mut self) -> SqlResult<FrameBound> {
        if self.eat_keyword("unbounded") {
            if self.eat_keyword("preceding") {
                return Ok(FrameBound::UnboundedPreceding);
            }
            self.expect_keyword("following")?;
            return Ok(FrameBound::UnboundedFollowing);
        }
        if self.eat_keyword("current") {
            self.expect_keyword("row")?;
            return Ok(FrameBound::CurrentRow);
        }
        let count = self.unsigned()?;
        if self.eat_keyword("preceding") {
            Ok(FrameBound::Preceding(count))
        } else {
            self.expect_keyword("following")?;
            Ok(FrameBound::Following(count))
        }
    }

    fn case_expr(&mut self) -> SqlResult<Expr> {
        let operand = if self.keyword("when") {
            None
        } else {
            Some(Box::new(self.expr()?))
        };
        let mut conditions = Vec::new();
        let mut results = Vec::new();
        self.expect_keyword("when")?;
        loop {
            conditions.push(self.expr()?);
            self.expect_keyword("then")?;
            results.push(self.expr()?);
            if !self.eat_keyword("when") {
                break;
            }
        }
        let else_result = if self.eat_keyword("else") {
            Some(Box::new(self.expr()?))
        } else {
            None
        };
        self.expect_keyword("end")?;
        Ok(Expr::Case {
            operand,
            conditions,
            results,
            else_result,
        })
    }
}

impl Parser {
    fn query(&mut self) -> SqlResult<Query> {
        self.structure()?;
        self.enter()?;
        let result = self.query_inner();
        self.depth -= 1;
        result
    }

    fn query_inner(&mut self) -> SqlResult<Query> {
        let mut with = Vec::new();
        let mut recursive = false;
        if self.eat_keyword("with") {
            recursive = self.eat_keyword("recursive");
            loop {
                let name = self.identifier()?;
                let columns = self.optional_identifiers()?;
                self.expect_keyword("as")?;
                if self.keyword("materialized") || self.keyword("not") {
                    return Err(self.unsupported("CTE materialization control"));
                }
                self.expect_symbol('(')?;
                let query = self.query()?;
                self.expect_symbol(')')?;
                with.push(Cte {
                    name,
                    columns,
                    query: Box::new(query),
                });
                if !self.eat_symbol(',') {
                    break;
                }
            }
        }
        let body = self.set_expr(0)?;
        let mut order_by = Vec::new();
        if self.eat_keyword("order") {
            self.expect_keyword("by")?;
            loop {
                let expr = self.expr()?;
                let ascending = if self.eat_keyword("desc") {
                    false
                } else {
                    self.eat_keyword("asc");
                    true
                };
                let nulls_first = if self.eat_keyword("nulls") {
                    if self.eat_keyword("first") {
                        Some(true)
                    } else {
                        self.expect_keyword("last")?;
                        Some(false)
                    }
                } else {
                    None
                };
                order_by.push(OrderBy {
                    expr,
                    ascending,
                    nulls_first,
                });
                if !self.eat_symbol(',') {
                    break;
                }
            }
        }
        let mut limit = None;
        let mut offset = None;
        let mut has_limit = false;
        loop {
            if self.eat_keyword("limit") {
                if has_limit {
                    return Err(self.error("a single row limit"));
                }
                has_limit = true;
                if !self.eat_keyword("all") {
                    limit = Some(self.expr()?);
                }
            } else if self.eat_keyword("offset") {
                if offset.is_some() {
                    return Err(self.error("a single row offset"));
                }
                offset = Some(self.expr()?);
                if !self.eat_keyword("row") {
                    self.eat_keyword("rows");
                }
            } else if self.eat_keyword("fetch") {
                if has_limit {
                    return Err(self.error("a single row limit"));
                }
                has_limit = true;
                if !self.eat_keyword("first") {
                    self.expect_keyword("next")?;
                }
                limit = Some(if self.keyword("row") || self.keyword("rows") {
                    Expr::Number("1".to_string())
                } else {
                    self.expr()?
                });
                if !self.eat_keyword("row") {
                    self.expect_keyword("rows")?;
                }
                if self.keyword("with") {
                    return Err(self.unsupported("FETCH WITH TIES"));
                }
                self.expect_keyword("only")?;
            } else {
                break;
            }
        }
        Ok(Query {
            with,
            recursive,
            body,
            order_by,
            limit,
            offset,
        })
    }

    fn set_expr(&mut self, minimum: u8) -> SqlResult<SetExpr> {
        let mut left = if self.eat_keyword("select") {
            SetExpr::Select(Box::new(self.select()?))
        } else if self.eat_keyword("values") {
            let mut rows = Vec::new();
            loop {
                self.expect_symbol('(')?;
                let mut row = vec![self.expr()?];
                while self.eat_symbol(',') {
                    row.push(self.expr()?);
                }
                self.expect_symbol(')')?;
                rows.push(row);
                if !self.eat_symbol(',') {
                    break;
                }
            }
            SetExpr::Values(rows)
        } else if self.eat_symbol('(') {
            let query = self.query()?;
            self.expect_symbol(')')?;
            SetExpr::Query(Box::new(query))
        } else {
            return Err(self.error("SELECT, VALUES, or parenthesized query"));
        };
        loop {
            let (precedence, op) = if self.keyword("union") {
                (1, SetOperator::Union)
            } else if self.keyword("except") {
                (1, SetOperator::Except)
            } else if self.keyword("intersect") {
                (2, SetOperator::Intersect)
            } else {
                break;
            };
            if precedence < minimum {
                break;
            }
            self.structure()?;
            self.at += 1;
            let all = self.eat_keyword("all");
            if !all {
                self.eat_keyword("distinct");
            }
            let right = self.set_expr(precedence + 1)?;
            left = SetExpr::SetOperation {
                left: Box::new(left),
                op,
                all,
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn select(&mut self) -> SqlResult<Select> {
        let distinct = self.eat_keyword("distinct");
        if !distinct {
            self.eat_keyword("all");
        }
        if self.keyword("on") {
            return Err(self.unsupported("DISTINCT ON"));
        }
        let projection = self.select_items()?;
        let mut from = Vec::new();
        if self.eat_keyword("from") {
            from.push(self.table_with_joins()?);
            while self.eat_symbol(',') {
                from.push(self.table_with_joins()?);
            }
        }
        let selection = if self.eat_keyword("where") {
            Some(self.expr()?)
        } else {
            None
        };
        let mut group_by = Vec::new();
        if self.eat_keyword("group") {
            self.expect_keyword("by")?;
            group_by.push(self.expr()?);
            while self.eat_symbol(',') {
                group_by.push(self.expr()?);
            }
        }
        let having = if self.eat_keyword("having") {
            Some(self.expr()?)
        } else {
            None
        };
        Ok(Select {
            distinct,
            projection,
            from,
            selection,
            group_by,
            having,
        })
    }

    fn select_items(&mut self) -> SqlResult<Vec<SelectItem>> {
        let mut items = Vec::new();
        loop {
            let expr = self.expr()?;
            let alias = self.optional_alias()?;
            if alias.is_some()
                && matches!(expr, Expr::Wildcard | Expr::QualifiedWildcard(_))
            {
                return Err(self.error("expression before a column alias"));
            }
            items.push(SelectItem { expr, alias });
            if !self.eat_symbol(',') {
                break;
            }
        }
        Ok(items)
    }

    fn table_factor(&mut self) -> SqlResult<TableFactor> {
        self.enter()?;
        let result = self.table_factor_inner();
        self.depth -= 1;
        result
    }

    fn table_factor_inner(&mut self) -> SqlResult<TableFactor> {
        if self.keyword("lateral") {
            return Err(self.unsupported("LATERAL table expression"));
        }
        if self.eat_symbol('(') {
            if self.query_start() {
                let subquery = Box::new(self.query()?);
                self.expect_symbol(')')?;
                return Ok(TableFactor::Derived {
                    subquery,
                    alias: self.table_alias()?,
                });
            }
            let table = Box::new(self.table_with_joins()?);
            self.expect_symbol(')')?;
            return Ok(TableFactor::NestedJoin {
                table,
                alias: self.table_alias()?,
            });
        }
        let name = self.object_name()?;
        if self.symbol('(') {
            return Err(self.unsupported("Table-valued function"));
        }
        let alias = self.table_alias()?;
        Ok(TableFactor::Table { name, alias })
    }

    fn table_with_joins(&mut self) -> SqlResult<TableWithJoins> {
        let relation = self.table_factor()?;
        let mut joins = Vec::new();
        loop {
            let natural = self.eat_keyword("natural");
            let kind = if self.eat_keyword("left") {
                self.eat_keyword("outer");
                JoinKind::Left
            } else if self.eat_keyword("right") {
                self.eat_keyword("outer");
                JoinKind::Right
            } else if self.eat_keyword("full") {
                self.eat_keyword("outer");
                JoinKind::Full
            } else if self.eat_keyword("inner") {
                JoinKind::Inner
            } else if self.eat_keyword("cross") {
                JoinKind::Cross
            } else if self.keyword("join") || natural {
                JoinKind::Inner
            } else {
                break;
            };
            self.expect_keyword("join")?;
            self.structure()?;
            if natural && kind == JoinKind::Cross {
                return Err(
                    self.error("INNER, LEFT, RIGHT, or FULL after NATURAL")
                );
            }
            let relation = self.table_factor()?;
            let constraint = if natural {
                JoinConstraint::Natural
            } else if kind == JoinKind::Cross {
                JoinConstraint::None
            } else if self.eat_keyword("on") {
                JoinConstraint::On(self.expr()?)
            } else if self.eat_keyword("using") {
                JoinConstraint::Using(self.identifiers()?)
            } else {
                return Err(self.error("ON or USING join condition"));
            };
            joins.push(Join {
                relation,
                kind,
                constraint,
            });
        }
        Ok(TableWithJoins { relation, joins })
    }

    fn unsigned(&mut self) -> SqlResult<u32> {
        match &self.token().kind {
            TokenKind::Number(s) if s.bytes().all(|b| b.is_ascii_digit()) => {
                let n = s
                    .parse::<u32>()
                    .map_err(|_| self.error("unsigned integer within range"))?;
                self.at += 1;
                Ok(n)
            }
            _ => Err(self.error("unsigned integer")),
        }
    }

    fn length(&mut self) -> SqlResult<Option<u32>> {
        if !self.eat_symbol('(') {
            return Ok(None);
        }
        let n = self.unsigned()?;
        if n == 0 {
            return Err(SqlError::new("22023", "Type length must be positive"));
        }
        self.expect_symbol(')')?;
        Ok(Some(n))
    }

    fn data_type(&mut self) -> SqlResult<DataType> {
        if self.eat_keyword("boolean") || self.eat_keyword("bool") {
            return Ok(DataType::Boolean);
        }
        if [
            "smallint", "integer", "int", "bigint", "int2", "int4", "int8",
        ]
        .iter()
        .any(|s| self.eat_keyword(s))
        {
            return Ok(DataType::Integer);
        }
        if self.eat_keyword("real")
            || self.eat_keyword("float4")
            || self.eat_keyword("float8")
        {
            return Ok(DataType::Real);
        }
        if self.eat_keyword("double") {
            self.eat_keyword("precision");
            return Ok(DataType::Real);
        }
        if self.eat_keyword("float") {
            if let Some(p) = self.length()?
                && p > 53
            {
                return Err(SqlError::new(
                    "22023",
                    "FLOAT precision must be between 1 and 53",
                ));
            }
            return Ok(DataType::Real);
        }
        if self.eat_keyword("decimal")
            || self.eat_keyword("numeric")
            || self.eat_keyword("dec")
        {
            let mut precision = None;
            let mut scale = 0;
            if self.eat_symbol('(') {
                let p = self.unsigned()?;
                if p == 0 || p > 38 {
                    return Err(SqlError::new(
                        "22023",
                        "DECIMAL precision must be between 1 and 38",
                    ));
                }
                precision = Some(p);
                if self.eat_symbol(',') {
                    scale = self.unsigned()?;
                }
                if scale > p {
                    return Err(SqlError::new(
                        "22023",
                        "DECIMAL scale must fit its precision",
                    ));
                }
                self.expect_symbol(')')?;
            }
            return Ok(DataType::Decimal { precision, scale });
        }
        if self.eat_keyword("varchar") || self.eat_keyword("nvarchar") {
            return Ok(DataType::VarChar(self.length()?));
        }
        if self.eat_keyword("char")
            || self.eat_keyword("character")
            || self.eat_keyword("nchar")
        {
            if self.eat_keyword("varying") {
                return Ok(DataType::VarChar(self.length()?));
            }
            return Ok(DataType::Char(self.length()?));
        }
        if self.eat_keyword("text") || self.eat_keyword("clob") {
            return Ok(DataType::Text);
        }
        if self.eat_keyword("blob")
            || self.eat_keyword("bytea")
            || self.eat_keyword("binary")
            || self.eat_keyword("varbinary")
        {
            if self.symbol('(') {
                return Err(self.unsupported("Bounded binary type"));
            }
            return Ok(DataType::Blob);
        }
        if self.eat_keyword("date") {
            return Ok(DataType::Date);
        }
        let temporal = if self.eat_keyword("time") {
            Some(DataType::Time)
        } else if self.eat_keyword("timestamp") {
            Some(DataType::Timestamp)
        } else {
            None
        };
        if let Some(data_type) = temporal {
            if self.symbol('(') || self.keyword("with") {
                return Err(self.unsupported("Temporal precision or time zone"));
            }
            if self.eat_keyword("without") {
                self.expect_keyword("time")?;
                self.expect_keyword("zone")?;
            }
            return Ok(data_type);
        }
        Err(self.error("supported SQL data type"))
    }

    fn constraint_start(&self) -> bool {
        ["constraint", "primary", "unique", "check", "foreign"]
            .iter()
            .any(|s| self.keyword(s))
    }

    fn constraint_name(&mut self) -> SqlResult<Option<String>> {
        if self.eat_keyword("constraint") {
            self.identifier().map(Some)
        } else {
            Ok(None)
        }
    }

    fn reference_action(&mut self) -> SqlResult<ReferentialAction> {
        if self.eat_keyword("cascade") {
            Ok(ReferentialAction::Cascade)
        } else if self.eat_keyword("restrict") {
            Ok(ReferentialAction::Restrict)
        } else if self.eat_keyword("no") {
            self.expect_keyword("action")?;
            Ok(ReferentialAction::NoAction)
        } else if self.eat_keyword("set") {
            if self.eat_keyword("null") {
                Ok(ReferentialAction::SetNull)
            } else {
                self.expect_keyword("default")?;
                Ok(ReferentialAction::SetDefault)
            }
        } else {
            Err(self.error(
                "CASCADE, RESTRICT, NO ACTION, SET NULL, or SET DEFAULT",
            ))
        }
    }

    fn reference(
        &mut self,
        name: Option<String>,
        columns: Vec<String>,
    ) -> SqlResult<TableConstraint> {
        let foreign_table = self.object_name()?;
        let referred_columns = self.optional_identifiers()?;
        if self.eat_keyword("match") && !self.eat_keyword("simple") {
            return Err(self.unsupported("Composite foreign-key match mode"));
        }
        let mut on_delete = ReferentialAction::NoAction;
        let mut on_update = ReferentialAction::NoAction;
        let mut delete_seen = false;
        let mut update_seen = false;
        while self.eat_keyword("on") {
            if self.eat_keyword("delete") {
                if delete_seen {
                    return Err(self.error("one ON DELETE action"));
                }
                delete_seen = true;
                on_delete = self.reference_action()?;
            } else {
                self.expect_keyword("update")?;
                if update_seen {
                    return Err(self.error("one ON UPDATE action"));
                }
                update_seen = true;
                on_update = self.reference_action()?;
            }
        }
        if !referred_columns.is_empty()
            && columns.len() != referred_columns.len()
        {
            return Err(SqlError::new(
                "42830",
                "Foreign key column counts must match",
            ));
        }
        Ok(TableConstraint::ForeignKey {
            name,
            columns,
            foreign_table,
            referred_columns,
            on_delete,
            on_update,
        })
    }

    fn table_constraint(&mut self) -> SqlResult<TableConstraint> {
        let name = self.constraint_name()?;
        if self.eat_keyword("primary") {
            self.expect_keyword("key")?;
            Ok(TableConstraint::PrimaryKey {
                name,
                columns: self.identifiers()?,
            })
        } else if self.eat_keyword("unique") {
            Ok(TableConstraint::Unique {
                name,
                columns: self.identifiers()?,
            })
        } else if self.eat_keyword("check") {
            self.expect_symbol('(')?;
            let expr = self.expr()?;
            self.expect_symbol(')')?;
            Ok(TableConstraint::Check { name, expr })
        } else if self.eat_keyword("foreign") {
            self.expect_keyword("key")?;
            let columns = self.identifiers()?;
            self.expect_keyword("references")?;
            self.reference(name, columns)
        } else {
            Err(self.error("PRIMARY KEY, UNIQUE, CHECK, or FOREIGN KEY"))
        }
    }

    fn column(&mut self) -> SqlResult<(Column, Vec<TableConstraint>)> {
        let name = self.identifier()?;
        let data_type = self.data_type()?;
        let mut nullable = true;
        let mut nullability = None;
        let mut default = None;
        let mut constraints = Vec::new();
        loop {
            let constraint_name = self.constraint_name()?;
            if self.eat_keyword("not") {
                self.expect_keyword("null")?;
                if nullability.is_some() {
                    return Err(self.error("one nullability declaration"));
                }
                nullability = Some(false);
                nullable = false;
                if constraint_name.is_some() {
                    return Err(self.unsupported("Named `NOT NULL` constraint"));
                }
            } else if self.eat_keyword("null") {
                if nullability.is_some() {
                    return Err(self.error("one nullability declaration"));
                }
                nullability = Some(true);
                nullable = true;
                if constraint_name.is_some() {
                    return Err(self.unsupported("Named NULL constraint"));
                }
            } else if self.eat_keyword("default") {
                if default.is_some() {
                    return Err(self.error("one DEFAULT expression"));
                }
                if constraint_name.is_some() {
                    return Err(self.unsupported("Named DEFAULT constraint"));
                }
                default = Some(self.expr()?);
            } else if self.eat_keyword("primary") {
                self.expect_keyword("key")?;
                nullable = false;
                constraints.push(TableConstraint::PrimaryKey {
                    name: constraint_name,
                    columns: vec![name.clone()],
                });
            } else if self.eat_keyword("unique") {
                constraints.push(TableConstraint::Unique {
                    name: constraint_name,
                    columns: vec![name.clone()],
                });
            } else if self.eat_keyword("check") {
                self.expect_symbol('(')?;
                let expr = self.expr()?;
                self.expect_symbol(')')?;
                constraints.push(TableConstraint::Check {
                    name: constraint_name,
                    expr,
                });
            } else if self.eat_keyword("references") {
                constraints
                    .push(self.reference(constraint_name, vec![name.clone()])?);
            } else if constraint_name.is_some() {
                return Err(self.error("column constraint"));
            } else {
                break;
            }
        }
        Ok((
            Column {
                name,
                data_type,
                nullable,
                default,
            },
            constraints,
        ))
    }
}

impl Parser {
    fn statement(&mut self) -> SqlResult<Statement> {
        if self.query_start() {
            return self.query().map(Statement::Query);
        }
        if self.eat_keyword("create") {
            return self.create();
        }
        if self.eat_keyword("insert") {
            return self.insert();
        }
        if self.eat_keyword("update") {
            return self.update();
        }
        if self.eat_keyword("delete") {
            return self.delete();
        }
        if self.eat_keyword("merge") {
            return self.merge();
        }
        if self.eat_keyword("copy") {
            let table = self.object_name()?;
            let columns = self.optional_identifiers()?;
            self.expect_keyword("from")?;
            let source = if self.eat_keyword("stdin") {
                None
            } else if let TokenKind::String(value) = self.token().kind.clone() {
                self.at += 1;
                Some(value)
            } else {
                return Err(self.error("COPY source string or STDIN"));
            };
            self.eat_keyword("with");
            let options = self.eat_symbol('(');
            let mut csv = false;
            let mut header = false;
            let mut delimiter = None;
            let mut null = None;
            let mut quote = Some('"');
            while self.keyword("format")
                || self.keyword("csv")
                || self.keyword("header")
                || self.keyword("delimiter")
                || self.keyword("null")
                || self.keyword("quote")
            {
                if self.eat_keyword("format") {
                    if self.eat_keyword("csv") {
                        csv = true;
                    } else {
                        self.expect_keyword("text")?;
                    }
                } else if self.eat_keyword("csv") {
                    csv = true;
                } else if self.eat_keyword("header") {
                    header = !self.eat_keyword("false");
                    if header {
                        self.eat_keyword("true");
                    }
                } else {
                    let kind = if self.eat_keyword("delimiter") {
                        0
                    } else if self.eat_keyword("null") {
                        1
                    } else {
                        self.expect_keyword("quote")?;
                        2
                    };
                    let TokenKind::String(value) = self.token().kind.clone()
                    else {
                        return Err(self.error("COPY option string"));
                    };
                    self.at += 1;
                    if kind == 1 {
                        null = Some(value);
                    } else {
                        let mut chars = value.chars();
                        let character = chars.next().ok_or_else(|| {
                            self.error("COPY option character")
                        })?;
                        if chars.next().is_some()
                            || matches!(character, '\r' | '\n')
                        {
                            return Err(self.error("COPY option character"));
                        }
                        if kind == 0 {
                            delimiter = Some(character);
                        } else {
                            quote = Some(character);
                        }
                    }
                }
                if options && !self.eat_symbol(',') {
                    break;
                }
            }
            if options {
                self.expect_symbol(')')?;
            }
            if !csv {
                quote = None;
            }
            return Ok(Statement::Copy {
                table,
                columns,
                source,
                delimiter: delimiter.unwrap_or(if csv { ',' } else { '\t' }),
                quote,
                header,
                null: null.unwrap_or_else(|| {
                    if csv { String::new() } else { "\\N".into() }
                }),
            });
        }
        if self.eat_keyword("truncate") {
            self.eat_keyword("table");
            let mut names = vec![self.object_name()?];
            while self.eat_symbol(',') {
                names.push(self.object_name()?);
            }
            return Ok(Statement::Truncate {
                names,
                behavior: self.drop_behavior(),
            });
        }
        if self.eat_keyword("prepare") {
            let name = self.identifier()?;
            let mut types = Vec::new();
            if self.eat_symbol('(') {
                types.push(self.data_type()?);
                while self.eat_symbol(',') {
                    types.push(self.data_type()?);
                }
                self.expect_symbol(')')?;
            }
            self.expect_keyword("as")?;
            self.enter()?;
            let statement = self.statement();
            self.depth -= 1;
            return Ok(Statement::Prepare {
                name,
                types,
                statement: Box::new(statement?),
            });
        }
        if self.eat_keyword("execute") {
            let name = self.identifier()?;
            let mut arguments = Vec::new();
            if self.eat_symbol('(') && !self.eat_symbol(')') {
                arguments.push(self.expr()?);
                while self.eat_symbol(',') {
                    arguments.push(self.expr()?);
                }
                self.expect_symbol(')')?;
            }
            return Ok(Statement::Execute { name, arguments });
        }
        if self.eat_keyword("deallocate") {
            self.eat_keyword("prepare");
            return Ok(Statement::Deallocate(if self.eat_keyword("all") {
                None
            } else {
                Some(self.identifier()?)
            }));
        }
        if self.eat_keyword("explain") {
            let analyze =
                self.eat_keyword("analyze") || self.eat_keyword("analyse");
            return Ok(Statement::Explain {
                query: self.query()?,
                analyze,
            });
        }
        if self.eat_keyword("alter") {
            self.expect_keyword("table")?;
            let name = self.object_name()?;
            let mut actions = vec![self.alter_action()?];
            while self.eat_symbol(',') {
                actions.push(self.alter_action()?);
            }
            return Ok(Statement::AlterTable { name, actions });
        }
        if self.eat_keyword("drop") {
            if self.eat_keyword("index") {
                let if_exists = self.if_exists()?;
                let mut names = vec![self.object_name()?];
                while self.eat_symbol(',') {
                    names.push(self.object_name()?);
                }
                return Ok(Statement::DropIndex { names, if_exists });
            }
            let object = if self.eat_keyword("table") {
                DropObject::Table
            } else {
                self.expect_keyword("view")?;
                DropObject::View
            };
            let if_exists = self.if_exists()?;
            let mut names = vec![self.object_name()?];
            while self.eat_symbol(',') {
                names.push(self.object_name()?);
            }
            let behavior = self.drop_behavior();
            return Ok(Statement::Drop {
                object,
                names,
                if_exists,
                behavior,
            });
        }
        if self.eat_keyword("begin") {
            if !self.eat_keyword("work") {
                self.eat_keyword("transaction");
            }
            return self.begin();
        }
        if self.eat_keyword("start") {
            self.expect_keyword("transaction")?;
            return self.begin();
        }
        if self.eat_keyword("commit") {
            if !self.eat_keyword("work") {
                self.eat_keyword("transaction");
            }
            self.transaction_end()?;
            return Ok(Statement::Commit);
        }
        if self.eat_keyword("rollback") {
            if !self.eat_keyword("work") {
                self.eat_keyword("transaction");
            }
            if self.eat_keyword("to") {
                self.eat_keyword("savepoint");
                return self.identifier().map(Statement::RollbackTo);
            }
            self.transaction_end()?;
            return Ok(Statement::Rollback);
        }
        if self.eat_keyword("savepoint") {
            return self.identifier().map(Statement::Savepoint);
        }
        if self.eat_keyword("release") {
            self.eat_keyword("savepoint");
            return self.identifier().map(Statement::ReleaseSavepoint);
        }
        Err(self.error("SELECT, VALUES, WITH, CREATE, INSERT, UPDATE, DELETE, ALTER, DROP, or transaction statement"))
    }

    fn begin(&mut self) -> SqlResult<Statement> {
        if self.keyword("isolation") {
            return Err(
                self.unsupported("Explicit transaction isolation level")
            );
        }
        let read_only = if self.eat_keyword("read") {
            if self.eat_keyword("only") {
                Some(true)
            } else {
                self.expect_keyword("write")?;
                Some(false)
            }
        } else {
            None
        };
        Ok(Statement::Begin { read_only })
    }

    fn transaction_end(&mut self) -> SqlResult<()> {
        if self.eat_keyword("and") {
            if self.eat_keyword("no") {
                self.expect_keyword("chain")?;
            } else {
                return Err(self.unsupported("Transaction chaining"));
            }
        }
        Ok(())
    }

    fn if_exists(&mut self) -> SqlResult<bool> {
        if self.eat_keyword("if") {
            self.expect_keyword("exists")?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn drop_behavior(&mut self) -> DropBehavior {
        if self.eat_keyword("cascade") {
            DropBehavior::Cascade
        } else {
            self.eat_keyword("restrict");
            DropBehavior::Restrict
        }
    }

    fn create(&mut self) -> SqlResult<Statement> {
        let or_replace = if self.eat_keyword("or") {
            self.expect_keyword("replace")?;
            true
        } else {
            false
        };
        let unique = self.eat_keyword("unique");
        if self.eat_keyword("index") {
            let if_not_exists = if self.eat_keyword("if") {
                self.expect_keyword("not")?;
                self.expect_keyword("exists")?;
                true
            } else {
                false
            };
            let name = self.object_name()?;
            self.expect_keyword("on")?;
            let table = self.object_name()?;
            if self.eat_keyword("using") {
                self.expect_keyword("btree")?;
            }
            let columns = self.identifiers()?;
            return Ok(Statement::CreateIndex {
                name,
                table,
                columns,
                unique,
                if_not_exists,
            });
        }
        if unique {
            return Err(self.error("INDEX"));
        }
        if self.eat_keyword("table") {
            if or_replace {
                return Err(self.unsupported("CREATE OR REPLACE TABLE"));
            }
            let if_not_exists = if self.eat_keyword("if") {
                self.expect_keyword("not")?;
                self.expect_keyword("exists")?;
                true
            } else {
                false
            };
            let name = self.object_name()?;
            if self.eat_keyword("as") {
                let query = self.query()?;
                let with_data = self.with_data()?;
                return Ok(Statement::CreateTableAs {
                    name,
                    if_not_exists,
                    columns: Vec::new(),
                    query,
                    with_data,
                });
            }
            let before_columns = self.at;
            if let Ok(columns) = self.identifiers()
                && self.eat_keyword("as")
            {
                let query = self.query()?;
                let with_data = self.with_data()?;
                return Ok(Statement::CreateTableAs {
                    name,
                    if_not_exists,
                    columns,
                    query,
                    with_data,
                });
            }
            self.at = before_columns;
            self.expect_symbol('(')?;
            let mut columns = Vec::new();
            let mut constraints = Vec::new();
            loop {
                if self.constraint_start() {
                    constraints.push(self.table_constraint()?);
                } else {
                    let (column, mut inline) = self.column()?;
                    columns.push(column);
                    constraints.append(&mut inline);
                }
                if !self.eat_symbol(',') {
                    break;
                }
            }
            self.expect_symbol(')')?;
            if columns.is_empty() {
                return Err(self.error("at least one table column"));
            }
            return Ok(Statement::CreateTable {
                name,
                if_not_exists,
                columns,
                constraints,
            });
        }
        if self.eat_keyword("view") {
            let name = self.object_name()?;
            let columns = self.optional_identifiers()?;
            self.expect_keyword("as")?;
            let query = self.query()?;
            return Ok(Statement::CreateView {
                name,
                or_replace,
                columns,
                query,
            });
        }
        Err(self.error("TABLE or VIEW"))
    }

    fn with_data(&mut self) -> SqlResult<bool> {
        if self.eat_keyword("with") {
            let with_data = !self.eat_keyword("no");
            self.expect_keyword("data")?;
            Ok(with_data)
        } else {
            Ok(true)
        }
    }

    fn returning(&mut self) -> SqlResult<Vec<SelectItem>> {
        if self.eat_keyword("returning") {
            self.select_items()
        } else {
            Ok(Vec::new())
        }
    }

    fn insert(&mut self) -> SqlResult<Statement> {
        self.expect_keyword("into")?;
        let table = self.object_name()?;
        let columns = if self.symbol('(') && !self.query_start() {
            self.identifiers()?
        } else {
            Vec::new()
        };
        let source = if self.eat_keyword("default") {
            self.expect_keyword("values")?;
            InsertSource::DefaultValues
        } else {
            InsertSource::Query(Box::new(self.query()?))
        };
        let conflict = if self.eat_keyword("on") {
            self.expect_keyword("conflict")?;
            let columns = self.optional_identifiers()?;
            let constraint = if self.eat_keyword("on") {
                self.expect_keyword("constraint")?;
                Some(self.identifier()?)
            } else {
                None
            };
            self.expect_keyword("do")?;
            let action = if self.eat_keyword("nothing") {
                ConflictAction::Nothing
            } else {
                self.expect_keyword("update")?;
                self.expect_keyword("set")?;
                let mut assignments = Vec::new();
                loop {
                    let column = self.identifier()?;
                    self.expect_operator("=")?;
                    assignments.push(Assignment {
                        column,
                        value: self.expr()?,
                    });
                    if !self.eat_symbol(',') {
                        break;
                    }
                }
                let selection = if self.eat_keyword("where") {
                    Some(self.expr()?)
                } else {
                    None
                };
                ConflictAction::Update {
                    assignments,
                    selection,
                }
            };
            Some(Conflict {
                columns,
                constraint,
                action,
            })
        } else {
            None
        };
        let returning = self.returning()?;
        Ok(Statement::Insert {
            table,
            columns,
            source,
            conflict,
            returning,
        })
    }

    fn update(&mut self) -> SqlResult<Statement> {
        let table = self.object_name()?;
        let alias = self.optional_alias()?;
        self.expect_keyword("set")?;
        let mut assignments = Vec::new();
        loop {
            let column = self.identifier()?;
            self.expect_operator("=")?;
            let value = self.expr()?;
            assignments.push(Assignment { column, value });
            if !self.eat_symbol(',') {
                break;
            }
        }
        let mut from = Vec::new();
        if self.eat_keyword("from") {
            from.push(self.table_with_joins()?);
            while self.eat_symbol(',') {
                from.push(self.table_with_joins()?);
            }
        }
        let selection = if self.eat_keyword("where") {
            Some(self.expr()?)
        } else {
            None
        };
        let returning = self.returning()?;
        Ok(Statement::Update {
            table,
            alias,
            assignments,
            from,
            selection,
            returning,
        })
    }

    fn delete(&mut self) -> SqlResult<Statement> {
        self.expect_keyword("from")?;
        let table = self.object_name()?;
        let alias = self.optional_alias()?;
        let mut using = Vec::new();
        if self.eat_keyword("using") {
            using.push(self.table_with_joins()?);
            while self.eat_symbol(',') {
                using.push(self.table_with_joins()?);
            }
        }
        let selection = if self.eat_keyword("where") {
            Some(self.expr()?)
        } else {
            None
        };
        let returning = self.returning()?;
        Ok(Statement::Delete {
            table,
            alias,
            using,
            selection,
            returning,
        })
    }

    fn merge(&mut self) -> SqlResult<Statement> {
        self.expect_keyword("into")?;
        let table = self.object_name()?;
        let alias = self.optional_alias()?;
        self.expect_keyword("using")?;
        let source = self.table_factor()?;
        self.expect_keyword("on")?;
        let on = self.expr()?;
        let mut clauses = Vec::new();
        while self.eat_keyword("when") {
            let kind = if self.eat_keyword("not") {
                self.expect_keyword("matched")?;
                if self.eat_keyword("by") {
                    if self.eat_keyword("source") {
                        MergeMatch::Source
                    } else {
                        self.expect_keyword("target")?;
                        MergeMatch::Target
                    }
                } else {
                    MergeMatch::Target
                }
            } else {
                self.expect_keyword("matched")?;
                MergeMatch::Matched
            };
            let condition = if self.eat_keyword("and") {
                Some(self.expr()?)
            } else {
                None
            };
            self.expect_keyword("then")?;
            let action = if self.eat_keyword("do") {
                self.expect_keyword("nothing")?;
                MergeAction::Nothing
            } else if self.eat_keyword("delete") {
                MergeAction::Delete
            } else if self.eat_keyword("update") {
                self.expect_keyword("set")?;
                let mut assignments = Vec::new();
                loop {
                    let column = self.identifier()?;
                    self.expect_operator("=")?;
                    assignments.push(Assignment {
                        column,
                        value: self.expr()?,
                    });
                    if !self.eat_symbol(',') {
                        break;
                    }
                }
                MergeAction::Update(assignments)
            } else {
                self.expect_keyword("insert")?;
                let columns = self.optional_identifiers()?;
                let values = if self.eat_keyword("default") {
                    self.expect_keyword("values")?;
                    Vec::new()
                } else {
                    self.expect_keyword("values")?;
                    self.expect_symbol('(')?;
                    let mut values = vec![self.expr()?];
                    while self.eat_symbol(',') {
                        values.push(self.expr()?);
                    }
                    self.expect_symbol(')')?;
                    values
                };
                MergeAction::Insert { columns, values }
            };
            if matches!(action, MergeAction::Insert { .. })
                && kind != MergeMatch::Target
                || matches!(
                    action,
                    MergeAction::Update(_) | MergeAction::Delete
                ) && kind == MergeMatch::Target
            {
                return Err(
                    self.error("action appropriate to the MERGE match kind")
                );
            }
            if clauses.iter().any(|clause: &MergeClause| {
                clause.kind == kind && clause.condition.is_none()
            }) {
                return Err(self.error("reachable MERGE WHEN clause"));
            }
            clauses.push(MergeClause {
                kind,
                condition,
                action,
            });
        }
        if clauses.is_empty() {
            return Err(self.error("MERGE WHEN clause"));
        }
        Ok(Statement::Merge {
            table,
            alias,
            source,
            on,
            clauses,
        })
    }

    fn alter_action(&mut self) -> SqlResult<AlterTableAction> {
        if self.eat_keyword("add") {
            if self.constraint_start() {
                return self
                    .table_constraint()
                    .map(AlterTableAction::AddConstraint);
            }
            self.eat_keyword("column");
            let (column, constraints) = self.column()?;
            return Ok(AlterTableAction::AddColumn {
                column,
                constraints,
            });
        }
        if self.eat_keyword("drop") {
            if self.eat_keyword("constraint") {
                let if_exists = self.if_exists()?;
                let name = self.identifier()?;
                return Ok(AlterTableAction::DropConstraint {
                    name,
                    if_exists,
                    behavior: self.drop_behavior(),
                });
            }
            self.eat_keyword("column");
            let if_exists = self.if_exists()?;
            let name = self.identifier()?;
            return Ok(AlterTableAction::DropColumn {
                name,
                if_exists,
                behavior: self.drop_behavior(),
            });
        }
        if self.eat_keyword("rename") {
            if self.eat_keyword("to") {
                return Ok(AlterTableAction::RenameTable {
                    name: self.object_name()?,
                });
            }
            self.eat_keyword("column");
            let old = self.identifier()?;
            self.expect_keyword("to")?;
            let new = self.identifier()?;
            return Ok(AlterTableAction::RenameColumn { old, new });
        }
        if self.eat_keyword("alter") {
            self.eat_keyword("column");
            let column = self.identifier()?;
            let action = if self.eat_keyword("set") {
                if self.eat_keyword("default") {
                    AlterColumnAction::SetDefault(self.expr()?)
                } else if self.eat_keyword("not") {
                    self.expect_keyword("null")?;
                    AlterColumnAction::SetNotNull
                } else {
                    self.expect_keyword("data")?;
                    self.expect_keyword("type")?;
                    AlterColumnAction::SetDataType(self.data_type()?)
                }
            } else if self.eat_keyword("drop") {
                if self.eat_keyword("default") {
                    AlterColumnAction::DropDefault
                } else {
                    self.expect_keyword("not")?;
                    self.expect_keyword("null")?;
                    AlterColumnAction::DropNotNull
                }
            } else if self.eat_keyword("type") {
                AlterColumnAction::SetDataType(self.data_type()?)
            } else {
                return Err(self.error("`SET DEFAULT`, `DROP DEFAULT`, `SET NOT NULL`, `DROP NOT NULL`, or `SET DATA TYPE`"));
            };
            return Ok(AlterTableAction::AlterColumn { column, action });
        }
        Err(self.error("ADD, DROP, RENAME, or ALTER"))
    }
}

pub fn parse(sql: &str) -> SqlResult<Vec<Statement>> {
    if sql.len() > MAX_SQL_BYTES {
        return Err(SqlError::new(
            "54000",
            format!("SQL input exceeds {} bytes", MAX_SQL_BYTES),
        ));
    }
    let tokens = Lexer { input: sql, at: 0 }.tokens()?;
    let mut parser = Parser {
        tokens,
        at: 0,
        parameter: 0,
        depth: 0,
        complexity: 0,
    };
    let mut statements = Vec::new();
    while parser.token().kind != TokenKind::End {
        if parser.eat_symbol(';') {
            continue;
        }
        if statements.len() >= MAX_SQL_STATEMENTS {
            return Err(SqlError::new(
                "54000",
                format!("SQL statement count exceeds {}", MAX_SQL_STATEMENTS),
            ));
        }
        parser.complexity = 0;
        statements.push(parser.statement()?);
        if parser.token().kind != TokenKind::End && !parser.eat_symbol(';') {
            return Err(parser.error("semicolon or end of SQL"));
        }
    }
    Ok(statements)
}

fn quoted_identifier(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn quoted_string(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

fn rendered_name(name: &str) -> String {
    match crate::model::name_parts(name) {
        Ok(parts) => parts
            .iter()
            .map(|part| quoted_identifier(part))
            .collect::<Vec<_>>()
            .join("."),
        Err(_) => quoted_identifier(name),
    }
}

pub fn render_data_type(data_type: &DataType) -> String {
    match data_type {
        DataType::Boolean => "BOOLEAN".to_string(),
        DataType::Integer => "BIGINT".to_string(),
        DataType::Real => "DOUBLE PRECISION".to_string(),
        DataType::Decimal { precision, scale } => match precision {
            Some(p) => format!("DECIMAL({},{})", p, scale),
            None if *scale == 0 => "DECIMAL".to_string(),
            None => format!("DECIMAL(38,{})", scale),
        },
        DataType::Text => "TEXT".to_string(),
        DataType::Char(n) => {
            n.map_or_else(|| "CHAR".to_string(), |n| format!("CHAR({})", n))
        }
        DataType::VarChar(n) => n.map_or_else(
            || "VARCHAR".to_string(),
            |n| format!("VARCHAR({})", n),
        ),
        DataType::Blob => "BLOB".to_string(),
        DataType::Date => "DATE".to_string(),
        DataType::Time => "TIME".to_string(),
        DataType::Timestamp => "TIMESTAMP".to_string(),
    }
}

pub fn render_expr(expr: &Expr) -> String {
    match expr {
        Expr::Identifier(parts) => parts
            .iter()
            .map(|s| quoted_identifier(s))
            .collect::<Vec<_>>()
            .join("."),
        Expr::Number(n) => n.clone(),
        Expr::String(s) => quoted_string(s),
        Expr::Bool(true) => "TRUE".to_string(),
        Expr::Bool(false) => "FALSE".to_string(),
        Expr::Null => "NULL".to_string(),
        Expr::Bytes(bytes) => {
            let digits = bytes
                .iter()
                .map(|b| format!("{:02X}", b))
                .collect::<String>();
            format!("X'{}'", digits)
        }
        Expr::Parameter(n) => format!("${}", n),
        Expr::Wildcard => "*".to_string(),
        Expr::QualifiedWildcard(parts) => format!(
            "{}.*",
            parts
                .iter()
                .map(|s| quoted_identifier(s))
                .collect::<Vec<_>>()
                .join(".")
        ),
        Expr::Default => "DEFAULT".to_string(),
        Expr::Unary { op, expr } => format!(
            "({}{})",
            match op {
                UnaryOp::Plus => "+",
                UnaryOp::Minus => "-",
                UnaryOp::Not => "NOT ",
                UnaryOp::BitNot => "~",
            },
            render_expr(expr)
        ),
        Expr::Binary { left, op, right } => format!(
            "({} {} {})",
            render_expr(left),
            match op {
                BinaryOp::Add => "+",
                BinaryOp::Subtract => "-",
                BinaryOp::Multiply => "*",
                BinaryOp::Divide => "/",
                BinaryOp::Modulo => "%",
                BinaryOp::Concat => "||",
                BinaryOp::Eq => "=",
                BinaryOp::NotEq => "<>",
                BinaryOp::Lt => "<",
                BinaryOp::LtEq => "<=",
                BinaryOp::Gt => ">",
                BinaryOp::GtEq => ">=",
                BinaryOp::And => "AND",
                BinaryOp::Or => "OR",
                BinaryOp::BitAnd => "&",
                BinaryOp::BitOr => "|",
                BinaryOp::BitXor => "^",
                BinaryOp::ShiftLeft => "<<",
                BinaryOp::ShiftRight => ">>",
            },
            render_expr(right)
        ),
        Expr::IsNull { expr, negated } => format!(
            "({} IS {}NULL)",
            render_expr(expr),
            if *negated { "NOT " } else { "" }
        ),
        Expr::IsTruth {
            expr,
            truth,
            negated,
        } => format!(
            "({} IS {}{})",
            render_expr(expr),
            if *negated { "NOT " } else { "" },
            match truth {
                Some(true) => "TRUE",
                Some(false) => "FALSE",
                None => "UNKNOWN",
            }
        ),
        Expr::IsDistinct {
            left,
            right,
            negated,
        } => format!(
            "({} IS {}DISTINCT FROM {})",
            render_expr(left),
            if *negated { "NOT " } else { "" },
            render_expr(right)
        ),
        Expr::Between {
            expr,
            low,
            high,
            negated,
        } => format!(
            "({} {}BETWEEN {} AND {})",
            render_expr(expr),
            if *negated { "NOT " } else { "" },
            render_expr(low),
            render_expr(high)
        ),
        Expr::InList {
            expr,
            list,
            negated,
        } => format!(
            "({} {}IN ({}))",
            render_expr(expr),
            if *negated { "NOT " } else { "" },
            rendered_exprs(list)
        ),
        Expr::InSubquery {
            expr,
            query,
            negated,
        } => format!(
            "({} {}IN ({}))",
            render_expr(expr),
            if *negated { "NOT " } else { "" },
            render_query(query)
        ),
        Expr::Like {
            expr,
            pattern,
            escape,
            negated,
            case_insensitive,
        } => {
            let suffix = escape.as_ref().map_or_else(String::new, |e| {
                format!(" ESCAPE {}", render_expr(e))
            });
            format!(
                "({} {}{} {}{})",
                render_expr(expr),
                if *negated { "NOT " } else { "" },
                if *case_insensitive { "ILIKE" } else { "LIKE" },
                render_expr(pattern),
                suffix
            )
        }
        Expr::Case {
            operand,
            conditions,
            results,
            else_result,
        } => {
            let mut sql = "CASE".to_string();
            if let Some(e) = operand {
                sql.push(' ');
                sql.push_str(&render_expr(e));
            }
            for (condition, result) in conditions.iter().zip(results) {
                sql.push_str(&format!(
                    " WHEN {} THEN {}",
                    render_expr(condition),
                    render_expr(result)
                ));
            }
            if let Some(e) = else_result {
                sql.push_str(&format!(" ELSE {}", render_expr(e)));
            }
            sql.push_str(" END");
            sql
        }
        Expr::Cast { expr, data_type } => format!(
            "CAST({} AS {})",
            render_expr(expr),
            render_data_type(data_type)
        ),
        Expr::Window {
            function,
            specification,
        } => {
            let mut parts = Vec::new();
            if !specification.partition_by.is_empty() {
                parts.push(format!(
                    "PARTITION BY {}",
                    rendered_exprs(&specification.partition_by)
                ));
            }
            if !specification.order_by.is_empty() {
                parts.push(format!(
                    "ORDER BY {}",
                    specification
                        .order_by
                        .iter()
                        .map(|item| format!(
                            "{} {}{}",
                            render_expr(&item.expr),
                            if item.ascending { "ASC" } else { "DESC" },
                            match item.nulls_first {
                                Some(true) => " NULLS FIRST",
                                Some(false) => " NULLS LAST",
                                None => "",
                            }
                        ))
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            if let Some(frame) = &specification.frame {
                let bound = |bound: &FrameBound| match bound {
                    FrameBound::UnboundedPreceding => {
                        "UNBOUNDED PRECEDING".into()
                    }
                    FrameBound::UnboundedFollowing => {
                        "UNBOUNDED FOLLOWING".into()
                    }
                    FrameBound::CurrentRow => "CURRENT ROW".into(),
                    FrameBound::Preceding(count) => {
                        format!("{count} PRECEDING")
                    }
                    FrameBound::Following(count) => {
                        format!("{count} FOLLOWING")
                    }
                };
                parts.push(format!(
                    "{} BETWEEN {} AND {}",
                    if frame.rows { "ROWS" } else { "RANGE" },
                    bound(&frame.start),
                    bound(&frame.end)
                ));
            }
            format!("{} OVER ({})", render_expr(function), parts.join(" "))
        }
        Expr::Function {
            name,
            args,
            distinct,
            filter,
        } => {
            let mut sql = if !*distinct
                && filter.is_none()
                && args.is_empty()
                && [
                    "current_date",
                    "current_time",
                    "current_timestamp",
                    "current_user",
                    "session_user",
                    "user",
                ]
                .contains(&name.as_str())
            {
                name.to_ascii_uppercase()
            } else if Special::of(name) == Some(Special::Extract)
                && !*distinct
                && args.len() == 2
                && matches!(&args[0], Expr::String(_))
            {
                let Expr::String(field) = &args[0] else {
                    unreachable!()
                };
                format!(
                    "EXTRACT({} FROM {})",
                    quoted_identifier(field),
                    render_expr(&args[1])
                )
            } else if Special::of(name) == Some(Special::Position)
                && !*distinct
                && args.len() == 2
            {
                format!(
                    "POSITION({} IN {})",
                    render_expr(&args[0]),
                    render_expr(&args[1])
                )
            } else if Special::of(name) == Some(Special::Substring)
                && !*distinct
                && (args.len() == 2 || args.len() == 3)
            {
                let tail = if args.len() == 3 {
                    format!(" FOR {}", render_expr(&args[2]))
                } else {
                    String::new()
                };
                format!(
                    "SUBSTRING({} FROM {}{})",
                    render_expr(&args[0]),
                    render_expr(&args[1]),
                    tail
                )
            } else {
                format!(
                    "{}({}{})",
                    rendered_name(name),
                    if *distinct { "DISTINCT " } else { "" },
                    rendered_exprs(args)
                )
            };
            if let Some(expr) = filter {
                sql.push_str(&format!(" FILTER (WHERE {})", render_expr(expr)));
            }
            sql
        }
        Expr::Exists { query, negated } => format!(
            "{}EXISTS ({})",
            if *negated { "NOT " } else { "" },
            render_query(query)
        ),
        Expr::Subquery(query) => format!("({})", render_query(query)),
        Expr::Tuple(values) => format!("({})", rendered_exprs(values)),
    }
}

fn rendered_exprs(exprs: &[Expr]) -> String {
    exprs.iter().map(render_expr).collect::<Vec<_>>().join(", ")
}

fn rendered_identifiers(names: &[String]) -> String {
    names
        .iter()
        .map(|s| quoted_identifier(s))
        .collect::<Vec<_>>()
        .join(", ")
}

fn rendered_alias(alias: &Option<TableAlias>) -> String {
    alias.as_ref().map_or_else(String::new, |alias| {
        let columns = if alias.columns.is_empty() {
            String::new()
        } else {
            format!(" ({})", rendered_identifiers(&alias.columns))
        };
        format!(" AS {}{}", quoted_identifier(&alias.name), columns)
    })
}

fn rendered_factor(factor: &TableFactor) -> String {
    match factor {
        TableFactor::Table { name, alias } => {
            format!("{}{}", rendered_name(name), rendered_alias(alias))
        }
        TableFactor::Derived { subquery, alias } => {
            format!("({}){}", render_query(subquery), rendered_alias(alias))
        }
        TableFactor::NestedJoin { table, alias } => {
            format!("({}){}", rendered_table(table), rendered_alias(alias))
        }
    }
}

fn rendered_table(table: &TableWithJoins) -> String {
    let mut sql = rendered_factor(&table.relation);
    for join in &table.joins {
        sql.push_str(if matches!(join.constraint, JoinConstraint::Natural) {
            " NATURAL "
        } else {
            " "
        });
        sql.push_str(match join.kind {
            JoinKind::Inner => "INNER JOIN ",
            JoinKind::Left => "LEFT JOIN ",
            JoinKind::Right => "RIGHT JOIN ",
            JoinKind::Full => "FULL JOIN ",
            JoinKind::Cross => "CROSS JOIN ",
        });
        sql.push_str(&rendered_factor(&join.relation));
        match &join.constraint {
            JoinConstraint::On(expr) => {
                sql.push_str(&format!(" ON {}", render_expr(expr)))
            }
            JoinConstraint::Using(columns) => sql.push_str(&format!(
                " USING ({})",
                rendered_identifiers(columns)
            )),
            JoinConstraint::None | JoinConstraint::Natural => {}
        }
    }
    sql
}

fn rendered_item(item: &SelectItem) -> String {
    let expr = render_expr(&item.expr);
    item.alias.as_ref().map_or_else(
        || expr.clone(),
        |alias| format!("{} AS {}", expr, quoted_identifier(alias)),
    )
}

fn rendered_set(body: &SetExpr) -> String {
    match body {
        SetExpr::Select(select) => {
            let mut sql = format!(
                "SELECT {}{}",
                if select.distinct { "DISTINCT " } else { "" },
                select
                    .projection
                    .iter()
                    .map(rendered_item)
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            if !select.from.is_empty() {
                sql.push_str(&format!(
                    " FROM {}",
                    select
                        .from
                        .iter()
                        .map(rendered_table)
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            if let Some(expr) = &select.selection {
                sql.push_str(&format!(" WHERE {}", render_expr(expr)));
            }
            if !select.group_by.is_empty() {
                sql.push_str(&format!(
                    " GROUP BY {}",
                    rendered_exprs(&select.group_by)
                ));
            }
            if let Some(expr) = &select.having {
                sql.push_str(&format!(" HAVING {}", render_expr(expr)));
            }
            sql
        }
        SetExpr::Values(rows) => format!(
            "VALUES {}",
            rows.iter()
                .map(|row| format!("({})", rendered_exprs(row)))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        SetExpr::Query(query) => format!("({})", render_query(query)),
        SetExpr::SetOperation {
            left,
            op,
            all,
            right,
        } => format!(
            "({}) {}{} ({})",
            rendered_set(left),
            match op {
                SetOperator::Union => "UNION",
                SetOperator::Intersect => "INTERSECT",
                SetOperator::Except => "EXCEPT",
            },
            if *all { " ALL" } else { "" },
            rendered_set(right)
        ),
    }
}

pub fn render_query(query: &Query) -> String {
    let mut sql = String::new();
    if !query.with.is_empty() {
        sql.push_str(if query.recursive {
            "WITH RECURSIVE "
        } else {
            "WITH "
        });
        sql.push_str(
            &query
                .with
                .iter()
                .map(|cte| {
                    let columns = if cte.columns.is_empty() {
                        String::new()
                    } else {
                        format!(" ({})", rendered_identifiers(&cte.columns))
                    };
                    format!(
                        "{}{} AS ({})",
                        quoted_identifier(&cte.name),
                        columns,
                        render_query(&cte.query)
                    )
                })
                .collect::<Vec<_>>()
                .join(", "),
        );
        sql.push(' ');
    }
    sql.push_str(&rendered_set(&query.body));
    if !query.order_by.is_empty() {
        sql.push_str(" ORDER BY ");
        sql.push_str(
            &query
                .order_by
                .iter()
                .map(|order| {
                    format!(
                        "{} {}{}",
                        render_expr(&order.expr),
                        if order.ascending { "ASC" } else { "DESC" },
                        match order.nulls_first {
                            Some(true) => " NULLS FIRST",
                            Some(false) => " NULLS LAST",
                            None => "",
                        }
                    )
                })
                .collect::<Vec<_>>()
                .join(", "),
        );
    }
    if let Some(limit) = &query.limit {
        sql.push_str(&format!(" LIMIT {}", render_expr(limit)));
    }
    if let Some(offset) = &query.offset {
        sql.push_str(&format!(" OFFSET {}", render_expr(offset)));
    }
    sql
}

fn reserved(word: &str) -> bool {
    matches!(
        word,
        "select"
            | "from"
            | "where"
            | "group"
            | "by"
            | "having"
            | "order"
            | "limit"
            | "offset"
            | "fetch"
            | "first"
            | "next"
            | "row"
            | "rows"
            | "only"
            | "with"
            | "recursive"
            | "as"
            | "union"
            | "intersect"
            | "except"
            | "all"
            | "distinct"
            | "join"
            | "inner"
            | "left"
            | "right"
            | "full"
            | "outer"
            | "cross"
            | "natural"
            | "on"
            | "using"
            | "lateral"
            | "and"
            | "or"
            | "not"
            | "is"
            | "null"
            | "true"
            | "false"
            | "unknown"
            | "in"
            | "between"
            | "like"
            | "ilike"
            | "escape"
            | "case"
            | "when"
            | "then"
            | "else"
            | "end"
            | "cast"
            | "exists"
            | "asc"
            | "desc"
            | "nulls"
            | "last"
            | "filter"
            | "over"
            | "within"
            | "window"
            | "qualify"
            | "for"
            | "values"
            | "insert"
            | "into"
            | "update"
            | "set"
            | "delete"
            | "returning"
            | "create"
            | "table"
            | "view"
            | "alter"
            | "drop"
            | "add"
            | "column"
            | "constraint"
            | "primary"
            | "key"
            | "unique"
            | "check"
            | "references"
            | "foreign"
            | "default"
            | "generated"
            | "identity"
            | "collate"
            | "deferrable"
            | "initially"
            | "match"
            | "cascade"
            | "restrict"
            | "no"
            | "action"
            | "begin"
            | "start"
            | "transaction"
            | "commit"
            | "rollback"
            | "savepoint"
            | "release"
            | "to"
            | "rename"
            | "if"
            | "replace"
            | "temporary"
            | "temp"
            | "without"
            | "zone"
            | "read"
            | "write"
            | "isolation"
            | "level"
            | "work"
            | "chain"
            | "authorization"
            | "conflict"
            | "do"
            | "nothing"
            | "index"
            | "truncate"
            | "prepare"
            | "execute"
            | "deallocate"
            | "explain"
            | "analyze"
            | "analyse"
            | "data"
            | "merge"
            | "matched"
            | "copy"
            | "partition"
            | "range"
            | "unbounded"
            | "preceding"
            | "following"
            | "current"
    )
}
