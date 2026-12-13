//! Authenticated SQL requests and durable guest sessions.

use alloc::{
    collections::BTreeMap,
    format,
    string::{String, ToString},
    vec::Vec,
};

use futures::StreamExt;
use serde::{Deserialize, Serialize};
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    export,
    fd::AsRawFd,
    fs::{File, FileOptions},
    path::PathBuf,
    primitive::U64Primitive,
    result::Result,
};
use wasm_direct_fs::{Filesystem, missing};
use wasm_direct_http::{HttpHandle, HttpResponse, LazyHttpHandle, offload};

#[cfg(feature = "distributed")]
use crate::execution::{self, Settings, WorkerResponse};
use crate::{
    Catalog, Engine, SqlError, SqlResult, StatementResult, Value,
    consts::service::{CHUNK, REQUEST_BYTES, ROOT, SESSIONS},
    model::Context,
    syntax,
};

#[derive(Deserialize)]
pub struct Request {
    pub database: String,
    #[serde(default = "default_session")]
    pub session: String,
    #[serde(default)]
    pub sql: String,
    #[serde(default)]
    pub parameters: Vec<Value>,
    #[serde(default)]
    pub data: Option<String>,
    #[serde(default)]
    pub timings: bool,
    #[serde(default)]
    pub close_session: bool,
}

fn default_session() -> String {
    "default".into()
}

#[derive(Serialize)]
pub struct Response {
    pub results: Vec<StatementResult>,
    pub error: Option<SqlError>,
    pub generation: u64,
    pub transaction: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub execution_ns: Vec<u64>,
}

impl Response {
    fn failed(error: SqlError) -> Self {
        Self {
            results: Vec::new(),
            error: Some(error),
            generation: 0,
            transaction: false,
            execution_ns: Vec::new(),
        }
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct Database {
    generation: u64,
    catalog: Catalog,
    sessions: BTreeMap<String, Session>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Session {
    base_generation: u64,
    engine: Engine,
}

static DATABASES: spin::Mutex<BTreeMap<String, (String, Database)>> =
    spin::Mutex::new(BTreeMap::new());

fn cache(fs: Filesystem, name: &str, object: &str, database: &Database) {
    let mut databases = DATABASES.lock();
    if databases.len() >= 16 {
        databases.pop_first();
    }
    databases.insert(
        format!("{}:{name}", fs.root()),
        (object.into(), database.clone()),
    );
}

fn segment(input: &str) -> String {
    use crate::consts::HEX;

    let mut out = String::with_capacity(input.len() * 2);
    for byte in input.bytes() {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 15)]));
    }
    out
}

fn storage_error(error: wasm_direct_core::error::Error) -> SqlError {
    if *error.kind() == ErrorKind::ResourceBusy {
        SqlError::new(
            "40001",
            "Concurrent database publication requires a transaction retry",
        )
    } else {
        SqlError::new("58030", format!("Database storage: {error}"))
    }
}

/// Uses the service's configured SQL data directory and preserves the
/// existing table layout for services without an override.
async fn data_directory() -> Result<String> {
    let environment = PathBuf::try_new("/proc/self/environ")?;
    let file = match File::open(
        &environment,
        FileOptions::default().read_only(),
    )
    .await
    {
        Ok(file) => file,
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::NotFound | ErrorKind::PermissionDenied
            ) =>
        {
            return Ok(String::from(ROOT));
        }
        Err(error) => return Err(error),
    };
    let read: Result<_> = async {
        let mut bytes = Vec::new();
        loop {
            let Ok(offset) = i64::try_from(bytes.len()) else {
                bail!(InvalidData, "The process environment is too large");
            };
            if builtins::pipe::pread(
                file.as_raw_fd(),
                offset,
                &mut bytes,
                CHUNK,
                false,
            )
            .await?
                == 0
            {
                break;
            }
        }
        Ok(bytes)
    }
    .await;
    let closed = file.close().await;
    let bytes = read?;
    closed?;

    let Some(value) = bytes
        .split(|byte| *byte == 0)
        .find_map(|entry| entry.strip_prefix(b"CDL_SQL_DATA_ROOT="))
    else {
        return Ok(String::from(ROOT));
    };
    let Ok(path) = core::str::from_utf8(value) else {
        bail!(InvalidData, "CDL_SQL_DATA_ROOT requires UTF-8");
    };
    if !path.starts_with('/') {
        bail!(InvalidInput, "CDL_SQL_DATA_ROOT requires an absolute path");
    }
    Ok(String::from(path))
}

async fn context(owner: &str) -> SqlResult<Context> {
    let micros = builtins::clock::wall_clock_now()
        .await
        .map_err(storage_error)?
        .as_microsecond();
    let seconds = micros.div_euclid(1_000_000);
    let days = seconds.div_euclid(86_400);
    let clock = seconds.rem_euclid(86_400);
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36_524
        - day_of_era / 146_096)
        / 365;
    let day_of_year =
        day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    let date = format!("{year:04}-{month:02}-{day:02}");
    let time = format!(
        "{:02}:{:02}:{:02}.{:06}",
        clock / 3600,
        (clock / 60) % 60,
        clock % 60,
        micros.rem_euclid(1_000_000)
    );
    let timestamp = format!("{date} {time}");
    Ok(Context {
        user: owner.into(),
        date,
        time,
        timestamp,
    })
}

async fn read(
    fs: Filesystem,
    name: &str,
) -> SqlResult<(Database, Option<String>)> {
    match fs.stat(name).await {
        Ok(stat) => {
            let databases = DATABASES.lock();
            if let Some((object, database)) =
                databases.get(&format!("{}:{name}", fs.root()))
                && object == &stat.object
            {
                return Ok((database.clone(), Some(object.clone())));
            }
        }
        Err(error) if missing(&error) => {
            return Ok((Database::default(), None));
        }
        Err(error) => return Err(storage_error(error)),
    }
    match fs.read_keyed(name).await {
        Ok((bytes, object)) => {
            let database = serde_json::from_slice(&bytes).map_err(|error| {
                SqlError::new("XX001", format!("Database contents: {error}"))
            })?;
            cache(fs, name, &object, &database);
            Ok((database, Some(object)))
        }
        Err(error) if missing(&error) => Ok((Database::default(), None)),
        Err(error) => Err(storage_error(error)),
    }
}

async fn publish(
    fs: Filesystem,
    name: &str,
    database: &Database,
    expected: Option<&str>,
) -> SqlResult<()> {
    let bytes = serde_json::to_vec(database).map_err(|error| {
        SqlError::new("58030", format!("Database encoding: {error}"))
    })?;
    let metadata = fs
        .write_if(name, &bytes, expected)
        .await
        .map_err(storage_error)?;
    if let Some(object) =
        metadata.get("object").and_then(serde_json::Value::as_str)
    {
        cache(fs, name, object, database);
    }
    Ok(())
}

async fn statement(
    fs: Filesystem,
    name: &str,
    owner: &str,
    request: &Request,
    sql: &syntax::Statement,
    #[cfg(feature = "distributed")] settings: Option<&Settings>,
) -> SqlResult<(StatementResult, u64, bool, Option<u64>)> {
    let database_name = request.database.as_str();
    let session_name = request.session.as_str();
    let parameters = request.parameters.as_slice();
    let data = request.data.as_deref();
    let timings = request.timings;
    let (mut database, expected) = read(fs, name).await?;
    database.catalog.name = database_name.into();
    database.catalog.context = context(owner).await?;
    let stored_session = database.sessions.remove(session_name);
    let had_session = stored_session.is_some();
    let mut session = stored_session.unwrap_or_else(|| Session {
        base_generation: database.generation,
        engine: Engine::new(database.catalog.clone()),
    });
    let session_revision = session.engine.session_revision();
    let was_transaction = session.engine.in_transaction();
    let was_failed = session.engine.transaction_failed();
    if !session.engine.in_transaction() {
        session.engine.synchronize(database.catalog.clone())?;
        session.base_generation = database.generation;
    }
    let started = if timings {
        Some(
            builtins::clock::wall_clock_now()
                .await
                .map_err(storage_error)?
                .as_nanosecond(),
        )
    } else {
        None
    };
    let mut answer = cfg_select! {
        feature = "distributed" => match (sql, settings) {
            (syntax::Statement::Query(query), Some(settings))
                if !session.engine.transaction_failed() =>
            {
                let selected = crate::catalog::query_catalog(
                    session.engine.catalog(),
                    query,
                );
                match execution::run(&selected, query, parameters, settings)
                    .await
                {
                    Ok(data) => Ok(StatementResult {
                        command: "SELECT".into(),
                        affected_rows: data.rows.len().to_u64(),
                        data: Some(data),
                    }),
                    Err(error) => {
                        session.engine.abort_statement();
                        Err(error)
                    }
                }
            }
            _ => execute_statement(&mut session.engine, sql, parameters, data),
        },
        _ => execute_statement(&mut session.engine, sql, parameters, data),
    };
    let elapsed = if let Some(started) = started {
        let finished = builtins::clock::wall_clock_now()
            .await
            .map_err(storage_error)?
            .as_nanosecond();
        Some(u64::try_from(finished.saturating_sub(started)).unwrap_or(0))
    } else {
        None
    };
    let changed = session.engine.has_changes();
    if changed {
        if session.base_generation == database.generation {
            database.generation =
                database.generation.checked_add(1).ok_or_else(|| {
                    SqlError::new(
                        "54000",
                        "Database generation capacity reached",
                    )
                })?;
            database.catalog = session.engine.committed_catalog().clone();
            session.engine.acknowledge_commit();
            session.base_generation = database.generation;
        } else {
            session.engine = Engine::new(database.catalog.clone());
            answer = Err(SqlError::new(
                "40001",
                "Concurrent commit aborted this transaction; submit the complete transaction again",
            ));
        }
    }
    let transaction = session.engine.in_transaction();
    let session_state = session.engine.has_session_state();
    let session_changed = session.engine.session_revision() != session_revision
        || was_transaction != transaction
        || was_failed != session.engine.transaction_failed();
    if session_state {
        if database.sessions.len() >= SESSIONS {
            return Err(SqlError::new(
                "53300",
                "Open transaction capacity reached",
            ));
        }
        database.sessions.insert(session_name.into(), session);
    }
    if (transaction && !matches!(sql, syntax::Statement::Query(_)))
        || changed
        || session_changed
        || (had_session && !session_state)
    {
        publish(fs, name, &database, expected.as_deref()).await?;
    }
    answer.map(|result| (result, database.generation, transaction, elapsed))
}

fn execute_statement(
    engine: &mut Engine,
    sql: &syntax::Statement,
    parameters: &[Value],
    data: Option<&str>,
) -> SqlResult<StatementResult> {
    let result = (|| match sql {
        syntax::Statement::Copy {
            table,
            columns,
            source: None,
            delimiter,
            quote,
            header,
            null,
        } => {
            let data = data.ok_or_else(|| {
                SqlError::new(
                    "55000",
                    "COPY FROM STDIN uses the request data field",
                )
            })?;
            let rows = copy_data(data, *delimiter, *quote, *header, null)?;
            engine.copy_rows(table, columns, rows, parameters)
        }
        _ => engine.execute_statement(sql, parameters),
    })();
    if result.is_err() {
        engine.abort_statement();
    }
    result
}

fn copy_data(
    data: &str,
    delimiter: char,
    quote: Option<char>,
    header: bool,
    null: &str,
) -> SqlResult<Vec<Vec<Value>>> {
    let mut decoder = crate::copy::Decoder::new(delimiter, quote, header, null);
    decoder.push(data.as_bytes())?;
    decoder.finish()
}

async fn execute(fs: Filesystem, owner: &str, request: Request) -> Response {
    if request.database.is_empty()
        || request.session.is_empty()
        || request.database.len() > 256
        || request.session.len() > 256
    {
        return Response::failed(SqlError::new(
            "22023",
            "Database and session names require 1 through 256 bytes",
        ));
    }
    let name = format!(
        "databases/{}/{}",
        segment(owner),
        segment(&request.database)
    );
    if request.close_session {
        return match close(fs, &name, &request.session).await {
            Ok(generation) => Response {
                results: Vec::new(),
                error: None,
                generation,
                transaction: false,
                execution_ns: Vec::new(),
            },
            Err(error) => Response::failed(error),
        };
    }
    let statements = match syntax::parse(&request.sql) {
        Ok(statements) => statements,
        Err(error) => {
            return match abort_statement(fs, &name, &request.session).await {
                Ok((generation, transaction)) => Response {
                    results: Vec::new(),
                    error: Some(error),
                    generation,
                    transaction,
                    execution_ns: Vec::new(),
                },
                Err(error) => Response::failed(error),
            };
        }
    };
    #[cfg(feature = "distributed")]
    let settings = match Settings::load().await {
        Ok(settings) => settings,
        Err(error) => return Response::failed(error),
    };
    let mut response = Response {
        results: Vec::new(),
        error: None,
        generation: 0,
        transaction: false,
        execution_ns: Vec::new(),
    };
    let mut flush = false;
    for sql in &statements {
        match statement(
            fs,
            &name,
            owner,
            &request,
            sql,
            #[cfg(feature = "distributed")]
            settings.as_ref(),
        )
        .await
        {
            Ok((result, generation, transaction, elapsed)) => {
                flush |= !matches!(sql, syntax::Statement::Query(_));
                if let Some(elapsed) = elapsed {
                    response.execution_ns.push(elapsed);
                }
                response.results.push(result);
                response.generation = generation;
                response.transaction = transaction;
            }
            Err(error) => {
                response.error = Some(error);
                if let Ok((database, _)) = read(fs, &name).await {
                    response.generation = database.generation;
                    response.transaction = database
                        .sessions
                        .get(&request.session)
                        .is_some_and(|session| session.engine.in_transaction());
                }
                break;
            }
        }
    }
    if flush && let Err(error) = fs.flush().await {
        response.error = Some(storage_error(error));
    }
    response
}

async fn abort_statement(
    fs: Filesystem,
    name: &str,
    session_name: &str,
) -> SqlResult<(u64, bool)> {
    let (mut database, expected) = read(fs, name).await?;
    let transaction = if let Some(session) = database
        .sessions
        .get_mut(session_name)
        .filter(|session| session.engine.in_transaction())
    {
        session.engine.abort_statement();
        true
    } else {
        false
    };
    if transaction {
        publish(fs, name, &database, expected.as_deref()).await?;
        fs.flush().await.map_err(storage_error)?;
    }
    Ok((database.generation, transaction))
}

async fn close(
    fs: Filesystem,
    name: &str,
    session_name: &str,
) -> SqlResult<u64> {
    let (mut database, expected) = read(fs, name).await?;
    if database.sessions.remove(session_name).is_some() {
        publish(fs, name, &database, expected.as_deref()).await?;
        fs.flush().await.map_err(storage_error)?;
    }
    Ok(database.generation)
}

#[derive(Deserialize)]
struct WorkRequest {
    root: String,
    #[serde(flatten)]
    request: Request,
}

/// Executes SQL through the guest's input, output, and filesystem capabilities.
#[export(namespace = "db", name = "sql")]
pub async fn sql() -> Result<()> {
    let mut bytes = Vec::new();
    while builtins::pipe::read(0, &mut bytes, CHUNK, false).await? > 0 {
        if bytes.len() > REQUEST_BYTES {
            bail!(InvalidInput, "SQL request exceeds the input allowance");
        }
    }
    let request: WorkRequest = serde_json::from_slice(&bytes)?;
    let fs = Filesystem::new(request.root.leak());
    let answer = execute(fs, "local", request.request).await;
    let mut bytes = serde_json::to_vec(&answer)?;
    bytes.push(b'\n');
    let mut remaining = bytes.as_slice();
    while !remaining.is_empty() {
        let count = u64::try_from(remaining.len())
            .map_err(|_| ErrorKind::InvalidData)?;
        let written = builtins::pipe::write(remaining, 1, count, false).await?;
        let written =
            usize::try_from(written).map_err(|_| ErrorKind::InvalidData)?;
        if written == 0 || written > remaining.len() {
            bail!(WriteZero, "SQL response requires a writable output pipe");
        }
        remaining = &remaining[written..];
    }
    Ok(())
}

#[cfg(feature = "distributed")]
#[export(namespace = "db", name = "query-worker")]
pub async fn query_worker() -> Result<()> {
    let request = match execution::read_worker_request().await {
        Ok(request) => request,
        Err(error) => bail!(InvalidInput, "{error}"),
    };
    let answer = WorkerResponse::from_result(crate::query::run(
        &request.catalog,
        &request.query,
        &request.params,
    ));
    match execution::write_worker_response(&answer).await {
        Ok(()) => Ok(()),
        Err(error) => bail!(Other, "{error}"),
    }
}

#[cfg(feature = "distributed")]
async fn worker_handle(mut handle: HttpHandle) -> Result<HttpResponse> {
    let settings = match Settings::load().await {
        Ok(Some(settings)) => settings,
        Ok(None) => {
            return handle
                .response(503)
                .await?
                .body(b"Worker execution requires administrator configuration")
                .await;
        }
        Err(error) => {
            let body =
                serde_json::to_vec(&WorkerResponse::from_result(Err(error)))?;
            return handle.response(503).await?.body(body).await;
        }
    };
    if !settings.accepts_authorization(
        handle.get_header_first("authorization").unwrap_or(""),
    ) {
        return handle
            .response(401)
            .await?
            .body(b"Worker authentication required")
            .await;
    }
    let worker = handle
        .get_header_first("x-cdl-worker")
        .unwrap_or("")
        .to_string();
    let limit = usize::try_from(settings.request_bytes)
        .unwrap_or(0)
        .min(execution::WORKER_REQUEST_BYTES);
    let mut body = Vec::new();
    let mut chunks = core::pin::pin!(handle.byte_chunks());
    while let Some(chunk) = chunks.next().await {
        let chunk = chunk?;
        if chunk.len() > limit.saturating_sub(body.len()) {
            return handle
                .response(413)
                .await?
                .body(b"Worker request exceeds its configured allowance")
                .await;
        }
        body.extend_from_slice(&chunk);
    }
    let result = match serde_json::from_slice::<execution::WorkerRequest>(&body)
    {
        Ok(request) => execution::accept(&request, &worker, &settings).await,
        Err(error) => {
            Err(SqlError::new("22023", format!("Worker request: {error}")))
        }
    };
    let answer = WorkerResponse::from_result(result);
    let bytes = serde_json::to_vec(&answer)?;
    let mut response = handle
        .response(if answer.error.is_some() { 400 } else { 200 })
        .await?;
    response.append_header("content-type", "application/json");
    response.body(bytes).await
}

/// Serves SQL inside the namespace of the authenticated Connected Data Lake
/// key.
#[offload(
    route = r"^/db/(sql|query-worker)/?$",
    method = "POST",
    arch = "CPU",
    protocol = "L7/http"
)]
pub async fn handle(mut handle: HttpHandle) -> Result<HttpResponse> {
    cfg_select! {
        feature = "distributed" => {
            if handle.path().trim_end_matches('/') == execution::WORKER_PATH {
                return worker_handle(handle).await;
            }
        }
        _ => {
            if handle.path().trim_end_matches('/') == "/db/query-worker" {
                return handle
                    .response(503)
                    .await?
                    .body(b"Query workers use the distributed feature")
                    .await;
            }
        }
    }
    let owner = {
        let lake = cdl::ConnectedDataLake::login(&handle).await?;
        lake.access_key().to_string()
    };
    let mut body = Vec::new();
    let mut chunks = core::pin::pin!(handle.byte_chunks());
    while let Some(chunk) = chunks.next().await {
        let chunk = chunk?;
        if chunk.len() > REQUEST_BYTES.saturating_sub(body.len()) {
            return handle
                .response(413)
                .await?
                .body(b"SQL request exceeds the input allowance")
                .await;
        }
        body.extend_from_slice(&chunk);
    }
    let request = match serde_json::from_slice::<Request>(body.as_slice()) {
        Ok(request) => request,
        Err(error) => {
            let answer =
                Response::failed(SqlError::new("22023", error.to_string()));
            return respond(handle, 400, &answer).await;
        }
    };
    let root = data_directory().await?;
    let answer = execute(Filesystem::new(&root), &owner, request).await;
    let status = match answer.error.as_ref().map(|error| error.code.as_str()) {
        None => 200,
        Some("40001") => 409,
        Some(code) if code.starts_with("58") || code.starts_with("XX") => 500,
        Some(_) => 400,
    };
    respond(handle, status, &answer).await
}

async fn respond(
    handle: HttpHandle,
    status: u16,
    answer: &Response,
) -> Result<HttpResponse> {
    let bytes = serde_json::to_vec(answer)?;
    let mut response = handle.response(status).await?;
    response.append_header("content-type", "application/json");
    response.body(bytes).await
}
