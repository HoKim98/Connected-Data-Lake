use std::{
    collections::HashMap,
    fs::{self, File},
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context, Result, anyhow, bail};
use clap::Parser;
use iceberg::{
    Catalog, CatalogBuilder, NamespaceIdent, TableCreation, TableIdent,
    arrow::arrow_schema_to_schema_auto_assign_ids,
    io::{
        S3_ACCESS_KEY_ID, S3_ENDPOINT, S3_PATH_STYLE_ACCESS, S3_REGION,
        S3_SECRET_ACCESS_KEY,
    },
    memory::{MEMORY_CATALOG_WAREHOUSE, MemoryCatalogBuilder},
    spec::{
        DEFAULT_SCHEMA_NAME_MAPPING, DataContentType, DataFile,
        DataFileBuilder, DataFileFormat, FormatVersion, MappedField,
        NameMapping, NestedField, Schema, Struct, Type,
    },
    transaction::{ApplyTransactionAction, Transaction},
};
use iceberg_storage_opendal::OpenDalStorageFactory;
use parquet::arrow::arrow_reader::ArrowReaderMetadata;
use serde::Serialize;

#[derive(Debug, Parser)]
#[command(
    about = "Materialize immutable Parquet objects as one Iceberg v2 table"
)]
struct Args {
    #[arg(long)]
    endpoint: String,
    #[arg(long)]
    access: String,
    #[arg(long)]
    secret: String,
    #[arg(long)]
    region: String,
    #[arg(long)]
    warehouse: String,
    #[arg(long)]
    table_location: String,
    #[arg(long)]
    input_local_dir: PathBuf,
    #[arg(long)]
    input_s3_prefix: String,
    #[arg(long)]
    output: PathBuf,
}

#[derive(Debug)]
struct LocalDataFile {
    data_file: DataFile,
    record_count: u64,
}

#[derive(Debug, Serialize)]
struct Output {
    final_metadata_uri: String,
    snapshot_id: i64,
    file_count: usize,
    row_count: u64,
    ordered_file_uris: Vec<String>,
}

fn s3_uri(label: &str, value: &str) -> Result<()> {
    if !(value.starts_with("s3://")
        || value.starts_with("s3a://")
        || value.starts_with("s3n://"))
    {
        bail!("{label} must be an S3-family URI: {value}");
    }
    if value.trim_end_matches('/').split('/').nth(2).is_none() {
        bail!("{label} must include a bucket: {value}");
    }
    Ok(())
}

/// The `.parquet` files under `root`, each beside its `/`-joined path
/// relative to `root`, in the order of those relative paths.
fn collect_parquet_files(root: &Path) -> Result<Vec<(String, PathBuf)>> {
    fn visit(
        root: &Path,
        directory: &Path,
        files: &mut Vec<(String, PathBuf)>,
    ) -> Result<()> {
        for entry in fs::read_dir(directory).with_context(|| {
            format!("read directory {}", directory.display())
        })? {
            let entry = entry.with_context(|| {
                format!("read entry in {}", directory.display())
            })?;
            let file_type = entry.file_type().with_context(|| {
                format!("read file type {}", entry.path().display())
            })?;
            let path = entry.path();
            if file_type.is_dir() {
                visit(root, &path, files)?;
            } else if file_type.is_file()
                && path
                    .extension()
                    .is_some_and(|extension| extension == "parquet")
            {
                files.push((relative_path(root, &path)?, path));
            }
        }
        Ok(())
    }

    if !root.is_dir() {
        bail!("input-local-dir takes a directory: {}", root.display());
    }
    let mut files = Vec::new();
    visit(root, root, &mut files)?;
    if files.is_empty() {
        bail!("no .parquet files under {}", root.display());
    }
    files.sort_unstable_by(|(left, _), (right, _)| left.cmp(right));
    Ok(files)
}

fn relative_path(root: &Path, path: &Path) -> Result<String> {
    let relative = path.strip_prefix(root).with_context(|| {
        format!("{} is outside {}", path.display(), root.display())
    })?;
    let components = relative
        .components()
        .map(|component| {
            component
                .as_os_str()
                .to_str()
                .map(str::to_owned)
                .ok_or_else(|| {
                    anyhow!("non-UTF-8 input path: {}", path.display())
                })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(components.join("/"))
}

fn object_uri(prefix: &str, relative_path: &str) -> String {
    format!(
        "{}/{}",
        prefix.trim_end_matches('/'),
        relative_path.trim_start_matches('/')
    )
}

fn mapped_children(field_type: &Type) -> Vec<MappedField> {
    match field_type {
        Type::Primitive(_) => Vec::new(),
        Type::Struct(struct_type) => struct_type
            .fields()
            .iter()
            .map(|field| mapped_field(field))
            .collect(),
        Type::List(list_type) => vec![mapped_field(&list_type.element_field)],
        Type::Map(map_type) => vec![
            mapped_field(&map_type.key_field),
            mapped_field(&map_type.value_field),
        ],
    }
}

fn mapped_field(field: &NestedField) -> MappedField {
    MappedField::new(
        Some(field.id),
        vec![field.name.clone()],
        mapped_children(&field.field_type),
    )
}

fn name_mapping(schema: &Schema) -> NameMapping {
    NameMapping::new(
        schema
            .as_struct()
            .fields()
            .iter()
            .map(|field| mapped_field(field))
            .collect(),
    )
}

fn row_group_offset(
    row_group: &::parquet::file::metadata::RowGroupMetaData,
) -> Result<i64> {
    if let Some(offset) = row_group.file_offset() {
        return Ok(offset);
    }
    row_group
        .columns()
        .iter()
        .map(|column| {
            column
                .dictionary_page_offset()
                .unwrap_or_else(|| column.data_page_offset())
        })
        .min()
        .ok_or_else(|| anyhow!("Parquet row group has no columns"))
}

/// The Iceberg data-file entry of the Parquet file at `path`, whose path
/// relative to the input root is `relative_path`, beside its footer: one
/// open and one footer read per file.
fn inspect_file(
    path: &Path,
    relative_path: &str,
    prefix: &str,
) -> Result<(LocalDataFile, ArrowReaderMetadata)> {
    let file = File::open(path)
        .with_context(|| format!("open Parquet {}", path.display()))?;
    let metadata = ArrowReaderMetadata::load(&file, Default::default())
        .with_context(|| format!("read Parquet footer {}", path.display()))?;

    let parquet_metadata = metadata.metadata();
    let record_count: u64 = parquet_metadata
        .file_metadata()
        .num_rows()
        .try_into()
        .with_context(|| {
            format!("negative record count in {}", path.display())
        })?;
    let file_size = file
        .metadata()
        .with_context(|| format!("stat {}", path.display()))?
        .len();
    let mut split_offsets = parquet_metadata
        .row_groups()
        .iter()
        .map(row_group_offset)
        .collect::<Result<Vec<_>>>()?;
    split_offsets.sort_unstable();
    split_offsets.dedup();

    let uri = object_uri(prefix, relative_path);
    let data_file = DataFileBuilder::default()
        .content(DataContentType::Data)
        .file_path(uri)
        .file_format(DataFileFormat::Parquet)
        .partition(Struct::empty())
        .record_count(record_count)
        .file_size_in_bytes(file_size)
        .split_offsets(Some(split_offsets))
        .partition_spec_id(0)
        .build()
        .with_context(|| {
            format!("build Iceberg data-file entry {}", path.display())
        })?;

    Ok((
        LocalDataFile {
            data_file,
            record_count,
        },
        metadata,
    ))
}

fn s3_properties(args: &Args) -> HashMap<String, String> {
    HashMap::from([
        (S3_ENDPOINT.into(), args.endpoint.clone()),
        (S3_ACCESS_KEY_ID.into(), args.access.clone()),
        (S3_SECRET_ACCESS_KEY.into(), args.secret.clone()),
        (S3_REGION.into(), args.region.clone()),
        (S3_PATH_STYLE_ACCESS.into(), "true".into()),
    ])
}

async fn execute(args: Args) -> Result<Output> {
    s3_uri("warehouse", &args.warehouse)?;
    s3_uri("table-location", &args.table_location)?;
    s3_uri("input-s3-prefix", &args.input_s3_prefix)?;

    let paths = collect_parquet_files(&args.input_local_dir)?;
    let mut first_metadata = None::<ArrowReaderMetadata>;
    let mut local_files = Vec::with_capacity(paths.len());
    for (relative_path, path) in &paths {
        let (file, metadata) =
            inspect_file(path, relative_path, &args.input_s3_prefix)?;
        match &first_metadata {
            Some(first)
                if metadata.schema().as_ref() != first.schema().as_ref() =>
            {
                bail!("Parquet schema mismatch: {}", path.display());
            }
            Some(_) => {}
            None => first_metadata = Some(metadata),
        }
        local_files.push(file);
    }
    let first_metadata =
        first_metadata.context("missing first Parquet file")?;
    let schema =
        arrow_schema_to_schema_auto_assign_ids(first_metadata.schema())
            .context("convert Parquet Arrow schema to Iceberg schema")?;

    let mapping = ::serde_json::to_string(&name_mapping(&schema))
        .context("serialize Iceberg default name mapping")?;
    let mut catalog_properties = s3_properties(&args);
    catalog_properties
        .insert(MEMORY_CATALOG_WAREHOUSE.to_string(), args.warehouse.clone());
    let catalog = MemoryCatalogBuilder::default()
        .with_storage_factory(Arc::new(OpenDalStorageFactory::S3 {
            customized_credential_load: None,
        }))
        .load("lakehouse-materializer", catalog_properties)
        .await
        .context("create S3-backed memory catalog")?;

    let namespace = NamespaceIdent::new("tpch".to_string());
    let identifier = TableIdent::new(namespace.clone(), "lineitem".to_string());
    catalog
        .create_namespace(&namespace, HashMap::new())
        .await
        .context("create tpch namespace")?;
    let table = catalog
        .create_table(
            &namespace,
            TableCreation::builder()
                .name("lineitem".to_string())
                .location(args.table_location)
                .schema(schema)
                .properties([(
                    DEFAULT_SCHEMA_NAME_MAPPING.to_string(),
                    mapping,
                )])
                .format_version(FormatVersion::V2)
                .build(),
        )
        .await
        .context("create Iceberg v2 table")?;

    let ordered_file_uris = local_files
        .iter()
        .map(|file| file.data_file.file_path().to_owned())
        .collect::<Vec<_>>();
    let row_count = local_files.iter().try_fold(0_u64, |total, file| {
        total
            .checked_add(file.record_count)
            .context("aggregate row count overflow")
    })?;
    let data_files = local_files
        .into_iter()
        .map(|file| file.data_file)
        .collect::<Vec<_>>();

    let transaction = Transaction::new(&table);
    let append = transaction.fast_append().add_data_files(data_files);
    append
        .apply(transaction)?
        .commit(&catalog)
        .await
        .context("commit fast append")?;
    let table = catalog
        .load_table(&identifier)
        .await
        .context("open committed Iceberg table")?;

    Ok(Output {
        final_metadata_uri: table
            .metadata_location()
            .context("committed table has no metadata URI")?
            .to_owned(),
        snapshot_id: table
            .metadata()
            .current_snapshot_id()
            .context("committed table has no current snapshot")?,
        file_count: ordered_file_uris.len(),
        row_count,
        ordered_file_uris,
    })
}

#[::tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let output_path = args.output.clone();
    let output = execute(args).await?;
    let mut json = ::serde_json::to_string_pretty(&output)
        .context("serialize output JSON")?;
    json.push('\n');
    fs::write(&output_path, json)
        .with_context(|| format!("write output {}", output_path.display()))?;
    Ok(())
}
