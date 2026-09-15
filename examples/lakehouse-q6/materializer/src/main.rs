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
    memory::{MEMORY_CATALOG_WAREHOUSE, MemoryCatalogBuilder},
    spec::{
        DEFAULT_SCHEMA_NAME_MAPPING, DataContentType, DataFile,
        DataFileBuilder, DataFileFormat, FormatVersion, MappedField,
        NameMapping, NestedField, Schema, Struct, Type,
    },
    transaction::{ApplyTransactionAction, Transaction},
};
use iceberg_storage_opendal::OpenDalStorageFactory;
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
    relative_path: String,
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

fn validate_s3_uri(label: &str, value: &str) -> Result<()> {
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

fn collect_parquet_files(root: &Path) -> Result<Vec<PathBuf>> {
    fn visit(
        root: &Path,
        directory: &Path,
        files: &mut Vec<PathBuf>,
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
                path.strip_prefix(root).with_context(|| {
                    format!(
                        "{} is outside input root {}",
                        path.display(),
                        root.display()
                    )
                })?;
                files.push(path);
            }
        }
        Ok(())
    }

    if !root.is_dir() {
        bail!("input-local-dir is not a directory: {}", root.display());
    }
    let mut files = Vec::new();
    visit(root, root, &mut files)?;
    files.sort_by(|left, right| {
        relative_path(root, left)
            .unwrap_or_default()
            .cmp(&relative_path(root, right).unwrap_or_default())
    });
    if files.is_empty() {
        bail!("no .parquet files under {}", root.display());
    }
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

fn inspect_file(
    root: &Path,
    path: &Path,
    prefix: &str,
    expected_schema: Option<
        &::parquet::arrow::arrow_reader::ArrowReaderMetadata,
    >,
) -> Result<(
    LocalDataFile,
    ::parquet::arrow::arrow_reader::ArrowReaderMetadata,
)> {
    let file = File::open(path)
        .with_context(|| format!("open Parquet {}", path.display()))?;
    let metadata = ::parquet::arrow::arrow_reader::ArrowReaderMetadata::load(
        &file,
        Default::default(),
    )
    .with_context(|| format!("read Parquet footer {}", path.display()))?;

    if let Some(expected) = expected_schema
        && metadata.schema().as_ref() != expected.schema().as_ref()
    {
        bail!("Parquet schema mismatch: {}", path.display());
    }

    let parquet_metadata = metadata.metadata();
    let record_count: u64 = parquet_metadata
        .file_metadata()
        .num_rows()
        .try_into()
        .with_context(|| {
            format!("negative record count in {}", path.display())
        })?;
    let file_size = fs::metadata(path)
        .with_context(|| format!("stat {}", path.display()))?
        .len();
    let mut split_offsets = parquet_metadata
        .row_groups()
        .iter()
        .map(row_group_offset)
        .collect::<Result<Vec<_>>>()?;
    split_offsets.sort_unstable();
    split_offsets.dedup();

    let relative_path = relative_path(root, path)?;
    let uri = object_uri(prefix, &relative_path);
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
            relative_path,
            data_file,
            record_count,
        },
        metadata,
    ))
}

fn s3_properties(args: &Args) -> HashMap<String, String> {
    HashMap::from([
        ("s3.endpoint".into(), args.endpoint.clone()),
        ("s3.access-key-id".into(), args.access.clone()),
        ("s3.secret-access-key".into(), args.secret.clone()),
        ("s3.region".into(), args.region.clone()),
        ("s3.path-style-access".into(), "true".into()),
    ])
}

async fn execute(args: Args) -> Result<Output> {
    validate_s3_uri("warehouse", &args.warehouse)?;
    validate_s3_uri("table-location", &args.table_location)?;
    validate_s3_uri("input-s3-prefix", &args.input_s3_prefix)?;

    let paths = collect_parquet_files(&args.input_local_dir)?;
    let first_file = paths.first().context("missing first Parquet file")?;
    let first = File::open(first_file).with_context(|| {
        format!("open first Parquet {}", first_file.display())
    })?;
    let first_metadata =
        ::parquet::arrow::arrow_reader::ArrowReaderMetadata::load(
            &first,
            Default::default(),
        )
        .with_context(|| {
            format!("read first Parquet footer {}", first_file.display())
        })?;
    let schema =
        arrow_schema_to_schema_auto_assign_ids(first_metadata.schema())
            .context("convert Parquet Arrow schema to Iceberg schema")?;

    let mut local_files = Vec::with_capacity(paths.len());
    for path in &paths {
        let (file, _) = inspect_file(
            &args.input_local_dir,
            path,
            &args.input_s3_prefix,
            Some(&first_metadata),
        )?;
        local_files.push(file);
    }
    local_files
        .sort_by(|left, right| left.relative_path.cmp(&right.relative_path));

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
    let committed = append
        .apply(transaction)?
        .commit(&catalog)
        .await
        .context("commit fast append")?;
    let table = catalog
        .load_table(&identifier)
        .await
        .context("open committed Iceberg table")?;
    if table.metadata_location() != committed.metadata_location()
        || table.metadata().current_snapshot_id()
            != committed.metadata().current_snapshot_id()
    {
        bail!("reopened Iceberg table does not match committed metadata");
    }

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
