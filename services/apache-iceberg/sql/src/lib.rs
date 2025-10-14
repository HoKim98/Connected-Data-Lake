use iceberg::{Catalog, CatalogBuilder, NamespaceIdent, TableCreation, memory, spec::Schema};
use wasm_direct_sdk::{prelude::*, proto::http::*};

const CATALOG_NAME: &str = "memory";

const CATALOG_WAREHOUSE: &str = "/";

#[rpc(route = r"^/?$", method = "GET", arch = "CPU", protocol = "L7/http")]
async fn handle(request: Request, response: Response) -> Result<Response> {
    let props = From::from([(
        memory::MEMORY_CATALOG_WAREHOUSE.into(),
        CATALOG_WAREHOUSE.into(),
    )]);

    // Create the REST iceberg catalog.
    let catalog = memory::MemoryCatalogBuilder::default()
        .load(CATALOG_NAME, props)
        .await
        .unwrap();

    let namespace = NamespaceIdent::new("namespace".into());
    if !catalog.namespace_exists(&namespace).await.unwrap() {
        let props = Default::default();
        catalog.create_namespace(&namespace, props).await.unwrap();
    }

    let creation = TableCreation::builder()
        .name("table".to_string())
        .schema(Schema::builder().build().unwrap())
        .build();
    catalog.create_table(&namespace, creation).await.unwrap();

    response.with_body("hello world", FileType::Json)
}
