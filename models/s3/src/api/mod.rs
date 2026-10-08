//! Request and response bodies, one module per S3 API.

pub mod copy_object;
pub mod delete_object;
pub mod get_bucket_location;
pub mod get_bucket_versioning;
pub mod get_object_lock_configuration;
pub mod list_buckets;
pub mod list_objects_v2;
