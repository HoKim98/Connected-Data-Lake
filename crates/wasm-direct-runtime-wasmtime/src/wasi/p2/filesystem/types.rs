use wasm_direct_bindgen_abi_wasmtime::bindings::wasi::filesystem::types::*;
use wasm_direct_plugin_sdk::Plugin;
use wasmtime::{Result, component::Resource};

use crate::{disabled, feature::Feature, state::State};

impl<P> Host for State<P>
where
    P: Plugin,
{
    fn filesystem_error_code(&mut self, _: Resource<Error>) -> Result<Option<ErrorCode>> {
        Ok(None)
    }
}

impl<P> HostDescriptor for State<P>
where
    P: Plugin,
{
    fn read_via_stream(
        &mut self,
        _: Resource<Descriptor>,
        _: Filesize,
    ) -> Result<Result<Resource<InputStream>, ErrorCode>> {
        disabled!(Feature::WasiFilesystem)
    }

    fn write_via_stream(
        &mut self,
        _: Resource<Descriptor>,
        _: Filesize,
    ) -> Result<Result<Resource<OutputStream>, ErrorCode>> {
        disabled!(Feature::WasiFilesystem)
    }

    fn append_via_stream(
        &mut self,
        _: Resource<Descriptor>,
    ) -> Result<Result<Resource<OutputStream>, ErrorCode>> {
        disabled!(Feature::WasiFilesystem)
    }

    fn advise(
        &mut self,
        _: Resource<Descriptor>,
        _: Filesize,
        _: Filesize,
        _: Advice,
    ) -> Result<Result<(), ErrorCode>> {
        disabled!(Feature::WasiFilesystem)
    }

    fn sync_data(&mut self, _: Resource<Descriptor>) -> Result<Result<(), ErrorCode>> {
        disabled!(Feature::WasiFilesystem)
    }

    fn get_flags(&mut self, _: Resource<Descriptor>) -> Result<Result<DescriptorFlags, ErrorCode>> {
        disabled!(Feature::WasiFilesystem)
    }

    fn get_type(&mut self, _: Resource<Descriptor>) -> Result<Result<DescriptorType, ErrorCode>> {
        disabled!(Feature::WasiFilesystem)
    }

    fn set_size(&mut self, _: Resource<Descriptor>, _: Filesize) -> Result<Result<(), ErrorCode>> {
        disabled!(Feature::WasiFilesystem)
    }

    fn set_times(
        &mut self,
        _: Resource<Descriptor>,
        _: NewTimestamp,
        _: NewTimestamp,
    ) -> Result<Result<(), ErrorCode>> {
        disabled!(Feature::WasiFilesystem)
    }

    fn read(
        &mut self,
        _: Resource<Descriptor>,
        _: Filesize,
        _: Filesize,
    ) -> Result<Result<(Vec<u8>, bool), ErrorCode>> {
        disabled!(Feature::WasiFilesystem)
    }

    fn write(
        &mut self,
        _: Resource<Descriptor>,
        _: Vec<u8>,
        _: Filesize,
    ) -> Result<Result<Filesize, ErrorCode>> {
        disabled!(Feature::WasiFilesystem)
    }

    fn read_directory(
        &mut self,
        _: Resource<Descriptor>,
    ) -> Result<Result<Resource<DirectoryEntryStream>, ErrorCode>> {
        disabled!(Feature::WasiFilesystem)
    }

    fn sync(&mut self, _: Resource<Descriptor>) -> Result<Result<(), ErrorCode>> {
        disabled!(Feature::WasiFilesystem)
    }

    fn create_directory_at(
        &mut self,
        _: Resource<Descriptor>,
        _: String,
    ) -> Result<Result<(), ErrorCode>> {
        disabled!(Feature::WasiFilesystem)
    }

    fn stat(&mut self, _: Resource<Descriptor>) -> Result<Result<DescriptorStat, ErrorCode>> {
        disabled!(Feature::WasiFilesystem)
    }

    fn stat_at(
        &mut self,
        _: Resource<Descriptor>,
        _: PathFlags,
        _: String,
    ) -> Result<Result<DescriptorStat, ErrorCode>> {
        disabled!(Feature::WasiFilesystem)
    }

    fn set_times_at(
        &mut self,
        _: Resource<Descriptor>,
        _: PathFlags,
        _: String,
        _: NewTimestamp,
        _: NewTimestamp,
    ) -> Result<Result<(), ErrorCode>> {
        disabled!(Feature::WasiFilesystem)
    }

    fn link_at(
        &mut self,
        _: Resource<Descriptor>,
        _: PathFlags,
        _: String,
        _: Resource<Descriptor>,
        _: String,
    ) -> Result<Result<(), ErrorCode>> {
        disabled!(Feature::WasiFilesystem)
    }

    fn open_at(
        &mut self,
        _: Resource<Descriptor>,
        _: PathFlags,
        _: String,
        _: OpenFlags,
        _: DescriptorFlags,
    ) -> Result<Result<Resource<Descriptor>, ErrorCode>> {
        disabled!(Feature::WasiFilesystem)
    }

    fn readlink_at(
        &mut self,
        _: Resource<Descriptor>,
        _: String,
    ) -> Result<Result<String, ErrorCode>> {
        disabled!(Feature::WasiFilesystem)
    }

    fn remove_directory_at(
        &mut self,
        _: Resource<Descriptor>,
        _: String,
    ) -> Result<Result<(), ErrorCode>> {
        disabled!(Feature::WasiFilesystem)
    }

    fn rename_at(
        &mut self,
        _: Resource<Descriptor>,
        _: String,
        _: Resource<Descriptor>,
        _: String,
    ) -> Result<Result<(), ErrorCode>> {
        disabled!(Feature::WasiFilesystem)
    }

    fn symlink_at(
        &mut self,
        _: Resource<Descriptor>,
        _: String,
        _: String,
    ) -> Result<Result<(), ErrorCode>> {
        disabled!(Feature::WasiFilesystem)
    }

    fn unlink_file_at(
        &mut self,
        _: Resource<Descriptor>,
        _: String,
    ) -> Result<Result<(), ErrorCode>> {
        disabled!(Feature::WasiFilesystem)
    }

    fn is_same_object(&mut self, _: Resource<Descriptor>, _: Resource<Descriptor>) -> Result<bool> {
        disabled!(Feature::WasiFilesystem)
    }

    fn metadata_hash(
        &mut self,
        _: Resource<Descriptor>,
    ) -> Result<Result<MetadataHashValue, ErrorCode>> {
        disabled!(Feature::WasiFilesystem)
    }

    fn metadata_hash_at(
        &mut self,
        _: Resource<Descriptor>,
        _: PathFlags,
        _: String,
    ) -> Result<Result<MetadataHashValue, ErrorCode>> {
        disabled!(Feature::WasiFilesystem)
    }

    fn drop(&mut self, _: Resource<Descriptor>) -> Result<()> {
        disabled!(Feature::WasiFilesystem)
    }
}

impl<P> HostDirectoryEntryStream for State<P>
where
    P: Plugin,
{
    fn read_directory_entry(
        &mut self,
        _: Resource<DirectoryEntryStream>,
    ) -> Result<Result<Option<DirectoryEntry>, ErrorCode>> {
        disabled!(Feature::WasiFilesystem)
    }

    fn drop(&mut self, _: Resource<DirectoryEntryStream>) -> Result<()> {
        disabled!(Feature::WasiFilesystem)
    }
}
