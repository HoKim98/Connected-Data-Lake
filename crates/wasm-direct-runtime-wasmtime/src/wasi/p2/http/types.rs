use wasm_direct_bindgen_abi_wasmtime::bindings::wasi::http::types::*;
use wasmtime::{Result, component::Resource};

use crate::{
    disabled,
    feature::Feature,
    state::{State, StateMap},
};

impl<S> Host for State<S>
where
    S: StateMap,
{
    fn http_error_code(&mut self, _: Resource<IoError>) -> Result<Option<ErrorCode>> {
        disabled!(Feature::WasiHttp)
    }
}

impl<S> HostFields for State<S>
where
    S: StateMap,
{
    fn new(&mut self) -> Result<Resource<Fields>> {
        disabled!(Feature::WasiHttp)
    }

    fn from_list(
        &mut self,
        _: Vec<(FieldName, FieldValue)>,
    ) -> Result<Result<Resource<Fields>, HeaderError>> {
        disabled!(Feature::WasiHttp)
    }

    fn get(&mut self, _: Resource<Fields>, _: FieldName) -> Result<Vec<FieldValue>> {
        disabled!(Feature::WasiHttp)
    }

    fn has(&mut self, _: Resource<Fields>, _: FieldName) -> Result<bool> {
        disabled!(Feature::WasiHttp)
    }

    fn set(
        &mut self,
        _: Resource<Fields>,
        _: FieldName,
        _: Vec<FieldValue>,
    ) -> Result<Result<(), HeaderError>> {
        disabled!(Feature::WasiHttp)
    }

    fn delete(&mut self, _: Resource<Fields>, _: FieldName) -> Result<Result<(), HeaderError>> {
        disabled!(Feature::WasiHttp)
    }

    fn append(
        &mut self,
        _: Resource<Fields>,
        _: FieldName,
        _: FieldValue,
    ) -> Result<Result<(), HeaderError>> {
        disabled!(Feature::WasiHttp)
    }

    fn entries(&mut self, _: Resource<Fields>) -> Result<Vec<(FieldName, FieldValue)>> {
        disabled!(Feature::WasiHttp)
    }

    fn clone(&mut self, _: Resource<Fields>) -> Result<Resource<Fields>> {
        disabled!(Feature::WasiHttp)
    }

    fn drop(&mut self, _: Resource<Fields>) -> Result<()> {
        disabled!(Feature::WasiHttp)
    }
}

impl<S> HostFutureIncomingResponse for State<S>
where
    S: StateMap,
{
    fn subscribe(&mut self, _: Resource<FutureIncomingResponse>) -> Result<Resource<Pollable>> {
        disabled!(Feature::WasiHttp)
    }

    fn get(
        &mut self,
        _: Resource<FutureIncomingResponse>,
    ) -> Result<Option<Result<Result<Resource<IncomingResponse>, ErrorCode>, ()>>> {
        disabled!(Feature::WasiHttp)
    }

    fn drop(&mut self, _: Resource<FutureIncomingResponse>) -> Result<()> {
        disabled!(Feature::WasiHttp)
    }
}

impl<S> HostFutureTrailers for State<S>
where
    S: StateMap,
{
    fn subscribe(&mut self, _: Resource<FutureTrailers>) -> Result<Resource<Pollable>> {
        disabled!(Feature::WasiHttp)
    }

    fn get(
        &mut self,
        _: Resource<FutureTrailers>,
    ) -> Result<Option<Result<Result<Option<Resource<Trailers>>, ErrorCode>, ()>>> {
        disabled!(Feature::WasiHttp)
    }

    fn drop(&mut self, _: Resource<FutureTrailers>) -> Result<()> {
        disabled!(Feature::WasiHttp)
    }
}

impl<S> HostIncomingBody for State<S>
where
    S: StateMap,
{
    fn stream(&mut self, _: Resource<IncomingBody>) -> Result<Result<Resource<InputStream>, ()>> {
        disabled!(Feature::WasiHttp)
    }

    fn finish(&mut self, _: Resource<IncomingBody>) -> Result<Resource<FutureTrailers>> {
        disabled!(Feature::WasiHttp)
    }

    fn drop(&mut self, _: Resource<IncomingBody>) -> Result<()> {
        disabled!(Feature::WasiHttp)
    }
}

impl<S> HostIncomingRequest for State<S>
where
    S: StateMap,
{
    fn method(&mut self, _: Resource<IncomingRequest>) -> Result<Method> {
        disabled!(Feature::WasiHttp)
    }

    fn path_with_query(&mut self, _: Resource<IncomingRequest>) -> Result<Option<String>> {
        disabled!(Feature::WasiHttp)
    }

    fn scheme(&mut self, _: Resource<IncomingRequest>) -> Result<Option<Scheme>> {
        disabled!(Feature::WasiHttp)
    }

    fn authority(&mut self, _: Resource<IncomingRequest>) -> Result<Option<String>> {
        disabled!(Feature::WasiHttp)
    }

    fn headers(&mut self, _: Resource<IncomingRequest>) -> Result<Resource<Headers>> {
        disabled!(Feature::WasiHttp)
    }

    fn consume(
        &mut self,
        _: Resource<IncomingRequest>,
    ) -> Result<Result<Resource<IncomingBody>, ()>> {
        disabled!(Feature::WasiHttp)
    }

    fn drop(&mut self, _: Resource<IncomingRequest>) -> Result<()> {
        disabled!(Feature::WasiHttp)
    }
}

impl<S> HostIncomingResponse for State<S>
where
    S: StateMap,
{
    fn status(&mut self, _: Resource<IncomingResponse>) -> Result<StatusCode> {
        disabled!(Feature::WasiHttp)
    }

    fn headers(&mut self, _: Resource<IncomingResponse>) -> Result<Resource<Headers>> {
        disabled!(Feature::WasiHttp)
    }

    fn consume(
        &mut self,
        _: Resource<IncomingResponse>,
    ) -> Result<Result<Resource<IncomingBody>, ()>> {
        disabled!(Feature::WasiHttp)
    }

    fn drop(&mut self, _: Resource<IncomingResponse>) -> Result<()> {
        disabled!(Feature::WasiHttp)
    }
}

impl<S> HostOutgoingBody for State<S>
where
    S: StateMap,
{
    fn write(&mut self, _: Resource<OutgoingBody>) -> Result<Result<Resource<OutputStream>, ()>> {
        disabled!(Feature::WasiHttp)
    }

    fn finish(
        &mut self,
        _: Resource<OutgoingBody>,
        _: Option<Resource<Trailers>>,
    ) -> Result<Result<(), ErrorCode>> {
        disabled!(Feature::WasiHttp)
    }

    fn drop(&mut self, _: Resource<OutgoingBody>) -> Result<()> {
        disabled!(Feature::WasiHttp)
    }
}

impl<S> HostOutgoingRequest for State<S>
where
    S: StateMap,
{
    fn new(&mut self, _: Resource<Headers>) -> Result<Resource<OutgoingRequest>> {
        disabled!(Feature::WasiHttp)
    }

    fn body(&mut self, _: Resource<OutgoingRequest>) -> Result<Result<Resource<OutgoingBody>, ()>> {
        disabled!(Feature::WasiHttp)
    }

    fn method(&mut self, _: Resource<OutgoingRequest>) -> Result<Method> {
        disabled!(Feature::WasiHttp)
    }

    fn set_method(&mut self, _: Resource<OutgoingRequest>, _: Method) -> Result<Result<(), ()>> {
        disabled!(Feature::WasiHttp)
    }

    fn path_with_query(&mut self, _: Resource<OutgoingRequest>) -> Result<Option<String>> {
        disabled!(Feature::WasiHttp)
    }

    fn set_path_with_query(
        &mut self,
        _: Resource<OutgoingRequest>,
        _: Option<String>,
    ) -> Result<Result<(), ()>> {
        disabled!(Feature::WasiHttp)
    }

    fn scheme(&mut self, _: Resource<OutgoingRequest>) -> Result<Option<Scheme>> {
        disabled!(Feature::WasiHttp)
    }

    fn set_scheme(
        &mut self,
        _: Resource<OutgoingRequest>,
        _: Option<Scheme>,
    ) -> Result<Result<(), ()>> {
        disabled!(Feature::WasiHttp)
    }

    fn authority(&mut self, _: Resource<OutgoingRequest>) -> Result<Option<String>> {
        disabled!(Feature::WasiHttp)
    }

    fn set_authority(
        &mut self,
        _: Resource<OutgoingRequest>,
        _: Option<String>,
    ) -> Result<Result<(), ()>> {
        disabled!(Feature::WasiHttp)
    }

    fn headers(&mut self, _: Resource<OutgoingRequest>) -> Result<Resource<Headers>> {
        disabled!(Feature::WasiHttp)
    }

    fn drop(&mut self, _: Resource<OutgoingRequest>) -> Result<()> {
        disabled!(Feature::WasiHttp)
    }
}

impl<S> HostOutgoingResponse for State<S>
where
    S: StateMap,
{
    fn new(&mut self, _: Resource<Headers>) -> Result<Resource<OutgoingResponse>> {
        disabled!(Feature::WasiHttp)
    }

    fn status_code(&mut self, _: Resource<OutgoingResponse>) -> Result<StatusCode> {
        disabled!(Feature::WasiHttp)
    }

    fn set_status_code(
        &mut self,
        _: Resource<OutgoingResponse>,
        _: StatusCode,
    ) -> Result<Result<(), ()>> {
        disabled!(Feature::WasiHttp)
    }

    fn headers(&mut self, _: Resource<OutgoingResponse>) -> Result<Resource<Headers>> {
        disabled!(Feature::WasiHttp)
    }

    fn body(
        &mut self,
        _: Resource<OutgoingResponse>,
    ) -> Result<Result<Resource<OutgoingBody>, ()>> {
        disabled!(Feature::WasiHttp)
    }

    fn drop(&mut self, _: Resource<OutgoingResponse>) -> Result<()> {
        disabled!(Feature::WasiHttp)
    }
}

impl<S> HostRequestOptions for State<S>
where
    S: StateMap,
{
    fn new(&mut self) -> Result<Resource<RequestOptions>> {
        disabled!(Feature::WasiHttp)
    }

    fn connect_timeout(&mut self, _: Resource<RequestOptions>) -> Result<Option<Duration>> {
        disabled!(Feature::WasiHttp)
    }

    fn set_connect_timeout(
        &mut self,
        _: Resource<RequestOptions>,
        _: Option<Duration>,
    ) -> Result<Result<(), ()>> {
        disabled!(Feature::WasiHttp)
    }

    fn first_byte_timeout(&mut self, _: Resource<RequestOptions>) -> Result<Option<Duration>> {
        disabled!(Feature::WasiHttp)
    }

    fn set_first_byte_timeout(
        &mut self,
        _: Resource<RequestOptions>,
        _: Option<Duration>,
    ) -> Result<Result<(), ()>> {
        disabled!(Feature::WasiHttp)
    }

    fn between_bytes_timeout(&mut self, _: Resource<RequestOptions>) -> Result<Option<Duration>> {
        disabled!(Feature::WasiHttp)
    }

    fn set_between_bytes_timeout(
        &mut self,
        _: Resource<RequestOptions>,
        _: Option<Duration>,
    ) -> Result<Result<(), ()>> {
        disabled!(Feature::WasiHttp)
    }

    fn drop(&mut self, _: Resource<RequestOptions>) -> Result<()> {
        disabled!(Feature::WasiHttp)
    }
}

impl<S> HostResponseOutparam for State<S>
where
    S: StateMap,
{
    fn send_informational(
        &mut self,
        _: Resource<ResponseOutparam>,
        _: u16,
        _: Resource<Headers>,
    ) -> Result<Result<(), ErrorCode>> {
        disabled!(Feature::WasiHttp)
    }

    fn set(
        &mut self,
        _: Resource<ResponseOutparam>,
        _: Result<Resource<OutgoingResponse>, ErrorCode>,
    ) -> Result<()> {
        disabled!(Feature::WasiHttp)
    }

    fn drop(&mut self, _: Resource<ResponseOutparam>) -> Result<()> {
        disabled!(Feature::WasiHttp)
    }
}
