use wasm_direct_bindgen_abi_wasmtime::bindings::wasi::sockets::tcp::*;
use wasm_direct_plugin_sdk::Plugin;
use wasmtime::{Result, component::Resource};

use crate::{disabled, feature::Feature, state::State};

impl<P> Host for State<P> where P: Plugin {}

impl<P> HostTcpSocket for State<P>
where
    P: Plugin,
{
    fn start_bind(
        &mut self,
        _: Resource<TcpSocket>,
        _: Resource<Network>,
        _: IpSocketAddress,
    ) -> Result<Result<(), ErrorCode>> {
        disabled!(Feature::WasiSockets)
    }

    fn finish_bind(&mut self, _: Resource<TcpSocket>) -> Result<Result<(), ErrorCode>> {
        disabled!(Feature::WasiSockets)
    }

    fn start_connect(
        &mut self,
        _: Resource<TcpSocket>,
        _: Resource<Network>,
        _: IpSocketAddress,
    ) -> Result<Result<(), ErrorCode>> {
        disabled!(Feature::WasiSockets)
    }

    fn finish_connect(
        &mut self,
        _: Resource<TcpSocket>,
    ) -> Result<Result<(Resource<InputStream>, Resource<OutputStream>), ErrorCode>> {
        disabled!(Feature::WasiSockets)
    }

    fn start_listen(&mut self, _: Resource<TcpSocket>) -> Result<Result<(), ErrorCode>> {
        disabled!(Feature::WasiSockets)
    }

    fn finish_listen(&mut self, _: Resource<TcpSocket>) -> Result<Result<(), ErrorCode>> {
        disabled!(Feature::WasiSockets)
    }

    fn accept(
        &mut self,
        _: Resource<TcpSocket>,
    ) -> Result<
        Result<
            (
                Resource<TcpSocket>,
                Resource<InputStream>,
                Resource<OutputStream>,
            ),
            ErrorCode,
        >,
    > {
        disabled!(Feature::WasiSockets)
    }

    fn local_address(
        &mut self,
        _: Resource<TcpSocket>,
    ) -> Result<Result<IpSocketAddress, ErrorCode>> {
        disabled!(Feature::WasiSockets)
    }

    fn remote_address(
        &mut self,
        _: Resource<TcpSocket>,
    ) -> Result<Result<IpSocketAddress, ErrorCode>> {
        disabled!(Feature::WasiSockets)
    }

    fn is_listening(&mut self, _: Resource<TcpSocket>) -> Result<bool> {
        disabled!(Feature::WasiSockets)
    }

    fn address_family(&mut self, _: Resource<TcpSocket>) -> Result<IpAddressFamily> {
        disabled!(Feature::WasiSockets)
    }

    fn set_listen_backlog_size(
        &mut self,
        _: Resource<TcpSocket>,
        _: u64,
    ) -> Result<Result<(), ErrorCode>> {
        disabled!(Feature::WasiSockets)
    }

    fn keep_alive_enabled(&mut self, _: Resource<TcpSocket>) -> Result<Result<bool, ErrorCode>> {
        disabled!(Feature::WasiSockets)
    }

    fn set_keep_alive_enabled(
        &mut self,
        _: Resource<TcpSocket>,
        _: bool,
    ) -> Result<Result<(), ErrorCode>> {
        disabled!(Feature::WasiSockets)
    }

    fn keep_alive_idle_time(
        &mut self,
        _: Resource<TcpSocket>,
    ) -> Result<Result<Duration, ErrorCode>> {
        disabled!(Feature::WasiSockets)
    }

    fn set_keep_alive_idle_time(
        &mut self,
        _: Resource<TcpSocket>,
        _: Duration,
    ) -> Result<Result<(), ErrorCode>> {
        disabled!(Feature::WasiSockets)
    }

    fn keep_alive_interval(
        &mut self,
        _: Resource<TcpSocket>,
    ) -> Result<Result<Duration, ErrorCode>> {
        disabled!(Feature::WasiSockets)
    }

    fn set_keep_alive_interval(
        &mut self,
        _: Resource<TcpSocket>,
        _: Duration,
    ) -> Result<Result<(), ErrorCode>> {
        disabled!(Feature::WasiSockets)
    }

    fn keep_alive_count(&mut self, _: Resource<TcpSocket>) -> Result<Result<u32, ErrorCode>> {
        disabled!(Feature::WasiSockets)
    }

    fn set_keep_alive_count(
        &mut self,
        _: Resource<TcpSocket>,
        _: u32,
    ) -> Result<Result<(), ErrorCode>> {
        disabled!(Feature::WasiSockets)
    }

    fn hop_limit(&mut self, _: Resource<TcpSocket>) -> Result<Result<u8, ErrorCode>> {
        disabled!(Feature::WasiSockets)
    }

    fn set_hop_limit(&mut self, _: Resource<TcpSocket>, _: u8) -> Result<Result<(), ErrorCode>> {
        disabled!(Feature::WasiSockets)
    }

    fn receive_buffer_size(&mut self, _: Resource<TcpSocket>) -> Result<Result<u64, ErrorCode>> {
        disabled!(Feature::WasiSockets)
    }

    fn set_receive_buffer_size(
        &mut self,
        _: Resource<TcpSocket>,
        _: u64,
    ) -> Result<Result<(), ErrorCode>> {
        disabled!(Feature::WasiSockets)
    }

    fn send_buffer_size(&mut self, _: Resource<TcpSocket>) -> Result<Result<u64, ErrorCode>> {
        disabled!(Feature::WasiSockets)
    }

    fn set_send_buffer_size(
        &mut self,
        _: Resource<TcpSocket>,
        _: u64,
    ) -> Result<Result<(), ErrorCode>> {
        disabled!(Feature::WasiSockets)
    }

    fn subscribe(&mut self, _: Resource<TcpSocket>) -> Result<Resource<Pollable>> {
        disabled!(Feature::WasiSockets)
    }

    fn shutdown(
        &mut self,
        _: Resource<TcpSocket>,
        _: ShutdownType,
    ) -> Result<Result<(), ErrorCode>> {
        disabled!(Feature::WasiSockets)
    }

    fn drop(&mut self, _: Resource<TcpSocket>) -> Result<()> {
        disabled!(Feature::WasiSockets)
    }
}
