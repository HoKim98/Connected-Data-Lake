use wasm_direct_bindgen_abi_wasmtime::bindings::wasi::sockets::udp::*;
use wasmtime::{Result, component::Resource};

use crate::{
    disabled,
    feature::Feature,
    state::{State, StateMap},
};

impl<S> Host for State<S> where S: StateMap {}

impl<S> HostIncomingDatagramStream for State<S>
where
    S: StateMap,
{
    fn receive(
        &mut self,
        _: Resource<IncomingDatagramStream>,
        _: u64,
    ) -> Result<Result<wasmtime::component::__internal::Vec<IncomingDatagram>, ErrorCode>> {
        disabled!(Feature::WasiSockets)
    }

    fn subscribe(&mut self, _: Resource<IncomingDatagramStream>) -> Result<Resource<Pollable>> {
        disabled!(Feature::WasiSockets)
    }

    fn drop(&mut self, _: Resource<IncomingDatagramStream>) -> Result<()> {
        disabled!(Feature::WasiSockets)
    }
}

impl<S> HostOutgoingDatagramStream for State<S>
where
    S: StateMap,
{
    fn check_send(
        &mut self,
        _: Resource<OutgoingDatagramStream>,
    ) -> Result<Result<u64, ErrorCode>> {
        disabled!(Feature::WasiSockets)
    }

    fn send(
        &mut self,
        _: Resource<OutgoingDatagramStream>,
        _: wasmtime::component::__internal::Vec<OutgoingDatagram>,
    ) -> Result<Result<u64, ErrorCode>> {
        disabled!(Feature::WasiSockets)
    }

    fn subscribe(&mut self, _: Resource<OutgoingDatagramStream>) -> Result<Resource<Pollable>> {
        disabled!(Feature::WasiSockets)
    }

    fn drop(&mut self, _: Resource<OutgoingDatagramStream>) -> Result<()> {
        disabled!(Feature::WasiSockets)
    }
}

impl<S> HostUdpSocket for State<S>
where
    S: StateMap,
{
    fn start_bind(
        &mut self,
        _: Resource<UdpSocket>,
        _: Resource<Network>,
        _: IpSocketAddress,
    ) -> Result<Result<(), ErrorCode>> {
        disabled!(Feature::WasiSockets)
    }

    fn finish_bind(&mut self, _: Resource<UdpSocket>) -> Result<Result<(), ErrorCode>> {
        disabled!(Feature::WasiSockets)
    }

    fn stream(
        &mut self,
        _: Resource<UdpSocket>,
        _: Option<IpSocketAddress>,
    ) -> Result<
        Result<
            (
                Resource<IncomingDatagramStream>,
                Resource<OutgoingDatagramStream>,
            ),
            ErrorCode,
        >,
    > {
        disabled!(Feature::WasiSockets)
    }

    fn local_address(
        &mut self,
        _: Resource<UdpSocket>,
    ) -> Result<Result<IpSocketAddress, ErrorCode>> {
        disabled!(Feature::WasiSockets)
    }

    fn remote_address(
        &mut self,
        _: Resource<UdpSocket>,
    ) -> Result<Result<IpSocketAddress, ErrorCode>> {
        disabled!(Feature::WasiSockets)
    }

    #[doc = " Whether this is a IPv4 or IPv6 socket."]
    #[doc = " "]
    #[doc = " Equivalent to the SO_DOMAIN socket option."]
    fn address_family(&mut self, _: Resource<UdpSocket>) -> Result<IpAddressFamily> {
        disabled!(Feature::WasiSockets)
    }

    fn unicast_hop_limit(&mut self, _: Resource<UdpSocket>) -> Result<Result<u8, ErrorCode>> {
        disabled!(Feature::WasiSockets)
    }

    fn set_unicast_hop_limit(
        &mut self,
        _: Resource<UdpSocket>,
        _: u8,
    ) -> Result<Result<(), ErrorCode>> {
        disabled!(Feature::WasiSockets)
    }

    fn receive_buffer_size(&mut self, _: Resource<UdpSocket>) -> Result<Result<u64, ErrorCode>> {
        disabled!(Feature::WasiSockets)
    }

    fn set_receive_buffer_size(
        &mut self,
        _: Resource<UdpSocket>,
        _: u64,
    ) -> Result<Result<(), ErrorCode>> {
        disabled!(Feature::WasiSockets)
    }

    fn send_buffer_size(&mut self, _: Resource<UdpSocket>) -> Result<Result<u64, ErrorCode>> {
        disabled!(Feature::WasiSockets)
    }

    fn set_send_buffer_size(
        &mut self,
        _: Resource<UdpSocket>,
        _: u64,
    ) -> Result<Result<(), ErrorCode>> {
        disabled!(Feature::WasiSockets)
    }

    fn subscribe(&mut self, _: Resource<UdpSocket>) -> Result<Resource<Pollable>> {
        disabled!(Feature::WasiSockets)
    }

    fn drop(&mut self, _: Resource<UdpSocket>) -> Result<()> {
        disabled!(Feature::WasiSockets)
    }
}
