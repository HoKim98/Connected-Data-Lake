use std::{io, os::fd::AsFd};

use aya::{Ebpf, programs::SkReuseport};

macro_rules! program_name {
    ($name:literal) => {
        concat!(env!("CARGO_CRATE_NAME"), "_", $name)
    };
}

macro_rules! include_bytes_aligned {
    ($name:literal) => {
        ::aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/", program_name!($name)))
    };
}

pub fn attach_reuseport<T>(socket: T) -> io::Result<()>
where
    T: AsFd,
{
    // Load the BPF code
    let mut ebpf = Ebpf::load(include_bytes_aligned!("reuseport")).map_err(|error| {
        let kind = io::ErrorKind::InvalidInput;
        io::Error::new(kind, error)
    })?;

    // Find the BPF program compiled
    let ingress: &mut SkReuseport = ebpf
        .program_mut(program_name!("reuseport"))
        .ok_or_else(|| {
            let kind = io::ErrorKind::InvalidInput;
            let error = "Cannot find a program";
            io::Error::new(kind, error)
        })?
        .try_into()
        .map_err(|error| {
            let kind = io::ErrorKind::InvalidInput;
            io::Error::new(kind, error)
        })?;

    // Load the program into the kernel
    ingress.load().map_err(|error| {
        let kind = io::ErrorKind::InvalidInput;
        io::Error::new(kind, error)
    })?;

    // Attach the program to the target socket
    ingress.attach(socket).map_err(|error| {
        let kind = io::ErrorKind::InvalidInput;
        io::Error::new(kind, error)
    })?;
    Ok(())
}
