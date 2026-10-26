//! Controller calls and resource-owner replies share an eDMA stream.

use alloc::vec::Vec;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use wasm_direct_core::{error::ErrorKind, result::Result};
use wasm_direct_tls::websocket::{Client, Receiver, Sender};

use super::{
    command::{Call, Resources},
    consts::{CHUNK_BYTES, MESSAGE_BYTES},
};

#[derive(Deserialize, Serialize)]
pub(super) enum Message {
    Call(Call),
    Done(Reply),
}

impl Resources for Channel<'_> {
    async fn call(&mut self, call: Call) -> Result<Value> {
        Channel::call(self, call).await
    }
}

#[derive(Deserialize, Serialize)]
pub(super) enum Reply {
    Value(Value),
    Error(u8),
}

impl From<Result<Value>> for Reply {
    fn from(value: Result<Value>) -> Self {
        match value {
            Ok(value) => Self::Value(value),
            Err(error) => Self::Error(*error.kind() as u8),
        }
    }
}

impl Reply {
    pub(super) fn into_result(self) -> Result<Value> {
        match self {
            Self::Value(value) => Ok(value),
            Self::Error(code) => Err([
                ErrorKind::NotFound,
                ErrorKind::PermissionDenied,
                ErrorKind::ConnectionRefused,
                ErrorKind::ConnectionReset,
                ErrorKind::ConnectionAborted,
                ErrorKind::NotConnected,
                ErrorKind::AddrInUse,
                ErrorKind::AddrNotAvailable,
                ErrorKind::BrokenPipe,
                ErrorKind::AlreadyExists,
                ErrorKind::WouldBlock,
                ErrorKind::InvalidInput,
                ErrorKind::InvalidData,
                ErrorKind::TimedOut,
                ErrorKind::WriteZero,
                ErrorKind::Interrupted,
                ErrorKind::Unsupported,
                ErrorKind::UnexpectedEof,
                ErrorKind::OutOfMemory,
                ErrorKind::Other,
            ]
            .into_iter()
            .find(|kind| *kind as u8 == code)
            .unwrap_or(ErrorKind::Other)
            .into()),
        }
    }
}

pub(super) struct Channel<'a> {
    receiver: Receiver<'a>,
    sender: Sender<'a>,
}

impl<'a> Channel<'a> {
    pub(super) fn new(client: &'a mut Client) -> Self {
        let (receiver, sender) = client.split();
        Self { receiver, sender }
    }

    pub(super) async fn send<T: Serialize>(&self, value: &T) -> Result<()> {
        let bytes = serde_json::to_vec(value)?;
        if bytes.len() > MESSAGE_BYTES {
            return Err(ErrorKind::InvalidInput.into());
        }
        for (index, chunk) in bytes.chunks(CHUNK_BYTES).enumerate() {
            let last = (index + 1) * CHUNK_BYTES >= bytes.len();
            let mut frame = Vec::with_capacity(chunk.len() + 1);
            frame.push(u8::from(last));
            frame.extend_from_slice(chunk);
            self.sender.send(false, &frame).await?;
        }
        Ok(())
    }

    pub(super) async fn recv<T: DeserializeOwned>(&mut self) -> Result<T> {
        let mut bytes = Vec::new();
        loop {
            let frame = self
                .receiver
                .recv_limit(CHUNK_BYTES + 1)
                .await?
                .ok_or(ErrorKind::UnexpectedEof)?;
            let (last, chunk) =
                frame.bytes.split_first().ok_or(ErrorKind::InvalidData)?;
            if frame.text
                || *last > 1
                || chunk.is_empty()
                || bytes.len() + chunk.len() > MESSAGE_BYTES
            {
                return Err(ErrorKind::InvalidData.into());
            }
            bytes.extend_from_slice(chunk);
            if *last == 1 {
                return Ok(serde_json::from_slice(&bytes)?);
            }
        }
    }

    pub(super) async fn call(&mut self, call: Call) -> Result<Value> {
        self.send(&Message::Call(call)).await?;
        self.recv::<Reply>().await?.into_result()
    }
}
