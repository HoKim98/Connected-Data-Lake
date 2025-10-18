use std::pin::Pin;

use futures::{Stream, future::FusedFuture, stream::FusedStream};

pub type DynFuture<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

pub type DynStream<'a, T> = Pin<Box<dyn Stream<Item = T> + 'a>>;

pub type DynSendFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub type DynSendStream<'a, T> = Pin<Box<dyn Stream<Item = T> + Send + 'a>>;

pub type DynFusedFuture<'a, T> = Pin<Box<dyn FusedFuture<Output = T> + 'a>>;

pub type DynFusedStream<'a, T> = Pin<Box<dyn FusedStream<Item = T> + 'a>>;

pub type DynFusedSendFuture<'a, T> = Pin<Box<dyn FusedFuture<Output = T> + Send + 'a>>;

pub type DynFusedSendStream<'a, T> = Pin<Box<dyn FusedStream<Item = T> + Send + 'a>>;
