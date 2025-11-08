use std::{borrow::Cow, io, time::Duration};

use futures::{StreamExt, stream::FusedStream};
use rdkafka::{
    ClientConfig, Message,
    consumer::{Consumer, StreamConsumer},
    producer::{FutureProducer, FutureRecord},
};
use wasm_direct_async_runtime::{fd::AsAnyFd, ops, pipe};
use wasm_direct_plugin_sdk::broker::{
    BrokerProperties, Channel, ConnectOptions, models::UniqueAddr,
};

fn parse_kafka_topic(uaddr: &UniqueAddr) -> String {
    let kind = uaddr.kind();
    let format = uaddr.format();
    let namespace = uaddr.namespace();
    let name = uaddr.name().unwrap_or("_");
    format!("{kind}.{format}.{namespace}.{name}")
}

struct AsyncRuntime;

impl ::rdkafka::util::AsyncRuntime for AsyncRuntime {
    type Delay = ops::Sleep<'static>;

    #[inline]
    fn spawn<T>(task: T)
    where
        T: Future<Output = ()> + Send + 'static,
    {
        ops::spawn_local_anonymous(task)
    }

    #[inline]
    fn delay_for(duration: Duration) -> Self::Delay {
        ops::sleep(duration)
    }
}

#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(::clap::Parser))]
#[cfg_attr(feature = "clap", group(skip))]
pub struct Builder {
    #[cfg_attr(feature = "clap", arg(long, env = "KAFKA_BOOTSTRAP_SERVER"))]
    kafka_bootstrap_servers: String,

    #[cfg_attr(feature = "clap", arg(long, env = "KAFKA_TOPIC", default_value = "*"))]
    kafka_topic: String,
}

impl ::wasm_direct_plugin_sdk::builder::Builder for Builder {
    type Target = Plugin;

    async fn build(self) -> io::Result<Self::Target> {
        Ok(Self::Target {
            builder: self.clone(),
        })
    }
}

#[derive(Debug)]
pub struct Plugin {
    builder: Builder,
}

impl ::wasm_direct_plugin_sdk::broker::Broker for Plugin {
    type Properties<'a> = BrokerProperties<'a>;

    async fn connect(&self, uaddr: UniqueAddr, options: &ConnectOptions) -> io::Result<Channel> {
        debug_assert_eq!(uaddr.protocol(), "kafka", "Invalid protocol");
        let Self {
            builder:
                Builder {
                    kafka_bootstrap_servers: bootstrap_servers,
                    kafka_topic: _,
                },
        } = self;
        let ConnectOptions { src, sink } = *options;

        let src = if src {
            let topic = parse_kafka_topic(&uaddr);
            let group_id = uaddr.namespace();

            let offset = if uaddr.stateful() {
                "earliest"
            } else {
                "latest"
            };

            #[cfg(feature = "tracing")]
            ::tracing::debug!("Kafka topic as source: {topic}");

            let consumer: StreamConsumer<_, AsyncRuntime> = ClientConfig::new()
                .set("auto.commit.interval.ms", "2000")
                .set("auto.offset.reset", offset)
                .set("bootstrap.servers", bootstrap_servers)
                .set("enable.auto.commit", "true")
                .set("group.id", group_id)
                .set("session.timeout.ms", "6000")
                .create()
                .map_err(|error| {
                    let kind = io::ErrorKind::InvalidInput;
                    io::Error::new(kind, error)
                })?;

            #[cfg(feature = "tracing")]
            ::tracing::debug!("Subscribe to a kafka topic: {topic}");

            consumer.subscribe(&[&topic]).map_err(io::Error::other)?;

            let (tx, rx) = pipe::pipe2(None);
            ops::spawn_local_anonymous(async move {
                let mut stream = consumer.stream();
                while let Some(result) = stream.next().await {
                    let record = match result {
                        Ok(record) => record,
                        Err(error) => {
                            #[cfg(feature = "tracing")]
                            ::tracing::error!("kafka broker src error: {error}");

                            let _ = error;
                            break;
                        }
                    };
                    let payload = match record.payload() {
                        Some(payload) => payload,
                        None => continue,
                    };

                    match tx.send(payload).await {
                        Ok(_) => continue,
                        Err(error) => {
                            #[cfg(feature = "tracing")]
                            ::tracing::warn!("kafka broker src pipe error: {error}");

                            let _ = error;
                            continue;
                        }
                    }
                }
            });
            Some(rx.as_any_fd())
        } else {
            None
        };
        let sink = if sink {
            let topic = parse_kafka_topic(&uaddr);

            #[cfg(feature = "tracing")]
            ::tracing::debug!("Kafka topic as sink: {topic}");

            let producer: FutureProducer<_, AsyncRuntime> = ClientConfig::new()
                .set("bootstrap.servers", bootstrap_servers)
                .set("message.timeout.ms", "6000")
                .create()
                .map_err(|error| {
                    let kind = io::ErrorKind::InvalidInput;
                    io::Error::new(kind, error)
                })?;

            let (tx, rx) = pipe::pipe2(None);
            ops::spawn_local_anonymous(async move {
                let mut buf = Vec::with_capacity(rx.capacity() as _);
                loop {
                    buf.clear();
                    let payload = match rx.next(&mut buf).await {
                        Ok(0) => break, // EOF
                        Ok(len) => &buf[..(len as _)],
                        Err(error) => {
                            #[cfg(feature = "tracing")]
                            ::tracing::error!("kafka broker sink pipe error: {error}");

                            let _ = error;
                            break;
                        }
                    };
                    let record = FutureRecord::<(), _>::to(&topic).payload(payload);

                    let timeout = Duration::from_millis(0); // disabled
                    match producer.send(record, timeout).await {
                        Ok(_) => continue,
                        Err((error, _)) => {
                            #[cfg(feature = "tracing")]
                            ::tracing::warn!("kafka broker sink error: {error}");

                            let _ = error;
                            continue;
                        }
                    }
                }
            });
            Some(tx.as_any_fd())
        } else {
            None
        };

        Ok(Channel::builder(uaddr).src(src).sink(sink).build())
    }

    #[inline]
    fn properties(&self) -> Self::Properties<'_> {
        Self::Properties {
            connect: Some(true),
            persistent: Some(true),
            protocol: Some(Cow::Borrowed("kafka")),
            sink: Some(true),
            src: Some(true),
            stream: Some(true),
            subscribe: Some(true),
            versioning: Some(false),
        }
    }

    async fn subscribe(&self) -> impl FusedStream<Item = io::Result<Channel>> + Send {
        // let Self {
        //     builder:
        //         Builder {
        //             kafka_bootstrap_servers: bootstrap_servers,
        //             kafka_topic: topic,
        //         },
        // } = self;

        // TODO: To be implemented!
        ::futures::stream::empty()
    }
}
