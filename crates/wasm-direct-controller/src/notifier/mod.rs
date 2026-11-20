//! The tray of the controller on the Linux desktop.

mod consts;

use alloc::{string::String, vec::Vec};
use core::pin::pin;

use wasm_direct_core::{
    builtins::{pipe, process},
    clap::{Arg, ArgAction, ArgMatches, Command},
    fd::RawFd,
    futures::future::{Either, select},
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};
use wasm_direct_dbus::{bus::Bus, message::Message};

use self::consts::{
    ABOUT, ABOUT_TEXT, ABOUT_TO_SHOW, ADD_MATCH, BOOLEAN, BUS, BUS_ENV, BUS_ID,
    BUS_PATH, BYTE, CHILDREN, CLICKED, CLOSED, CONSOLE, DICTIONARY, ENV, EVENT,
    EXPIRE, GET, GET_ALL, GET_GROUP, GET_LAYOUT, GROUP, ICON, ID, INVALID_ARGS,
    ITEM, ITEM_LAYOUT, ITEM_PROPERTIES, LABEL, LAYOUT, MATCH, MENU,
    MENU_INTERFACE, MENU_ITEMS, MENU_PROPERTIES, NAME, NOTHING, NOTIFICATIONS,
    NOTIFY, NOTIFY_SIGNATURE, OPEN, OPENER, OWNER_CHANGED, PROPERTIES, QUEUE,
    REGISTER, REPLACES, REVISION, ROOT, RUNNING, STOP, STRING, STRUCTURE,
    SUBMENU, TRUE, UINT32, UNKNOWN_METHOD, UNKNOWN_PROPERTY, UPDATE, VARIANT,
    WATCHER, WORD, WORKING,
};

// 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱 환경에서는 트레이
// 아이콘을 가져야 한다. 트레이 메뉴는 "Open" (콘솔 열기), "About", "Stop" 을
// 순서대로 두어야 한다. About 창 등 트레이 일체를 영어로 작성한다." and "니놈
// 새끼는 영구히 작업을 멈추거나 블로킹 이지랄 할 권한이 없다."
/// The tray of the controller on the Linux desktop: the item of the
/// controller in the tray of the desktop (the StatusNotifierItem of the
/// freedesktop.org desktops) with its menu "Open", "About" and "Stop" in
/// that order (the dbusmenu of the item), served over the session bus of
/// D-Bus by one owner task whose every wait is an eDMA read of its bus or of
/// its stop, so the controller at rest spends zero CPU on it: "Open" shows
/// the console in the browser of the desktop through the process start of
/// wasm-direct-core, "About" shows the About notification of the desktop,
/// and "Stop" hands the root owner `Ok(())`, the stop of the controller.
pub struct Notifier {
    queue: TypedPipe2<Option<()>>,
    address: String,
}

impl Notifier {
    /// Adds the switch `--tray` of the subsystem and the address of the
    /// session bus `--tray-bus`, each also taken from its environment value
    /// (`WASM_DIRECT_CONTROLLER_TRAY`, `DBUS_SESSION_BUS_ADDRESS`), to the
    /// Clap command.
    pub fn switch(command: Command) -> Command {
        let switch = Arg::new(ID).long(ID).env(ENV).action(ArgAction::SetTrue);
        let bus = Arg::new(BUS_ID).long(BUS_ID).env(BUS_ENV);
        command.arg(switch).arg(bus)
    }

    /// Opens the pipe of the tray owner through one eDMA work when the
    /// switch stands in `switches`, else answers `None`.
    pub async fn open(switches: &ArgMatches) -> Result<Option<Self>> {
        if !switches.get_flag(ID) {
            return Ok(None);
        }
        let address = switches.get_one::<String>(BUS_ID);
        let address = address.cloned().unwrap_or_default();
        let queue = pipe::pipe2(QUEUE).await?;
        Ok(Some(Self { queue, address }))
    }

    /// The stop of the tray owner, for the end of the controller through
    /// another stop.
    pub fn stop(&self) -> impl Future<Output = Result<()>> + use<> {
        let queue = self.queue.tx.detach();
        async move { queue.send(None).await }
    }

    // 교시: "제거 과정엔 종료 과정이 당연히 포함된다."
    /// Serves the item until the stop, then closes the connection to the
    /// bus and the pipe inside the work of the owner.
    pub async fn run(self, root: TypedTx<Result<()>, RawFd>) -> Result<()> {
        let served = self.serve(root).await;
        let closed = self.queue.rx.close().await;
        served.and(closed).and(self.queue.tx.close().await)
    }

    /// Connects to the session bus, hands the watcher the item and waits on
    /// the eDMA reads of the bus and of the stop: each message of the bus
    /// takes its answer, and the stop closes the connection, so the item
    /// leaves the tray. A bus that stays unopened or ends ahead of the stop
    /// hands its fault to the root owner, and the owner then waits for its
    /// stop.
    async fn serve(&self, root: TypedTx<Result<()>, RawFd>) -> Result<()> {
        let mut stopped = pin!(self.queue.rx.next());
        let mut bus = match Self::register(&self.address).await {
            Ok(bus) => bus,
            Err(error) => {
                let sent = root.send(Err(error)).await;
                return sent.and(stopped.await.map(drop));
            }
        };
        let mut openers = Vec::new();
        let served = loop {
            let read = match select(pin!(bus.next()), stopped.as_mut()).await {
                Either::Left((read, _)) => read,
                Either::Right((stopped, _)) => break stopped.map(drop),
            };
            let answered = match read {
                Ok(message) => {
                    let openers = &mut openers;
                    Self::answer(&mut bus, message, &root, openers).await
                }
                Err(error) => Err(error),
            };
            if let Err(error) = answered {
                let sent = root.send(Err(error)).await;
                break sent.and(stopped.as_mut().await.map(drop));
            }
        };
        served.and(bus.close().await)
    }

    /// Connects to the bus of `address`, asks the bus for each new owner of
    /// the name of the watcher, and hands the watcher the item.
    async fn register(address: &str) -> Result<Bus> {
        let mut bus = Bus::open(address).await?;
        let mut rule = Message::call(BUS, BUS_PATH, BUS, ADD_MATCH, STRING);
        rule.string(MATCH);
        bus.call(&rule).await?;
        Self::announce(&mut bus).await?;
        Ok(bus)
    }

    /// Hands the watcher the unique name of the connection, whose item the
    /// watcher finds at its known path; the answer of the watcher reaches
    /// `answer` in its turn, so a watcher that asks the properties of the
    /// item ahead of its answer meets an item that serves them, and a tray
    /// of the desktop that has yet to start takes the item when its watcher
    /// takes the name.
    async fn announce(bus: &mut Bus) -> Result<()> {
        let (name, path, interface) = WATCHER;
        let mut item = Message::call(name, path, interface, REGISTER, STRING);
        item.string(bus.name());
        bus.send(&item).await.map(drop)
    }

    /// Answers the message `call` of the bus: a new owner of the name of the
    /// watcher takes the item again; the properties of the item and of its
    /// menu, the layout of the menu, its opening and its clicks take their
    /// replies, a click on a menu item acts, a call whose arguments stand
    /// out of its signature takes the error of invalid arguments, and every
    /// other call takes the error of an unknown method; only a fault of the
    /// bus itself ends the owner. Replies to the messages of the tray end
    /// here. `openers` holds the handles of the openers of "Open".
    async fn answer(
        bus: &mut Bus,
        mut call: Message,
        root: &TypedTx<Result<()>, RawFd>,
        openers: &mut Vec<u64>,
    ) -> Result<()> {
        if call.sender() == BUS && call.member() == OWNER_CHANGED {
            let owner = call.read_string().and(call.read_string());
            if owner
                .and(call.read_string())
                .is_ok_and(|owner| !owner.is_empty())
            {
                return Self::announce(bus).await;
            }
            return Ok(());
        }
        if !call.expects_reply() {
            return Ok(());
        }
        let interface = String::from(call.interface());
        let member = String::from(call.member());
        let properties: &[(&str, &str, &str)] = match call.path() {
            ITEM => &ITEM_PROPERTIES,
            MENU => &MENU_PROPERTIES,
            _ => &[],
        };
        let reply = match (interface.as_str(), member.as_str()) {
            (PROPERTIES, GET) => {
                let Ok(name) = call.read_string().and(call.read_string())
                else {
                    return bus.send(&call.error(INVALID_ARGS)).await.map(drop);
                };
                match properties.iter().find(|(key, ..)| *key == name) {
                    Some((_, kind, value)) => {
                        let mut reply = call.reply(VARIANT);
                        variant(&mut reply, kind, value);
                        reply
                    }
                    None => call.error(UNKNOWN_PROPERTY),
                }
            }
            (PROPERTIES, GET_ALL) => {
                let mut reply = call.reply(DICTIONARY);
                reply.array(STRUCTURE, |reply| {
                    for (key, kind, value) in properties {
                        reply.structure().string(key);
                        variant(reply, kind, value);
                    }
                });
                reply
            }
            (MENU_INTERFACE, GET_LAYOUT) => {
                let mut reply = call.reply(LAYOUT);
                reply.uint32(REVISION).structure().int32(ROOT);
                reply.array(STRUCTURE, |reply| {
                    reply.structure().string(CHILDREN);
                    variant(reply, STRING, SUBMENU);
                });
                reply.array(BYTE, |reply| {
                    for (id, label) in MENU_ITEMS {
                        reply.signature(ITEM_LAYOUT).structure().int32(id);
                        labelled(reply, label);
                        reply.array(BYTE, |_| {});
                    }
                });
                reply
            }
            (MENU_INTERFACE, GET_GROUP) => {
                let mut reply = call.reply(GROUP);
                reply.array(STRUCTURE, |reply| {
                    for (id, label) in MENU_ITEMS {
                        reply.structure().int32(id);
                        labelled(reply, label);
                    }
                });
                reply
            }
            (MENU_INTERFACE, ABOUT_TO_SHOW) => {
                let mut reply = call.reply(BOOLEAN);
                reply.boolean(UPDATE);
                reply
            }
            (MENU_INTERFACE, EVENT) => {
                let (Ok(id), Ok(event)) =
                    (call.read_int32(), call.read_string())
                else {
                    return bus.send(&call.error(INVALID_ARGS)).await.map(drop);
                };
                bus.send(&call.reply(NOTHING)).await?;
                if event != CLICKED {
                    return Ok(());
                }
                return Self::act(bus, id, root, openers).await;
            }
            _ => call.error(UNKNOWN_METHOD),
        };
        bus.send(&reply).await.map(drop)
    }

    /// Acts on a click on the menu item `id`: "Open" shows the console in
    /// the browser of the desktop; "About" hands the notifications of the
    /// desktop the About notification; "Stop" hands the root owner its stop.
    async fn act(
        bus: &mut Bus,
        id: i32,
        root: &TypedTx<Result<()>, RawFd>,
        openers: &mut Vec<u64>,
    ) -> Result<()> {
        match id {
            OPEN => {
                if let Err(error) = Self::console(openers).await {
                    ::wasm_direct_core::tracing::warn!(
                        "failed to open the console: {error}"
                    );
                }
                Ok(())
            }
            ABOUT => {
                let (name, path, interface) = NOTIFICATIONS;
                let mut about = Message::call(
                    name,
                    path,
                    interface,
                    NOTIFY,
                    NOTIFY_SIGNATURE,
                );
                about
                    .string(NAME)
                    .uint32(REPLACES)
                    .string(ICON)
                    .string(NAME);
                about.string(ABOUT_TEXT).array(WORD, |_| {});
                about.array(STRUCTURE, |_| {}).int32(EXPIRE);
                bus.send(&about).await.map(drop)
            }
            STOP => root.send(Ok(())).await,
            _ => Ok(()),
        }
    }

    // 교시: "트레이 메뉴는 "Open" (콘솔 열기)" and "모든 I/O 와 프로세스 작업은
    // 오직 eDMA 를 통해서만 가능하고, 예외는 없다."
    /// Shows the console in the browser of the desktop: the opener starts
    /// with the console as its one argument through the process start of
    /// wasm-direct-core, hands the address to the browser and ends. The
    /// process of wasm-direct-core keeps the end of each child until its
    /// release, and a running one stays, so `openers` keeps each handle and
    /// each later "Open" first asks the status of each and releases each
    /// that ended, with zero waits.
    async fn console(openers: &mut Vec<u64>) -> Result<()> {
        let mut running = Vec::with_capacity(openers.len() + 1);
        for opener in openers.drain(..) {
            let status = process::status(opener).await;
            let ended = status.is_ok_and(|status| status != RUNNING);
            if !ended || process::release(opener).await.is_err() {
                running.push(opener);
            }
        }
        let opener =
            process::spawn(OPENER, &[CONSOLE], WORKING, CLOSED, CLOSED);
        running.push(opener.await?);
        *openers = running;
        Ok(())
    }
}

/// Writes the variant of the type code `kind` and of the value `value` into
/// `message`.
fn variant(message: &mut Message, kind: &str, value: &str) {
    message.signature(kind);
    match kind {
        BOOLEAN => message.boolean(value == TRUE),
        UINT32 => message.uint32(value.parse().unwrap_or_default()),
        _ => message.string(value),
    };
}

/// Writes the properties of a menu item, its label `label`, into `message`.
fn labelled(message: &mut Message, label: &str) {
    message.array(STRUCTURE, |message| {
        message.structure().string(LABEL);
        variant(message, STRING, label);
    });
}

#[cfg(test)]
mod cases {
    use wasm_direct_core::{
        RuntimeBuilder, builtins::pipe, clap::Command, default::TryDefault,
        futures::future::join, pipe::TypedPipe2, result::Result,
    };
    use wasm_direct_dbus::{bus::Bus, message::Message};

    use super::{
        Notifier,
        consts::{
            BUS, BUS_PATH, CLICKED, GET, GET_ALL, GET_LAYOUT, ID, INVALID_ARGS,
            ITEM, MENU, MENU_INTERFACE, PROPERTIES, REGISTER, STOP, STRING,
            UNKNOWN_METHOD, UNKNOWN_PROPERTY, WATCHER,
        },
    };

    /// The interface of the item.
    const INTERFACE: &str = "org.kde.StatusNotifierItem";

    /// The session bus of the user of the case.
    const SESSION: &str = "unix:path=/run/user/1001/bus";

    /// The case owns the name of the watcher, so the tray hands it the
    /// item; the item answers its properties, an absent property, a call
    /// out of its signature and an unknown method each with its error, and
    /// the layout of its menu, a click on "Stop" hands the root
    /// owner its stop, and the tray ends at its stop.
    #[test]
    fn the_watcher_reaches_the_tray() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let mut watcher = Bus::open(SESSION).await.unwrap();
            let mut own =
                Message::call(BUS, BUS_PATH, BUS, "RequestName", "su");
            own.string(WATCHER.0).uint32(4);
            let mut owned = watcher.call(&own).await.unwrap();
            assert_eq!(owned.read_int32().unwrap(), 1);
            let command = Notifier::switch(Command::new(ID));
            let switches =
                command.get_matches_from([ID, "--tray", "--tray-bus", SESSION]);
            let root: TypedPipe2<Result<()>> = pipe::pipe2(1).await.unwrap();
            let tray = Notifier::open(&switches).await.unwrap().unwrap();
            let stop = tray.stop();
            let host = async {
                let mut item = loop {
                    let read = watcher.next().await.unwrap();
                    if read.member() == REGISTER {
                        break read;
                    }
                };
                watcher.send(&item.reply("")).await.unwrap();
                let item = item.read_string().unwrap();
                let mut all =
                    Message::call(&item, ITEM, PROPERTIES, GET_ALL, STRING);
                all.string(INTERFACE);
                let all = watcher.call(&all).await.unwrap();
                assert_eq!(all.error_name(), "");
                let mut absent =
                    Message::call(&item, ITEM, PROPERTIES, GET, "ss");
                absent.string(INTERFACE).string("Absent");
                let absent = watcher.call(&absent).await.unwrap();
                assert_eq!(absent.error_name(), UNKNOWN_PROPERTY);
                let mut wrong =
                    Message::call(&item, ITEM, PROPERTIES, GET, "i");
                wrong.int32(1);
                let wrong = watcher.call(&wrong).await.unwrap();
                assert_eq!(wrong.error_name(), INVALID_ARGS);
                let other = Message::call(&item, ITEM, INTERFACE, "Scroll", "");
                let other = watcher.call(&other).await.unwrap();
                assert_eq!(other.error_name(), UNKNOWN_METHOD);
                let mut layout = Message::call(
                    &item,
                    MENU,
                    MENU_INTERFACE,
                    GET_LAYOUT,
                    "iias",
                );
                layout.int32(0).int32(-1).array(4, |_| {});
                let layout = watcher.call(&layout).await.unwrap();
                assert_eq!(layout.error_name(), "");
                let mut click =
                    Message::call(&item, MENU, MENU_INTERFACE, "Event", "isvu");
                click.int32(STOP).string(CLICKED).signature(STRING);
                click.string("").uint32(0);
                let click = watcher.call(&click).await.unwrap();
                assert_eq!(click.error_name(), "");
                root.rx.next().await.unwrap().unwrap();
                stop.await.unwrap();
            };
            let (ended, ()) = join(tray.run(root.tx.detach()), host).await;
            ended.unwrap();
            watcher.close().await.unwrap();
            root.tx.close().await.unwrap();
            root.rx.close().await.unwrap();
        });
    }
}
