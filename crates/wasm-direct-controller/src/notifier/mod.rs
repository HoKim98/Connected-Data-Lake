//! The tray of the controller on the Linux desktop.

mod consts;

use alloc::{format, string::String, vec::Vec};
use core::pin::{Pin, pin};

use wasm_direct_core::{
    builtins::{pipe, process},
    clap::{Arg, ArgAction, ArgMatches, Command},
    error::{ErrorKind, bail},
    fd::RawFd,
    futures::future::{Either, select},
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};
use wasm_direct_dbus::{bus::Bus, message::Message};

use self::consts::{
    ABOUT, ABOUT_TEXT, ABOUT_TO_SHOW, ADD_MATCH, BOOLEAN, BUS, BUS_ENV, BUS_ID,
    BUS_PATH, BYTE, CHILDREN, CLICKED, CLOSED, COLLECT, CONSOLE, DICTIONARY,
    DONE, ENV, EVENT, EXPIRE, GET, GET_ALL, GET_GROUP, GET_LAYOUT, GROUP, ICON,
    ID, INVALID_ARGS, ITEM, ITEM_LAYOUT, ITEM_PROPERTIES, JOB_REMOVED, JOBS,
    LABEL, LAYOUT, MACHINE, MATCH, MENU, MENU_INTERFACE, MENU_ITEMS,
    MENU_PROPERTIES, NAME, NOTHING, NOTIFICATIONS, NOTIFY, NOTIFY_SIGNATURE,
    OPEN, OPENER, OWNER_CHANGED, PROPERTIES, QUEUE, QUIET, REGISTER, REPLACES,
    REVISION, ROOT, RUNNER, RUNNING, STOP, STRING, STRUCTURE, SUBMENU,
    SUBSCRIBE, SYSTEM, SYSTEM_ENV, SYSTEM_ID, SYSTEMD, TRUE, UINT32, UNIT,
    UNKNOWN_METHOD, UNKNOWN_PROPERTY, UPDATE, USER, VARIANT, WATCHER, WORD,
    WORKING,
};

const LOGIN: &str = "org.freedesktop.login1";
const LOGIN_PATH: &str = "/org/freedesktop/login1";
const LOGIN_MANAGER: &str = "org.freedesktop.login1.Manager";
const LOGIN_USER: &str = "org.freedesktop.login1.User";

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
    system_address: String,
    log: TypedTx<String, RawFd>,
}

impl Notifier {
    /// Adds the switch `--tray` of the subsystem and the address of the
    /// session bus `--tray-bus` and the system bus `--tray-system-bus` to
    /// the Clap command. Each also takes its environment value.
    pub fn switch(command: Command) -> Command {
        let switch = Arg::new(ID).long(ID).env(ENV).action(ArgAction::SetTrue);
        let bus = Arg::new(BUS_ID).long(BUS_ID).env(BUS_ENV);
        let system = Arg::new(SYSTEM_ID).long(SYSTEM_ID).env(SYSTEM_ENV);
        command.arg(switch).arg(bus).arg(system)
    }

    /// Opens the pipe of the tray owner through one eDMA work when the
    /// switch stands in `switches`, else answers `None`; each fault line of
    /// the owner goes to the log owner through `log`.
    pub async fn open(
        switches: &ArgMatches,
        log: TypedTx<String, RawFd>,
    ) -> Result<Option<Self>> {
        if !switches.get_flag(ID) {
            return Ok(None);
        }
        let address = switches.get_one::<String>(BUS_ID);
        let address = address.cloned().unwrap_or_default();
        let system_address = switches
            .get_one::<String>(SYSTEM_ID)
            .filter(|address| !address.is_empty())
            .map_or_else(|| String::from(SYSTEM), Clone::clone);
        let queue = pipe::pipe2(QUEUE).await?;
        Ok(Some(Self {
            queue,
            address,
            system_address,
            log,
        }))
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
    /// stop. With no address, the owner follows the user managers.
    async fn serve(&self, root: TypedTx<Result<()>, RawFd>) -> Result<()> {
        let mut stopped = pin!(self.queue.rx.next());
        if self.address.is_empty() {
            return Self::follow(
                &self.system_address,
                &root,
                &self.log,
                stopped,
            )
            .await;
        }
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
                    let (log, openers) = (&self.log, &mut openers);
                    Self::answer(&mut bus, message, &root, log, openers, None)
                        .await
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

    // 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱 환경에서는
    // 트레이 아이콘을 가져야 한다."
    /// Serves the item for the one resident of the system, whose environment
    /// names no session bus: logind lists the logged-in users and their
    /// runtime directories, and the system bus hands the end of each job of
    /// systemd (`JobRemoved` after `Subscribe`), and the session bus of one
    /// user manager takes the item to its end, then the next user manager takes
    /// it. Each wait is the eDMA read of one bus or of the stop. A machine
    /// whose system bus stays unopened holds no desktop, so the owner then
    /// waits for its stop alone, and a system bus that ends opens again.
    /// Each bus that stays unopened or ends hands one line to the log owner
    /// through `log`.
    async fn follow<F>(
        system_address: &str,
        root: &TypedTx<Result<()>, RawFd>,
        log: &TypedTx<String, RawFd>,
        mut stopped: Pin<&mut F>,
    ) -> Result<()>
    where
        F: Future<Output = Result<Option<()>>>,
    {
        let mut openers = Vec::new();
        loop {
            let mut system = match Self::subscribe(system_address).await {
                Ok(system) => system,
                Err(error) => {
                    let line =
                        format!("the tray reached no system bus: {error}");
                    let _ = log.send(line).await;
                    return stopped.await.map(drop);
                }
            };
            let mut session = Self::running(&mut system, log).await;
            let found = loop {
                if let Some(session) = session.take() {
                    break Ok(session);
                }
                let read =
                    match select(pin!(system.next()), stopped.as_mut()).await {
                        Either::Left((read, _)) => read,
                        Either::Right((stopped, _)) => {
                            break Err(Either::Left(stopped));
                        }
                    };
                match read {
                    Ok(mut signal) => {
                        if let Some(user) = started(&mut signal) {
                            session =
                                Self::started_user(&mut system, user, log)
                                    .await;
                        }
                    }
                    Err(error) => break Err(Either::Right(error)),
                }
            };
            let closed = system.close().await;
            let (mut bus, machine) = match (found, closed) {
                (Ok(found), Ok(())) => found,
                (Err(Either::Left(stopped)), closed) => {
                    return stopped.map(drop).and(closed);
                }
                (Ok(_), Err(error)) | (Err(Either::Right(error)), _) => {
                    let line = format!("the tray left the system bus: {error}");
                    let _ = log.send(line).await;
                    continue;
                }
            };
            let ended = loop {
                let read = match select(pin!(bus.next()), stopped.as_mut())
                    .await
                {
                    Either::Left((read, _)) => read,
                    Either::Right((stopped, _)) => break Either::Left(stopped),
                };
                let answered = match read {
                    Ok(message) => {
                        let openers = &mut openers;
                        let machine = Some(machine.as_str());
                        let bus = &mut bus;
                        Self::answer(bus, message, root, log, openers, machine)
                            .await
                    }
                    Err(error) => Err(error),
                };
                if let Err(error) = answered {
                    break Either::Right(error);
                }
            };
            let closed = bus.close().await;
            let ended = match ended {
                Either::Left(stopped) => return stopped.map(drop).and(closed),
                Either::Right(ended) => ended,
            };
            let closed = closed.err();
            let line = format!(
                "the tray left the session bus: {ended}, close {closed:?}"
            );
            let _ = log.send(line).await;
        }
    }

    /// Connects to the system bus and asks it for the end of each job of
    /// systemd, whose signals systemd sends to a connection that subscribes.
    async fn subscribe(address: &str) -> Result<Bus> {
        let mut bus = Bus::open(address).await?;
        let mut rule = Message::call(BUS, BUS_PATH, BUS, ADD_MATCH, STRING);
        rule.string(JOBS);
        bus.call(&rule).await?;
        let (name, path, interface) = SYSTEMD;
        let subscribe =
            Message::call(name, path, interface, SUBSCRIBE, NOTHING);
        bus.call(&subscribe).await.map(drop)?;
        Ok(bus)
    }

    /// Finds the first logged-in user whose session bus takes the item.
    async fn running(
        system: &mut Bus,
        log: &TypedTx<String, RawFd>,
    ) -> Option<(Bus, String)> {
        let call = Message::call(
            LOGIN,
            LOGIN_PATH,
            LOGIN_MANAGER,
            "ListUsers",
            NOTHING,
        );
        let mut reply = system.call(&call).await.ok()?;
        let users = reply
            .read_structures(|reply| {
                let user = reply.read_uint32()?;
                reply.read_string()?;
                Ok((user, reply.read_string()?))
            })
            .ok()?;
        for (user, path) in users {
            if let Some(session) = Self::user(system, user, &path, log).await {
                return Some(session);
            }
        }
        None
    }

    async fn started_user(
        system: &mut Bus,
        user: u32,
        log: &TypedTx<String, RawFd>,
    ) -> Option<(Bus, String)> {
        let mut call =
            Message::call(LOGIN, LOGIN_PATH, LOGIN_MANAGER, "GetUser", UINT32);
        call.uint32(user);
        let path = system.call(&call).await.ok()?.read_string().ok()?;
        Self::user(system, user, &path, log).await
    }

    /// Looks up the runtime directory of the logind user before opening its
    /// bus.
    async fn user(
        system: &mut Bus,
        user: u32,
        path: &str,
        log: &TypedTx<String, RawFd>,
    ) -> Option<(Bus, String)> {
        let runtime = async {
            let mut call = Message::call(LOGIN, path, PROPERTIES, GET, "ss");
            call.string(LOGIN_USER).string("RuntimePath");
            let directory = system.call(&call).await?.read_string_variant()?;
            if !directory.starts_with('/') {
                bail!(
                    InvalidData,
                    "the runtime directory of user {user} is not absolute"
                );
            }
            let directory = directory.trim_end_matches('/');
            let mut address = String::from("unix:path=");
            use core::fmt::Write;
            for byte in directory.bytes() {
                if byte.is_ascii_alphanumeric() || b"/_-.".contains(&byte) {
                    address.push(char::from(byte));
                } else {
                    write!(&mut address, "%{byte:02x}")
                        .map_err(|_| ErrorKind::InvalidData)?;
                }
            }
            address.push_str("/bus");
            Self::register(&address).await
        };
        match runtime.await {
            Ok(bus) => {
                let (head, tail) = MACHINE;
                Some((bus, format!("{head}{user}{tail}")))
            }
            Err(error) => {
                let line = format!(
                    "the tray reached no session bus for user {user}: {error}"
                );
                let _ = log.send(line).await;
                None
            }
        }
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
    /// here. `openers` holds the handles of the openers of "Open", and a
    /// fault of an act hands one line to the log owner through `log`.
    async fn answer(
        bus: &mut Bus,
        mut call: Message,
        root: &TypedTx<Result<()>, RawFd>,
        log: &TypedTx<String, RawFd>,
        openers: &mut Vec<u64>,
        machine: Option<&str>,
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
        let properties: &[(&str, &str, &str)] = match call.path() {
            ITEM => &ITEM_PROPERTIES,
            MENU => &MENU_PROPERTIES,
            _ => &[],
        };
        let reply = match (call.interface(), call.member()) {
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
                return Self::act(bus, id, root, log, openers, machine).await;
            }
            _ => call.error(UNKNOWN_METHOD),
        };
        bus.send(&reply).await.map(drop)
    }

    /// Acts on a click on the menu item `id`: "Open" shows the console in
    /// the browser of the desktop; "About" hands the notifications of the
    /// desktop the About notification; "Stop" hands the root owner its stop.
    /// A fault of "Open" hands one line to the log owner through `log`.
    async fn act(
        bus: &mut Bus,
        id: i32,
        root: &TypedTx<Result<()>, RawFd>,
        log: &TypedTx<String, RawFd>,
        openers: &mut Vec<u64>,
        machine: Option<&str>,
    ) -> Result<()> {
        match id {
            OPEN => {
                if let Err(error) = Self::console(openers, machine).await {
                    let line = format!("failed to open the console: {error}");
                    let _ = log.send(line).await;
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
    /// that ended, with zero waits. With the switch `machine` of a user
    /// manager, `systemd-run` starts the opener in that user manager, which
    /// holds the display of the desktop.
    async fn console(
        openers: &mut Vec<u64>,
        machine: Option<&str>,
    ) -> Result<()> {
        let mut running = Vec::with_capacity(openers.len() + 1);
        for opener in openers.drain(..) {
            let status = process::status(opener).await;
            let ended = status.is_ok_and(|status| status != RUNNING);
            if !ended || process::release(opener).await.is_err() {
                running.push(opener);
            }
        }
        *openers = running;
        let opener = crate::os::system_program(OPENER).await?;
        let id = match machine {
            Some(machine) => {
                let runner = crate::os::system_program(RUNNER).await?;
                let arguments =
                    [USER, machine, COLLECT, QUIET, &opener, CONSOLE];
                process::spawn(&runner, &arguments, WORKING, CLOSED, CLOSED)
                    .await?
            }
            None => {
                process::spawn(&opener, &[CONSOLE], WORKING, CLOSED, CLOSED)
                    .await?
            }
        };
        openers.push(id);
        Ok(())
    }
}

/// The user of the user manager whose start ended in `signal`: the signal
/// `JobRemoved` of systemd for the unit `user@<uid>.service` with the result
/// `done`.
fn started(signal: &mut Message) -> Option<u32> {
    if signal.member() != JOB_REMOVED {
        return None;
    }
    signal.read_int32().and(signal.read_string()).ok()?;
    let unit = signal.read_string().ok()?;
    let result = signal.read_string().ok()?;
    let (head, tail) = UNIT;
    let user = unit.strip_prefix(head)?.strip_suffix(tail)?;
    (result == DONE).then(|| user.parse().ok()).flatten()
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
    use alloc::string::String;

    use wasm_direct_core::{
        RuntimeBuilder, builtins::pipe, clap::Command, default::TryDefault,
        futures::future::join, pipe::TypedPipe2, result::Result,
    };
    use wasm_direct_dbus::{bus::Bus, message::Message};

    use super::{
        Notifier,
        consts::{
            BUS, BUS_PATH, CLICKED, DONE, GET, GET_ALL, GET_LAYOUT, ID,
            INVALID_ARGS, ITEM, JOB_REMOVED, MENU, MENU_INTERFACE, PROPERTIES,
            REGISTER, STOP, STRING, SYSTEMD, UNKNOWN_METHOD, UNKNOWN_PROPERTY,
            WATCHER,
        },
        started,
    };

    /// The interface of the item.
    const INTERFACE: &str = "org.kde.StatusNotifierItem";

    /// The session bus of the user of the case.
    const SESSION: &str = "unix:path=/run/user/1001/bus";

    /// The end of the start of a user manager names its user; the end of
    /// a failed start or of another unit names none.
    #[test]
    fn the_start_of_a_user_manager_names_its_user() {
        let removed = |unit: &str, result: &str| {
            let (name, path, interface) = SYSTEMD;
            let mut signal =
                Message::call(name, path, interface, JOB_REMOVED, "uoss");
            signal.uint32(7).string("/org/freedesktop/systemd1/job/7");
            signal.string(unit).string(result);
            let bytes = signal.bytes(1);
            let (mut signal, _) = Message::parse(&bytes).unwrap().unwrap();
            started(&mut signal)
        };
        assert_eq!(removed("user@1000.service", DONE), Some(1000));
        assert_eq!(removed("user@1000.service", "failed"), None);
        assert_eq!(removed("user-runtime-dir@1000.service", DONE), None);
        assert_eq!(removed("user@root.service", DONE), None);
    }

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
            let log: TypedPipe2<String> = pipe::pipe2(1).await.unwrap();
            let tray = Notifier::open(&switches, log.tx.detach()).await;
            let tray = tray.unwrap().unwrap();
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
            log.rx.close().await.unwrap();
            log.tx.close().await.unwrap();
        });
    }
}
