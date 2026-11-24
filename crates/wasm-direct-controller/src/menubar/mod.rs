//! The menu bar of the controller on the macOS desktop.

mod consts;

use alloc::{format, string::String, vec::Vec};
use core::{
    convert::identity,
    ffi::{CStr, c_void},
    mem::transmute_copy,
    ptr::null_mut,
};

use wasm_direct_core::{
    RuntimeBuilder,
    builtins::{pipe, process},
    clap::{Arg, ArgAction, ArgMatches, Command},
    default::TryDefault,
    error::ErrorKind,
    fd::RawFd,
    fs,
    path::PathBuf,
    pipe::TypedTx,
    result::Result,
    thread::pool::{PoolBuilder, ThreadArgs},
};

use self::consts::{
    ABORT, ABORTED, ABOUT, ABOUT_TEXT, ACCESSORY, ACT, ACTIVATE, ALERT, ALLOC,
    APPLICATION, APPLICATION_DEFINED, AUTORELEASE, BUTTON, CLOSED, CONSOLE,
    DATA, DATA1, DATE, EMPTY, END, ENV, EVERY, EXTRA, FINISH, ICON, ID, IMAGE,
    INIT, ITEM, LENGTH, MENU, MENU_ADD, MENU_ITEMS, MESSAGE, MODE, NAME, NEXT,
    OBJECT, OPEN, OPENER, OTHER, PATH, POLICY, POST, QUEUE, RUN_MODAL, RUNNING,
    SEND, SET_IMAGE, SET_MENU, SET_SIZE, SET_TARGET, SET_TITLE, SHARED, SIDE,
    SLASH, STATUS_BAR, STOP, STRING, TAG, TEXT, THREADS, TYPE, WORKING,
};
use crate::os::macos::{
    _NSGetExecutablePath, class_addMethod, objc_allocateClassPair,
    objc_autoreleasePoolPop, objc_autoreleasePoolPush, objc_getClass,
    objc_msgSend, objc_registerClassPair, sel_registerName,
};

/// An object, a class or a selector of the Objective-C runtime.
type Id = *mut c_void;

/// Two coordinates of AppKit, the form of `NSPoint` and of `NSSize`.
#[repr(C)]
struct Pair {
    x: f64,
    y: f64,
}

// 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱 환경에서는 트레이
// 아이콘을 가져야 한다. 트레이 메뉴는 "Open" (콘솔 열기), "About", "Stop" 을
// 순서대로 두어야 한다. About 창 등 트레이 일체를 영어로 작성한다." and "니놈
// 새끼는 영구히 작업을 멈추거나 블로킹 이지랄 할 권한이 없다."
/// The tray of the controller on the macOS desktop: the status item of the
/// controller in the menu bar with its menu "Open", "About" and "Stop" in
/// that order. AppKit serves the menu bar on the main thread of the process
/// alone (`src/os/macos.rs` holds the ground), so the menu bar takes the
/// main thread, whose wait on the events of AppKit spends zero CPU while
/// nothing arrives, and the owners of the controller run on a worker of
/// `PoolBuilder` of wasm-direct-core: "Open" shows the console in the
/// browser of the desktop through the process start of wasm-direct-core,
/// "About" shows the About alert, and "Stop" hands the root owner `Ok(())`,
/// the stop of the controller.
pub struct MenuBar {
    icon: Option<Vec<u8>>,
    log: TypedTx<String, RawFd>,
}

impl MenuBar {
    /// Adds the switch `--tray` of the subsystem, also taken from its
    /// environment value `WASM_DIRECT_CONTROLLER_TRAY`, to the Clap
    /// command.
    pub fn switch(command: Command) -> Command {
        let switch = Arg::new(ID).long(ID).env(ENV).action(ArgAction::SetTrue);
        command.arg(switch)
    }

    /// Reads the icon beside the executable through one eDMA read when the
    /// switch stands in `switches`, else answers `None`; an icon that stays
    /// unread leaves the name of the controller in its place, its fault
    /// lines going to the log owner through `log`.
    pub async fn open(
        switches: &ArgMatches,
        log: TypedTx<String, RawFd>,
    ) -> Result<Option<Self>> {
        if !switches.get_flag(ID) {
            return Ok(None);
        }
        let icon = match Self::icon().await {
            Ok(icon) => Some(icon),
            Err(error) => {
                let line =
                    format!("failed to read the icon of the menu bar: {error}");
                let _ = log.send(line).await;
                None
            }
        };
        Ok(Some(Self { icon, log }))
    }

    /// The stop of the menu bar from any thread, for the end of the
    /// controller through another stop: an About alert in front ends through
    /// `abortModal`, the stop AppKit gives a modal loop from another thread,
    /// and the event that ends the menu bar joins the queue of the
    /// application, which AppKit takes from every thread.
    pub async fn stop() -> Result<()> {
        object(object(class(APPLICATION), SHARED), ABORT);
        post(END);
        Ok(())
    }

    // 교시: "제거 과정엔 종료 과정이 당연히 포함된다."
    /// Serves the menu bar on the calling thread, the main thread of the
    /// process, while `owners` runs on one worker of `PoolBuilder` of
    /// wasm-direct-core with `owned` and the sending end of its outcome:
    /// the application of AppKit stands before the worker starts, so the
    /// stop of the worker always finds it; "Stop" hands `root` its stop and
    /// ends the menu bar, and the stop of the worker ends it as well. Then
    /// the outcome of the worker joins that of the menu bar.
    pub async fn host<F, Fut, T>(
        self,
        root: TypedTx<Result<()>, RawFd>,
        owners: F,
        owned: T,
    ) -> Result<()>
    where
        F: Fn(ThreadArgs<(T, TypedTx<Result<()>>)>) -> Fut
            + Copy
            + Send
            + 'static,
        Fut: Future<Output = Result<()>> + 'static,
        T: Send + Unpin + 'static,
    {
        object(class(APPLICATION), SHARED);
        let ends = pipe::pipe2(QUEUE).await?;
        let rt = RuntimeBuilder::try_default()?;
        let pool = PoolBuilder {
            cpu_affinity: false,
            max_local_threads: THREADS,
            rt,
        };
        let pool = pool.build(owners).await?;
        pool.send((owned, ends.tx)).await?;
        let served = self.run(root).await;
        let ended = ends.rx.next().await.and_then(identity);
        drop(pool);
        served.and(ended).and(ends.rx.close().await)
    }

    /// Adds the status item with its menu to the menu bar and serves the
    /// events of AppKit on the main thread until the event of its end, an
    /// About alert that `stop` ended, or "Stop": a click on a menu item
    /// queues the event of that item, which acts in its turn, and "Stop"
    /// hands the root owner its stop once and ends the loop at once; then
    /// the status item leaves the menu bar.
    async fn run(self, root: TypedTx<Result<()>, RawFd>) -> Result<()> {
        let application = object(class(APPLICATION), SHARED);
        let policy: unsafe extern "C" fn(Id, Id, i64) -> bool = message();
        unsafe { policy(application, selector(POLICY), ACCESSORY) };
        let (bar, system, add, remove) = STATUS_BAR;
        let bar = object(class(bar), system);
        let added: unsafe extern "C" fn(Id, Id, f64) -> Id = message();
        let item = unsafe { added(bar, selector(add), LENGTH) };
        let button = object(item, BUTTON);
        match self.icon.as_deref().map(image) {
            Some(image) if !image.is_null() => with(button, SET_IMAGE, image),
            _ => with(button, SET_TITLE, string(NAME)),
        };
        with(item, SET_MENU, menu());
        object(application, FINISH);
        let mut openers = Vec::new();
        let served = loop {
            let pool = unsafe { objc_autoreleasePoolPush() };
            let event = next(application);
            let kind: unsafe extern "C" fn(Id, Id) -> u64 = message();
            let chosen = if unsafe { kind(event, selector(TYPE)) }
                == APPLICATION_DEFINED
            {
                let value: unsafe extern "C" fn(Id, Id) -> i64 = message();
                Some(unsafe { value(event, selector(DATA1)) })
            } else {
                with(application, SEND, event);
                None
            };
            unsafe { objc_autoreleasePoolPop(pool) };
            match chosen {
                Some(END) => break Ok(()),
                Some(OPEN) => {
                    if let Err(error) = Self::console(&mut openers).await {
                        let line =
                            format!("failed to open the console: {error}");
                        let _ = self.log.send(line).await;
                    }
                }
                Some(ABOUT) => {
                    if about(application) == ABORTED {
                        break Ok(());
                    }
                }
                Some(STOP) => break root.send(Ok(())).await,
                _ => {}
            }
        };
        with(bar, remove, item);
        served
    }

    /// Reads the icon of the menu bar beside the executable, whose path
    /// dyld names.
    async fn icon() -> Result<Vec<u8>> {
        let mut name = [0; PATH];
        let mut size = u32::try_from(PATH).unwrap_or(u32::MAX);
        let named =
            unsafe { _NSGetExecutablePath(name.as_mut_ptr(), &mut size) };
        if named != 0 {
            return Err(ErrorKind::InvalidFilename.into());
        }
        let name = unsafe { CStr::from_ptr(name.as_ptr()) }.to_str()?;
        let directory = name.rsplit_once(SLASH).unzip().0.unwrap_or_default();
        let path = PathBuf::try_from(directory)?.join(ICON);
        fs::read(&path).await
    }

    // 교시: "트레이 메뉴는 "Open" (콘솔 열기)" and "모든 I/O 와 프로세스 작업은
    // 오직 eDMA 를 통해서만 가능하고, 예외는 없다."
    /// Shows the console in the browser of the desktop: the opener starts
    /// with the console as its one argument through the process start of
    /// wasm-direct-core, hands the address to the browser and ends. The
    /// process of wasm-direct-core keeps the end of each child until its
    /// release, so `openers` keeps each handle and each later "Open" first
    /// asks the status of each and releases each that ended, with zero
    /// waits.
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

/// `objc_msgSend` at the signature `F` of the method it sends, the form in
/// which the Objective-C runtime takes each call.
fn message<F: Copy>() -> F {
    let send: unsafe extern "C" fn() = objc_msgSend;
    unsafe { transmute_copy(&send) }
}

/// The class named `name`.
fn class(name: &CStr) -> Id {
    unsafe { objc_getClass(name.as_ptr()) }
}

/// The selector named `name`.
fn selector(name: &CStr) -> Id {
    unsafe { sel_registerName(name.as_ptr()) }
}

/// Sends the method `method` of no arguments to `receiver`.
fn object(receiver: Id, method: &CStr) -> Id {
    let send: unsafe extern "C" fn(Id, Id) -> Id = message();
    unsafe { send(receiver, selector(method)) }
}

/// Sends the method `method` of the one object `argument` to `receiver`.
fn with(receiver: Id, method: &CStr, argument: Id) -> Id {
    let send: unsafe extern "C" fn(Id, Id, Id) -> Id = message();
    unsafe { send(receiver, selector(method), argument) }
}

/// The string of Foundation of the UTF-8 bytes of `text`, handed to the
/// autorelease pool of the thread, so the string of each turn of the menu
/// bar leaves with the pool of that turn.
fn string(text: &str) -> Id {
    let (name, method, utf8) = STRING;
    let made: unsafe extern "C" fn(Id, Id, *const u8, usize, u64) -> Id =
        message();
    let string = object(class(name), ALLOC);
    let (bytes, length) = (text.as_ptr(), text.len());
    let string = unsafe { made(string, selector(method), bytes, length, utf8) };
    object(string, AUTORELEASE)
}

/// The image of the PNG bytes `bytes` at the size of the menu bar, or null
/// for bytes out of form.
fn image(bytes: &[u8]) -> Id {
    let (data, copy) = DATA;
    let copied: unsafe extern "C" fn(Id, Id, *const u8, usize) -> Id =
        message();
    let (start, length) = (bytes.as_ptr(), bytes.len());
    let data = unsafe { copied(class(data), selector(copy), start, length) };
    let (name, method) = IMAGE;
    let image = with(object(class(name), ALLOC), method, data);
    if !image.is_null() {
        let sized: unsafe extern "C" fn(Id, Id, Pair) = message();
        let side = Pair { x: SIDE, y: SIDE };
        unsafe { sized(image, selector(SET_SIZE), side) };
    }
    image
}

/// The menu "Open", "About" and "Stop", each item sending `act:` with its
/// identifier as its tag to the one target.
fn menu() -> Id {
    let (name, method) = MENU;
    let menu = with(object(class(name), ALLOC), method, string(EMPTY));
    let target = object(object(target(), ALLOC), INIT);
    let (name, method) = ITEM;
    let made: unsafe extern "C" fn(Id, Id, Id, Id, Id) -> Id = message();
    let tagged: unsafe extern "C" fn(Id, Id, i64) = message();
    for (tag, label) in MENU_ITEMS {
        let item = object(class(name), ALLOC);
        let (label, act, key) = (string(label), selector(ACT.0), string(EMPTY));
        let item = unsafe { made(item, selector(method), label, act, key) };
        unsafe { tagged(item, selector(TAG.0), tag) };
        with(item, SET_TARGET, target);
        with(menu, MENU_ADD, item);
    }
    menu
}

/// The class of the target of the menu items, made once in the process:
/// its method `act:` queues the event of the tag of the item it takes.
fn target() -> Id {
    let (superclass, name) = OBJECT;
    let superclass = class(superclass);
    let made =
        unsafe { objc_allocateClassPair(superclass, name.as_ptr(), EXTRA) };
    if made.is_null() {
        return class(name);
    }
    let (method, types) = ACT;
    unsafe {
        class_addMethod(made, selector(method), act, types.as_ptr());
        objc_registerClassPair(made);
    }
    made
}

/// The method `act:` of the target: queues the event of the tag of the
/// menu item `item`.
extern "C" fn act(_: Id, _: Id, item: Id) {
    let tag: unsafe extern "C" fn(Id, Id) -> i64 = message();
    post(unsafe { tag(item, selector(TAG.1)) });
}

/// Queues on the application the event of the application itself that
/// carries `value`.
fn post(value: i64) {
    let (name, method) = OTHER;
    let other: unsafe extern "C" fn(
        Id,
        Id,
        u64,
        Pair,
        u64,
        f64,
        i64,
        Id,
        i16,
        i64,
        i64,
    ) -> Id = message();
    let origin = Pair { x: 0.0, y: 0.0 };
    let kind = APPLICATION_DEFINED;
    let event = unsafe {
        let method = selector(method);
        other(
            class(name),
            method,
            kind,
            origin,
            0,
            0.0,
            0,
            null_mut(),
            0,
            value,
            0,
        )
    };
    let posted: unsafe extern "C" fn(Id, Id, Id, bool) = message();
    let application = object(class(APPLICATION), SHARED);
    unsafe { posted(application, selector(POST), event, false) };
}

/// The next event of `application`, waiting in AppKit while none stands.
fn next(application: Id) -> Id {
    let next: unsafe extern "C" fn(Id, Id, u64, Id, Id, bool) -> Id = message();
    let (date, future) = DATE;
    let (until, mode) = (object(class(date), future), string(MODE));
    unsafe { next(application, selector(NEXT), EVERY, until, mode, true) }
}

/// Shows the About alert of `application` in front until its button or the
/// stop of the menu bar, inside an autorelease pool of its own that takes
/// the alert and its strings, and answers the response of the alert.
fn about(application: Id) -> i64 {
    let pool = unsafe { objc_autoreleasePoolPush() };
    let alert = object(object(class(ALERT), ALLOC), INIT);
    let alert = object(alert, AUTORELEASE);
    with(alert, MESSAGE, string(NAME));
    with(alert, TEXT, string(ABOUT_TEXT));
    let activate: unsafe extern "C" fn(Id, Id, bool) = message();
    unsafe { activate(application, selector(ACTIVATE), true) };
    let response: unsafe extern "C" fn(Id, Id) -> i64 = message();
    let response = unsafe { response(alert, selector(RUN_MODAL)) };
    unsafe { objc_autoreleasePoolPop(pool) };
    response
}

#[cfg(test)]
mod cases {
    use alloc::string::String;

    use wasm_direct_core::{
        RuntimeBuilder, builtins::pipe, clap::Command, default::TryDefault,
        pipe::TypedPipe2,
    };

    use super::{MenuBar, consts::ID, image, string, target};

    /// The menu bar opens only under its switch, and an icon it reads beside
    /// the executable of the case makes an image; strings and
    /// the target class stand on any thread, the class made once, and
    /// bytes out of form make no image.
    #[test]
    fn the_switch_opens_the_menu_bar() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let command = MenuBar::switch(Command::new(ID));
            let log: TypedPipe2<String> = pipe::pipe2(1).await.unwrap();
            let off = command.clone().get_matches_from([ID]);
            let absent = MenuBar::open(&off, log.tx.detach()).await;
            assert!(absent.unwrap().is_none());
            let on = command.get_matches_from([ID, "--tray"]);
            let bar = MenuBar::open(&on, log.tx.detach()).await;
            let bar = bar.unwrap().unwrap();
            let icon = bar.icon.as_deref();
            assert!(icon.is_none_or(|icon| !image(icon).is_null()));
            drop(bar);
            log.rx.close().await.unwrap();
            log.tx.close().await.unwrap();
        });
        assert!(!string("Data Pond").is_null());
        assert!(image(b"out of form").is_null());
        let made = target();
        assert!(!made.is_null());
        assert_eq!(target(), made);
    }
}
