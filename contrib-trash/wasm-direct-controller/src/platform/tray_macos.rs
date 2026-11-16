//! One task owns the macOS menu bar status item on the resident's main thread.
mod consts;

use crate::Settings;
use core::{
    ffi::{CStr, c_char, c_void},
    mem, ptr,
    time::Duration,
};
use wasm_direct_core::{
    RuntimeBuilder, builtins,
    error::bail,
    futures::{self, FutureExt},
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};

type Object = *const c_void;
type Selector = *const c_void;
#[link(name = "objc")]
unsafe extern "C" {
    fn objc_getClass(name: *const c_char) -> Object;
    fn sel_registerName(name: *const c_char) -> Selector;
    fn objc_msgSend();
    fn objc_allocateClassPair(
        superclass: Object,
        name: *const c_char,
        extra: usize,
    ) -> Object;
    fn class_addIvar(
        class: Object,
        name: *const c_char,
        size: usize,
        alignment: u8,
        types: *const c_char,
    ) -> bool;
    fn class_addMethod(
        class: Object,
        name: Selector,
        implementation: unsafe extern "C" fn(Object, Selector, Object),
        types: *const c_char,
    ) -> bool;
    fn objc_registerClassPair(class: Object);
    fn object_getClass(object: Object) -> Object;
    fn class_getInstanceVariable(
        class: Object,
        name: *const c_char,
    ) -> *const c_void;
    fn ivar_getOffset(variable: *const c_void) -> isize;
    fn objc_autoreleasePoolPush() -> *mut c_void;
    fn objc_autoreleasePoolPop(pool: *mut c_void);
}
#[link(name = "AppKit", kind = "framework")]
unsafe extern "C" {}
#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFRelease(value: *const c_void);
}
#[link(name = "SystemConfiguration", kind = "framework")]
unsafe extern "C" {
    fn SCDynamicStoreCopyConsoleUser(
        store: *const c_void,
        uid: *mut u32,
        gid: *mut u32,
    ) -> *const c_void;
}

// The target/action ABI is shared with the controller's Cocoa menu adapter.
macro_rules! send {
    ($object:expr, $selector:expr => $result:ty $(, $value:expr => $ty:ty)*) => {{
        let method: unsafe extern "C" fn(Object, Selector, $($ty),*) -> $result =
            unsafe { mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
        let object = $object;
        unsafe { method(object, sel_registerName($selector.as_ptr()), $($value),*) }
    }};
}
fn class(name: &CStr) -> Object {
    unsafe { objc_getClass(name.as_ptr()) }
}
fn text(value: &CStr) -> Object {
    send!(class(c"NSString"), c"stringWithUTF8String:" => Object, value.as_ptr() => *const c_char)
}
fn dictionary(keys: &[Object], values: &[Object]) -> Object {
    send!(class(c"NSDictionary"), c"dictionaryWithObjects:forKeys:count:" => Object,
        values.as_ptr() => *const Object, keys.as_ptr() => *const Object, keys.len() => usize)
}

#[repr(C)]
struct Size {
    width: f64,
    height: f64,
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로 io_uring 이나 NVMe 와 같이 해당
// 작업담당자 task 를 전용으로 만들어"
// The menu target of the tray owner keeps the chosen item in its own instance
// variable, and the owner takes it at its next dispatch.
fn choice(target: Object) -> *mut isize {
    let variable = unsafe {
        class_getInstanceVariable(
            object_getClass(target),
            consts::CHOICE.as_ptr(),
        )
    };
    unsafe {
        target
            .cast_mut()
            .cast::<u8>()
            .offset(ivar_getOffset(variable))
            .cast::<isize>()
    }
}

unsafe extern "C" fn choose(target: Object, _selector: Selector, item: Object) {
    let tag = send!(item, c"tag" => isize);
    unsafe { choice(target).write(tag) };
}

#[derive(Clone, Copy, Default)]
enum Action {
    #[default]
    None,
    Open,
    Stop,
}

enum Command {
    Dispatch,
    Stop,
}

struct Tray {
    application: Object,
    item: Object,
    menu: Object,
    image: Object,
    target: Object,
}

impl Tray {
    // 교시: "Data Pond 이미지 배경은 투명이어야 한다. 컨트롤러 단축 아이콘도,
    // 컨트롤러 아이콘도, 앱 아이콘도, 기타 모든 종류의 아이콘은 투명이어야
    // 한다."
    fn image() -> Object {
        let pixels = super::icon::rgba();
        let size = super::consts::ICON_SIZE as isize;
        let representation = send!(
            send!(class(c"NSBitmapImageRep"), c"alloc" => Object),
            c"initWithBitmapDataPlanes:pixelsWide:pixelsHigh:bitsPerSample:samplesPerPixel:hasAlpha:isPlanar:colorSpaceName:bitmapFormat:bytesPerRow:bitsPerPixel:" => Object,
            ptr::null_mut::<*mut u8>() => *mut *mut u8,
            size => isize,
            size => isize,
            consts::BITS_PER_SAMPLE => isize,
            super::consts::PIXEL_CHANNELS as isize => isize,
            true => bool,
            false => bool,
            text(consts::COLOR_SPACE) => Object,
            consts::NON_PREMULTIPLIED => usize,
            size * super::consts::PIXEL_CHANNELS as isize => isize,
            consts::BITS_PER_SAMPLE * super::consts::PIXEL_CHANNELS as isize => isize
        );
        let data = send!(representation, c"bitmapData" => *mut u8);
        unsafe {
            ptr::copy_nonoverlapping(pixels.as_ptr(), data, pixels.len());
        }
        let image = send!(
            send!(class(c"NSImage"), c"alloc" => Object),
            c"initWithSize:" => Object,
            Size {
                width: consts::ICON_POINTS,
                height: consts::ICON_POINTS,
            } => Size
        );
        send!(image, c"addRepresentation:" => (), representation => Object);
        send!(representation, c"release" => ());
        image
    }

    fn target() -> Result<Object> {
        let mut target = class(consts::TARGET);
        if target.is_null() {
            target = unsafe {
                objc_allocateClassPair(
                    class(consts::SUPERCLASS),
                    consts::TARGET.as_ptr(),
                    0,
                )
            };
            if target.is_null() {
                bail!(NotFound, "Data Pond menu target class");
            }
            unsafe {
                class_addIvar(
                    target,
                    consts::CHOICE.as_ptr(),
                    mem::size_of::<isize>(),
                    mem::align_of::<isize>().trailing_zeros() as u8,
                    consts::CHOICE_TYPE.as_ptr(),
                );
                class_addMethod(
                    target,
                    sel_registerName(consts::CHOOSE.as_ptr()),
                    choose,
                    consts::CHOOSE_TYPES.as_ptr(),
                );
                objc_registerClassPair(target);
            }
        }
        let target =
            send!(send!(target, c"alloc" => Object), c"init" => Object);
        unsafe { choice(target).write(consts::NO_CHOICE) };
        Ok(target)
    }

    // 교시: "트레이 메뉴는 \"Open\" (콘솔 열기), \"About\", \"Stop\" 을
    // 순서대로 두어야 한다."
    fn menu(target: Object) -> Object {
        let menu = send!(
            send!(class(c"NSMenu"), c"alloc" => Object),
            c"initWithTitle:" => Object,
            text(consts::APPLICATION) => Object
        );
        send!(menu, c"setAutoenablesItems:" => (), false => bool);
        let choose = unsafe { sel_registerName(consts::CHOOSE.as_ptr()) };
        for (tag, label) in consts::MENU.iter().enumerate() {
            let entry = send!(
                send!(class(c"NSMenuItem"), c"alloc" => Object),
                c"initWithTitle:action:keyEquivalent:" => Object,
                text(label) => Object,
                choose => Selector,
                text(consts::EMPTY) => Object
            );
            send!(entry, c"setTarget:" => (), target => Object);
            send!(entry, c"setTag:" => (), tag as isize => isize);
            send!(menu, c"addItem:" => (), entry => Object);
            send!(entry, c"release" => ());
        }
        menu
    }

    fn drain(&self) {
        let pool = unsafe { objc_autoreleasePoolPush() };
        let past = send!(class(c"NSDate"), c"distantPast" => Object);
        let mode = text(consts::RUN_LOOP_MODE);
        loop {
            let event = send!(
                self.application,
                c"nextEventMatchingMask:untilDate:inMode:dequeue:" => Object,
                consts::ALL_EVENTS => u64,
                past => Object,
                mode => Object,
                true => bool
            );
            if event.is_null() {
                break;
            }
            send!(self.application, c"sendEvent:" => (), event => Object);
        }
        unsafe { objc_autoreleasePoolPop(pool) };
    }

    // 교시: "About 창 등 트레이 일체를 영어로 작성한다."
    fn about(&self) {
        let pool = unsafe { objc_autoreleasePoolPush() };
        let credits = send!(
            send!(class(c"NSAttributedString"), c"alloc" => Object),
            c"initWithString:" => Object,
            text(consts::DESCRIPTION) => Object
        );
        let options = dictionary(
            &[
                text(consts::ABOUT_NAME),
                text(consts::ABOUT_ICON),
                text(consts::ABOUT_CREDITS),
                text(consts::ABOUT_VERSION),
            ],
            &[
                text(consts::APPLICATION),
                self.image,
                credits,
                text(consts::EMPTY),
            ],
        );
        send!(self.application, c"activateIgnoringOtherApps:" => (), true => bool);
        send!(self.application, c"orderFrontStandardAboutPanelWithOptions:" => (), options => Object);
        send!(credits, c"release" => ());
        unsafe { objc_autoreleasePoolPop(pool) };
    }
}

impl Drop for Tray {
    fn drop(&mut self) {
        let bar = send!(class(c"NSStatusBar"), c"systemStatusBar" => Object);
        send!(bar, c"removeStatusItem:" => (), self.item => Object);
        for object in [self.item, self.menu, self.image, self.target] {
            send!(object, c"release" => ());
        }
    }
}

// 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱 환경에서는
// 트레이 아이콘을 가져야 한다."
// The status item opens once the console user's session holds the screen.
async fn open() -> Result<Option<Tray>> {
    let mut uid = 0;
    let user = unsafe {
        SCDynamicStoreCopyConsoleUser(ptr::null(), &mut uid, ptr::null_mut())
    };
    if user.is_null() {
        return Ok(None);
    }
    unsafe { CFRelease(user) };
    if uid == 0 {
        return Ok(None);
    }
    let pool = unsafe { objc_autoreleasePoolPush() };
    let application =
        send!(class(c"NSApplication"), c"sharedApplication" => Object);
    send!(application, c"setActivationPolicy:" => bool, consts::ACCESSORY => isize);
    send!(application, c"finishLaunching" => ());
    let target = Tray::target();
    let tray = target.map(|target| {
        let image = Tray::image();
        let menu = Tray::menu(target);
        let bar = send!(class(c"NSStatusBar"), c"systemStatusBar" => Object);
        let item = send!(
            send!(bar, c"statusItemWithLength:" => Object, consts::VARIABLE_LENGTH => f64),
            c"retain" => Object
        );
        let button = send!(item, c"button" => Object);
        send!(button, c"setImage:" => (), image => Object);
        send!(button, c"setToolTip:" => (), text(consts::APPLICATION) => Object);
        send!(item, c"setMenu:" => (), menu => Object);
        Tray {
            application,
            item,
            menu,
            image,
            target,
        }
    });
    unsafe { objc_autoreleasePoolPop(pool) };
    tray.map(Some)
}

fn dispatch(tray: &Tray) -> Result<Action> {
    tray.drain();
    match unsafe { choice(tray.target).replace(consts::NO_CHOICE) } {
        0 => Ok(Action::Open),
        1 => {
            tray.about();
            Ok(Action::None)
        }
        2 => {
            // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두
            // 즉각 반응하고"
            // The status item leaves the menu bar in the turn of the click:
            // the removal keeps the stored visibility of the next start, and
            // the flush hands the change to the window server at once.
            let bar =
                send!(class(c"NSStatusBar"), c"systemStatusBar" => Object);
            send!(bar, c"removeStatusItem:" => (), tray.item => Object);
            send!(class(c"CATransaction"), c"flush" => ());
            Ok(Action::Stop)
        }
        _ => Ok(Action::None),
    }
}

// 교시: "트레이 메뉴는 \"Open\" (콘솔 열기), \"About\", \"Stop\" 을
// 순서대로 두어야 한다."
fn browse(origin: &str) -> Result<()> {
    let pool = unsafe { objc_autoreleasePoolPush() };
    let value = send!(
        send!(class(c"NSString"), c"alloc" => Object),
        c"initWithBytes:length:encoding:" => Object,
        origin.as_ptr() => *const u8,
        origin.len() => usize,
        consts::UTF8 => usize
    );
    let url =
        send!(class(c"NSURL"), c"URLWithString:" => Object, value => Object);
    let workspace = send!(class(c"NSWorkspace"), c"sharedWorkspace" => Object);
    let opened = send!(workspace, c"openURL:" => bool, url => Object);
    send!(value, c"release" => ());
    unsafe { objc_autoreleasePoolPop(pool) };
    if !opened {
        bail!(NotConnected, "{origin}");
    }
    Ok(())
}

async fn worker(
    settings: Settings,
    commands: TypedPipe2<Command>,
    replies: TypedTx<Result<Action>>,
) -> Result<()> {
    let mut tray = None;
    let answer = async {
        while let Command::Dispatch = commands.rx.next().await? {
            let result = async {
                if tray.is_none() {
                    tray = crate::task::initialize(
                        settings.diagnostics.as_ref(),
                        open(),
                    )
                    .await?;
                }
                match &tray {
                    Some(tray) => dispatch(tray),
                    None => Ok(Action::None),
                }
            }
            .await;
            replies.send(result).await?;
        }
        Ok(())
    }
    .await;
    drop(tray);
    let replied = replies.close().await;
    let read = commands.rx.close().await;
    let write = commands.tx.close().await;
    answer.and(replied).and(read).and(write)
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로"
pub(crate) async fn run(
    settings: Settings,
    _runtime: RuntimeBuilder,
) -> Result<()> {
    let replies = builtins::pipe::pipe2(consts::REPLIES).await?;
    let owned = settings.clone();
    let answers = replies.tx;
    let (commands, work) =
        crate::task::owner(consts::REPLIES, move |commands| {
            worker(owned, commands, answers)
        })
        .await?;
    let stop = settings.shutdown.watch().await?;
    let answer = async {
        // 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고"
        // Each tick takes its menu events through the one reply queue, and
        // the resident awaits the tick and the stop watch together through
        // eDMA recv.
        let requested = stop.wait().fuse();
        futures::pin_mut!(requested);
        loop {
            commands.send(Command::Dispatch).await?;
            match replies.rx.next().await?? {
                Action::Open => {
                    if let Err(error) = browse(&settings.config.console_origin)
                    {
                        if let Some(diagnostics) = &settings.diagnostics {
                            diagnostics
                                .write(
                                    super::DiagnosticLevel::Error,
                                    format_args!("Data Pond console: {error}"),
                                )
                                .await?;
                        }
                    }
                }
                Action::Stop => {
                    settings.shutdown.request().await?;
                    break;
                }
                Action::None => (),
            }
            let tick = crate::time::delay(Duration::from_millis(
                consts::POLL_MILLISECONDS,
            ))
            .fuse();
            futures::pin_mut!(tick);
            futures::select! {
                stopped = requested => {
                    stopped?;
                    break;
                }
                ticked = tick => ticked?,
            }
        }
        Ok(())
    }
    .await;
    let stopped = commands.send(Command::Stop).await;
    let joined = work.busy_join().await;
    let read = replies.rx.close().await;
    let unwatched = stop.close().await;
    answer.and(stopped).and(joined).and(read).and(unwatched)
}
