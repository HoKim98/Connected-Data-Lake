// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
use windows_sys::core::GUID;

pub const FOOTER_BYTES: usize = 32;
pub const LENGTH_BYTES: usize = 16;
pub const MAGIC: &[u8] = b"DataPondPackage!";
pub const TEMP_ENV: &str = "TEMP";
pub const TEMP_PREFIX: &str = "data-pond-install-";
pub const PACKAGE: &str = "controller.msix";
pub const TEMP_MODE: u32 = 0o700;
pub const RANDOM_BYTES: usize = 16;
pub const TOKEN_DIGITS: usize = RANDOM_BYTES * 2;
pub const PATH_UNITS: usize = 32768;
pub const TRAY_CLASS: windows_sys::core::PCWSTR =
    windows_sys::core::w!("DataPond.NotificationArea");
// 교시: "사용자 입장에선 패키지 설치 혹은 설치 스크립트 외엔 다른
// 설치 과정이 일절 없어야 한다."
#[cfg(not(feature = "controller-inactive"))]
pub const DRIVERS: [&str; 2] = ["winfsp.msi", "winspd.msi"];
// 교시: "아무런 서브시스템 feature 도 활성화하지 않으면, 컨트롤러는
// 아무것도 하지 않고 무한히 대기만 하는 상태가 된다."
#[cfg(feature = "controller-inactive")]
pub const DRIVERS: [&str; 0] = [];
// 교시: "그 어떤 경우에도 내 화면에 터미널 창 따위를 띄우는 일이 없어야
// 한다."
// Windows Installer receives the package and properties without a command
// line, so its usage window never reaches the desktop.
pub const MSI_PROPERTIES: &str = "ADDLOCAL=F.Main,F.User REBOOT=ReallySuppress";
pub const REBOOT_REQUIRED: u32 = 3010;

// 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱 환경에서는
// 트레이 아이콘을 가져야 한다." The logon task registration reaches Windows
// through the Task Scheduler COM apartment inside this elevated process.
pub const MULTITHREADED: u32 = 0;
pub const CHANGED_MODE: i32 = 0x8001_0106u32 as i32;
pub const INPROC_SERVER: u32 = 1;
pub const VARIANT_EMPTY: u16 = 0;
pub const TASK_CREATE_OR_UPDATE: i32 = 6;
pub const TASK_LOGON_INTERACTIVE_TOKEN: i32 = 3;
pub const TASK_NOT_FOUND: i32 = 0x8007_0002u32 as i32;
pub const TASK_SCHEDULER_CLSID: GUID =
    GUID::from_u128(0x0f87_369f_a4e5_4cfc_bd3e_73e6_1545_72dd);
pub const TASK_SERVICE_IID: GUID =
    GUID::from_u128(0x2fab_a4c7_4da9_4013_9697_20cc_3fd4_0f85);
// IDispatch adds four members above IUnknown on every automation interface.
pub const DISPATCH_METHODS: usize = 4;
// ITaskService: GetRunningTasks, NewTask and the connected-state getter sit
// between GetFolder and Connect.
pub const SERVICE_METHODS_BETWEEN_FOLDER_CONNECT: usize = 3;
// ITaskFolder: the folder and task getters precede DeleteTask.
pub const FOLDER_METHODS_BEFORE_DELETE: usize = 8;
// IRegisteredTask: the identity, state and enabled members precede Run.
pub const REGISTERED_METHODS_BEFORE_RUN: usize = 5;
pub const TASK_ROOT: &str = "\\";
// 교시: "Windows 에서 Data Pond (즉 컨트롤러) 는 항상 패널 아이콘이 있어야
// 한다."
pub const TASK_NAME: &str = "Data Pond";
// 교시: "항상 내가 console.mobilex.kr 에서 내 Windows PC 의 모든 제어가
// 즉각 가능하게 한다." The logon trigger runs the packaged execution alias
// with the highest available run level, so the resident holds the elevated
// token for backup and restore from the first interactive logon.
#[cfg(not(feature = "controller-inactive"))]
pub const TASK_DOCUMENT: &str = concat!(
    "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n",
    "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\n",
    "  <RegistrationInfo>\n",
    "    <Description>Data Pond controller logon start.</Description>\n",
    "  </RegistrationInfo>\n",
    "  <Triggers>\n",
    "    <LogonTrigger>\n",
    "      <Enabled>true</Enabled>\n",
    "    </LogonTrigger>\n",
    "  </Triggers>\n",
    "  <Principals>\n",
    "    <Principal id=\"Author\">\n",
    "      <LogonType>InteractiveToken</LogonType>\n",
    "      <RunLevel>HighestAvailable</RunLevel>\n",
    "    </Principal>\n",
    "  </Principals>\n",
    "  <Settings>\n",
    "    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n",
    "    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\n",
    "    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n",
    "    <AllowHardTerminate>false</AllowHardTerminate>\n",
    "    <StartWhenAvailable>true</StartWhenAvailable>\n",
    "    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\n",
    "    <IdleSettings>\n",
    "      <StopOnIdleEnd>false</StopOnIdleEnd>\n",
    "      <RestartOnIdle>false</RestartOnIdle>\n",
    "    </IdleSettings>\n",
    "    <AllowStartOnDemand>true</AllowStartOnDemand>\n",
    "    <Enabled>true</Enabled>\n",
    "    <Hidden>true</Hidden>\n",
    "    <RunOnlyIfIdle>false</RunOnlyIfIdle>\n",
    "    <WakeToRun>false</WakeToRun>\n",
    "    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\n",
    "    <Priority>5</Priority>\n",
    "  </Settings>\n",
    "  <Actions Context=\"Author\">\n",
    "    <Exec>\n",
    "      <Command>%LOCALAPPDATA%\\Microsoft\\WindowsApps\\wasm-direct-controller.exe</Command>\n",
    "      <Arguments>--subsystem accounts,lifecycle,inventory,filesystem,desktop,vpn,relay,routing daemon</Arguments>\n",
    "    </Exec>\n",
    "  </Actions>\n",
    "</Task>\n",
);
// 교시: "아무런 서브시스템 feature 도 활성화하지 않으면, 컨트롤러는
// 아무것도 하지 않고 무한히 대기만 하는 상태가 된다."
#[cfg(feature = "controller-inactive")]
pub const TASK_DOCUMENT: &str = concat!(
    "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n",
    "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\n",
    "  <Triggers>\n",
    "    <LogonTrigger>\n",
    "      <Enabled>true</Enabled>\n",
    "    </LogonTrigger>\n",
    "  </Triggers>\n",
    "  <Principals>\n",
    "    <Principal id=\"Author\">\n",
    "      <LogonType>InteractiveToken</LogonType>\n",
    "      <RunLevel>HighestAvailable</RunLevel>\n",
    "    </Principal>\n",
    "  </Principals>\n",
    "  <Settings>\n",
    "    <Hidden>true</Hidden>\n",
    "    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\n",
    "  </Settings>\n",
    "  <Actions Context=\"Author\">\n",
    "    <Exec>\n",
    "      <Command>%LOCALAPPDATA%\\Microsoft\\WindowsApps\\wasm-direct-controller.exe</Command>\n",
    "    </Exec>\n",
    "  </Actions>\n",
    "</Task>\n",
);
