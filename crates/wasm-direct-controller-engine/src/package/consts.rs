// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
use windows_sys::core::GUID;

pub(super) const APP_IN_USE: i32 = 0x80073d02u32 as i32;
pub(super) const MULTITHREADED: u32 = 1;
pub(super) const INSPECTABLE_METHODS: usize = 3;
pub(super) const PACKAGE_MANAGER: &str =
    "Windows.Management.Deployment.PackageManager";
pub(super) const ADD_OPTIONS: &str =
    "Windows.Management.Deployment.AddPackageOptions";
pub(super) const URI: &str = "Windows.Foundation.Uri";
pub(super) const DEPLOYMENT_MANAGER_IID: GUID =
    GUID::from_u128(0x1aa79035_cc71_4b2e_80a6_c7041d8579a7);
pub(super) const OPTIONS_IID: GUID =
    GUID::from_u128(0x05cee018_f68f_422b_95a4_66679ec77fc0);
pub(super) const URI_FACTORY_IID: GUID =
    GUID::from_u128(0x44a9796f_723e_4fdf_a218_033e75b0c084);
pub(super) const ASYNC_INFO_IID: GUID =
    GUID::from_u128(0x00000036_0000_0000_c000_000000000046);
pub(super) const ADD_OPTIONS_METHODS_BEFORE_TARGET_SHUTDOWN: usize = 15;
pub(super) const ADD_OPTIONS_METHODS_BEFORE_UNSIGNED: usize = 11;
pub(super) const ASYNC_HANDLERS: usize = 4;
pub(super) const DEPLOYMENT_POLL_MILLISECONDS: u64 = 100;
pub(super) const URI_HEX: &[u8; 16] = b"0123456789ABCDEF";
// 교시: "작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기"
pub(super) const WORKERS: usize = 1;
pub(super) const REPLIES: i32 = 1;
pub(super) const COMPLETION_END_BYTES: u64 = 1;
pub(super) const RETIREMENT_MILLISECONDS: u64 = 10;
// 교시: "컨트롤러가 죽어있는 등 무중단 배포가 불가능한 경우에만
// 수동 업데이트를 허가한다."
pub(super) const RELEASE_EXIT_CODE: u32 = 1;
// 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱 환경에서는
// 트레이 아이콘을 가져야 한다." The logon task registration reaches Windows
// through the Task Scheduler COM apartment.
pub(super) const COM_MULTITHREADED: u32 = 0;
pub(super) const CHANGED_MODE: i32 = 0x8001_0106u32 as i32;
pub(super) const INPROC_SERVER: u32 = 1;
pub(super) const VARIANT_EMPTY: u16 = 0;
pub(super) const TASK_CREATE_OR_UPDATE: i32 = 6;
pub(super) const TASK_LOGON_INTERACTIVE_TOKEN: i32 = 3;
pub(super) const TASK_NOT_FOUND: i32 = 0x8007_0002u32 as i32;
pub(super) const TASK_SCHEDULER_CLSID: GUID =
    GUID::from_u128(0x0f87_369f_a4e5_4cfc_bd3e_73e6_1545_72dd);
pub(super) const TASK_SERVICE_IID: GUID =
    GUID::from_u128(0x2fab_a4c7_4da9_4013_9697_20cc_3fd4_0f85);
// IDispatch adds four members above IUnknown on every automation interface.
pub(super) const DISPATCH_METHODS: usize = 4;
// ITaskService: GetRunningTasks and NewTask sit between GetFolder and Connect.
pub(super) const SERVICE_METHODS_BETWEEN_FOLDER_CONNECT: usize = 2;
// ITaskFolder: name, path and four folder members precede GetTask.
pub(super) const FOLDER_METHODS_BEFORE_GET_TASK: usize = 6;
// IRegisteredTask: the identity, state and enabled members precede Run.
pub(super) const REGISTERED_METHODS_BEFORE_RUN: usize = 5;
pub(super) const TASK_ROOT: &str = "\\";
// 교시: "Windows 에서 Data Pond (즉 컨트롤러) 는 항상 패널 아이콘이 있어야
// 한다."
pub(super) const TASK_NAME: &str = "Data Pond";
// 교시: "항상 내가 console.mobilex.kr 에서 내 Windows PC 의 모든 제어가
// 즉각 가능하게 한다." The logon trigger runs the packaged execution alias
// with the highest available run level, so the resident holds the elevated
// token for backup and restore from the first interactive logon.
pub(super) const TASK_DOCUMENT_HEAD: &str = concat!(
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
    "      <Arguments>",
);
pub(super) const TASK_DOCUMENT_TAIL: &str = concat!(
    "</Arguments>\n",
    "    </Exec>\n",
    "  </Actions>\n",
    "</Task>\n",
);
// 교시: "사용자 입장에서 그 어떠한 창도 띄우지 않아야 한다." The elevated
// installer reaches the Windows Firewall through its automation interfaces.
pub(super) const FIREWALL_POLICY_CLSID: GUID =
    GUID::from_u128(0xe2b3_c97f_6ae1_41ac_817a_f6f9_2166_d7dd);
pub(super) const FIREWALL_POLICY_IID: GUID =
    GUID::from_u128(0x9832_5047_c671_4174_8d81_defc_d3f0_3186);
pub(super) const FIREWALL_RULE_CLSID: GUID =
    GUID::from_u128(0x2c5b_c43e_3369_4c33_ab0c_be94_6967_7af4);
pub(super) const FIREWALL_RULE_IID: GUID =
    GUID::from_u128(0xaf23_0d27_baba_4e42_aced_f524_f22c_fce2);
// INetFwPolicy2: eleven profile, enablement, interface, inbound, notification
// and unicast members precede get_Rules.
pub(super) const POLICY_METHODS_BEFORE_RULES: usize = 11;
// INetFwRule: the description pair and the application getter precede
// put_ApplicationName.
pub(super) const RULE_METHODS_BEFORE_APPLICATION: usize = 3;
// INetFwRule: the service, protocol and port pairs and the local address
// getter precede put_LocalAddresses.
pub(super) const RULE_METHODS_BEFORE_LOCAL_ADDRESSES: usize = 9;
// INetFwRule: the remote address and ICMP pairs and the direction getter
// precede put_Direction.
pub(super) const RULE_METHODS_BEFORE_DIRECTION: usize = 5;
// INetFwRule: the interface and interface type pairs and the enabled getter
// precede put_Enabled.
pub(super) const RULE_METHODS_BEFORE_ENABLED: usize = 5;
// INetFwRule: the grouping, profile and edge traversal pairs and the action
// getter precede put_Action.
pub(super) const RULE_METHODS_BEFORE_ACTION: usize = 7;
pub(super) const FIREWALL_INBOUND: i32 = 1;
pub(super) const FIREWALL_ALLOW: i32 = 1;
pub(super) const FIREWALL_RULE_NOT_FOUND: i32 = 0x8007_0002u32 as i32;
pub(super) const VARIANT_TRUE: i16 = -1;
