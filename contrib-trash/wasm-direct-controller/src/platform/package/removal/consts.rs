// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다.
// 서브시스템 등 gated 된 mod 는 mod 별로 consts.rs 를 운용한다."
use windows_sys::core::GUID;

pub(super) const PACKAGE_CATALOG: &str =
    "Windows.ApplicationModel.PackageCatalog";
pub(super) const CATALOG_STATICS_IID: GUID =
    GUID::from_u128(0xa18c9696_e65b_4634_ba21_5e63eb7244a7);
// 교시: "Windows 추가/제거 창에서 컨트롤러 '수정'이 아닌 '제거'를 눌렀을
// 경우, 별도의 창을 띄워 확인하지 않고 즉시 제거한다."
// The handler answers IUnknown, IAgileObject and the
// TypedEventHandler<PackageCatalog, PackageUninstallingEventArgs> delegate.
pub(super) const HANDLER_INTERFACES: [GUID; 3] = [
    GUID::from_u128(0x00000000_0000_0000_c000_000000000046),
    GUID::from_u128(0x94ea2b94_e9cc_49e0_c0ff_ee64ca8f5b90),
    GUID::from_u128(0xbd636cf1_541f_53ea_8efc_e1604a395b1a),
];
// IPackageCatalog: the staging, installing and updating event pairs precede
// add_PackageUninstalling.
pub(super) const CATALOG_METHODS_BEFORE_UNINSTALLING: usize = 6;
// IPackageId: the name, version, architecture, resource, publisher and
// publisher ID members precede get_FullName.
pub(super) const PACKAGE_ID_METHODS_BEFORE_FULL_NAME: usize = 6;
