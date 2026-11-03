// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub(super) const PROGRAM: &str = "data-pond-inventory";
pub(super) const ENV_KUBECONFIG: &str = "KUBECONFIG";
pub(super) const DIRECTORY: &str = ".kube";
pub(super) const CONFIG: &str = "config";
pub(super) const REQUEST_SECONDS: u64 = 15;
pub(super) const NAMESPACES: &str = "/api/v1/namespaces";
pub(super) const NODES: &str = "/api/v1/nodes";
pub(super) const STORAGE_CLASSES: &str =
    "/apis/storage.k8s.io/v1/storageclasses";
pub(super) const VOLUMES: &str = "/api/v1/persistentvolumes";
pub(super) const CLAIMS: &str = "persistentvolumeclaims";
#[cfg(windows)]
pub(super) const PATH_SEPARATOR: char = ';';
#[cfg(not(windows))]
pub(super) const PATH_SEPARATOR: char = ':';
