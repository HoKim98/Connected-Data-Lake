// 교시: "서브시스템 등 gated 된 mod 는 mod 별로 consts.rs 를 운용한다."
pub(super) const DIRECTORY: &str = ".kube";
pub(super) const CONFIG: &str = "config";
pub(super) const REQUEST_SECONDS: u64 = 15;
pub(crate) const PROGRAM: &str = "kubectl";
pub(super) const ENV_KUBECONFIG: &str = "KUBECONFIG";
pub(super) const REQUEST_TIMEOUT: &str = "15s";
pub(super) const NAMESPACES: &str = "/api/v1/namespaces";
pub(super) const NODES: &str = "/api/v1/nodes";
pub(super) const STORAGE_CLASSES: &str =
    "/apis/storage.k8s.io/v1/storageclasses";
pub(super) const VOLUMES: &str = "/api/v1/persistentvolumes";
pub(super) const CLAIMS: &str = "persistentvolumeclaims";
pub(super) const NODE_KIND: &str = "Node";
pub(super) const NODE_FEATURE_LABEL: &str = "feature.node.kubernetes.io/";
