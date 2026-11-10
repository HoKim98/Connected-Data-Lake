//! Every constant this crate defines.

pub(crate) mod clock {
    /// The alphabet Kubernetes uses for `generateName`: consonants and digits
    /// free of look-alikes.
    pub(crate) const ALPHABET: &[u8] = b"bcdfghjklmnpqrstvwxz2456789";
}

pub(crate) mod control {
    /// Passes one reconcile runs at most.
    pub(crate) const PASSES: usize = 8;

    pub(crate) mod events {
        /// Seconds an event stays after its last occurrence.
        pub(crate) const EVENT_SECS: i64 = 3600;
    }

    pub(crate) mod nodes {
        /// The taints a node carries while its kubelet stays silent
        /// (`unreachable`) or reports its `Ready` condition false
        /// (`not-ready`).
        pub(crate) const UNREACHABLE: &str = "node.kubernetes.io/unreachable";
        pub(crate) const NOT_READY: &str = "node.kubernetes.io/not-ready";
    }

    pub(crate) mod scheduler {
        /// The annotation listing a pod's grants.
        pub const GRANTS: &str = "polylogy.io/grants";

        /// Pod annotations that set a demand.
        pub const FOOTPRINT: &str = "polylogy.io/footprint-bytes";
        pub const COUNTS: &str = "polylogy.io/counts";
        pub const WORKLOAD: &str = "polylogy.io/workload";
        pub const TRANSLATED: &str = "polylogy.io/translated";

        /// The runtime class whose pods take their cards through VFIO.
        pub const VFIO_RUNTIME: &str = "polylogy-vfio";
    }

    pub(crate) mod services {
        /// The label marking the Endpoints this controller writes.
        pub(crate) const MANAGED_BY: &str =
            "endpoints.kubernetes.io/managed-by";
        pub(crate) const MANAGER: &str = "polylogy-kube";

        /// The label naming the Service of an EndpointSlice.
        pub(crate) const SERVICE_NAME: &str = "kubernetes.io/service-name";
    }

    pub(crate) mod volumes {
        /// The annotation the scheduler writes with the node of a claim's first
        /// consumer.
        pub const SELECTED_NODE: &str = "volume.kubernetes.io/selected-node";
    }

    pub(crate) mod workloads {
        /// The label naming the template a ReplicaSet and its pods come from.
        pub const TEMPLATE: &str = "polylogy.io/template";

        /// The cron field that names every value.
        pub(crate) const ANY: &str = "*";

        /// Finished jobs a CronJob keeps.
        pub(crate) const FINISHED_KEPT: usize = 3;

        /// The finalizer a job pod carries until its job counted it.
        pub(crate) const JOB_TRACKING: &str =
            "batch.kubernetes.io/job-tracking";
    }
}

pub(crate) mod defaults {
    /// The namespace finalizer the namespace controller owns.
    pub const NAMESPACE_FINALIZER: &str = "kubernetes";
}

pub(crate) mod discovery {
    /// The media type of aggregated discovery.
    pub const AGGREGATED: &str =
        "application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList";

    /// The media type of aggregated discovery at v2beta1.
    pub const AGGREGATED_BETA: &str = "application/json;g=apidiscovery.k8s.io;v=v2beta1;as=APIGroupDiscoveryList";
}

pub(crate) mod io {
    /// Bytes one `pread` asks for past the size the file reported at open.
    pub(crate) const CHUNK: u64 = 64 << 10;

    /// `flock` operations.
    pub const LOCK_SH: i32 = 1;
    pub const LOCK_EX: i32 = 2;
    pub const LOCK_NB: i32 = 4;
    pub const LOCK_UN: i32 = 8;
}

pub(crate) mod openapi {
    /// The definition names of the metadata every object and list carries.
    pub(crate) const OBJECT_META: &str =
        "io.k8s.apimachinery.pkg.apis.meta.v1.ObjectMeta";
    pub(crate) const LIST_META: &str =
        "io.k8s.apimachinery.pkg.apis.meta.v1.ListMeta";
    pub(crate) const STATUS: &str =
        "io.k8s.apimachinery.pkg.apis.meta.v1.Status";

    /// The media type of the OpenAPI v2 document in protobuf.
    pub const V2_PROTOBUF: &str =
        "application/com.github.proto-openapi.spec.v2.v1.0+protobuf";
}

pub(crate) mod proto {
    use crate::proto::{
        Field,
        Ty::{
            Bool, Int, IntOrString, MapBytes, MapQuantity, MapStr, Msg, Str,
            Time,
        },
        f, r,
    };

    /// The field numbers of the `generated.proto` messages kubectl's typed
    /// clients write, by message name.
    pub(crate) const SCHEMA: &[(&[&str], &[Field])] = &[
        (
            &["ObjectMeta"],
            &[
                f(1, "name", Str),
                f(2, "generateName", Str),
                f(3, "namespace", Str),
                f(5, "uid", Str),
                f(6, "resourceVersion", Str),
                f(7, "generation", Int),
                f(8, "creationTimestamp", Time),
                f(9, "deletionTimestamp", Time),
                f(10, "deletionGracePeriodSeconds", Int),
                f(11, "labels", MapStr),
                f(12, "annotations", MapStr),
                r(13, "ownerReferences", Msg("OwnerReference")),
                r(14, "finalizers", Str),
            ],
        ),
        (
            &["OwnerReference"],
            &[
                f(1, "kind", Str),
                f(3, "name", Str),
                f(4, "uid", Str),
                f(5, "apiVersion", Str),
                f(6, "controller", Bool),
                f(7, "blockOwnerDeletion", Bool),
            ],
        ),
        (
            &["LabelSelector"],
            &[
                f(1, "matchLabels", MapStr),
                r(2, "matchExpressions", Msg("Requirement")),
            ],
        ),
        (
            &["Requirement"],
            &[f(1, "key", Str), f(2, "operator", Str), r(3, "values", Str)],
        ),
        (
            &["ObjectReference"],
            &[
                f(1, "kind", Str),
                f(2, "namespace", Str),
                f(3, "name", Str),
                f(4, "uid", Str),
                f(5, "apiVersion", Str),
                f(6, "resourceVersion", Str),
                f(7, "fieldPath", Str),
            ],
        ),
        (&["LocalObjectReference"], &[f(1, "name", Str)]),
        (
            &["Namespace"],
            &[
                f(1, "metadata", Msg("ObjectMeta")),
                f(2, "spec", Msg("NamespaceSpec")),
            ],
        ),
        (&["NamespaceSpec"], &[r(1, "finalizers", Str)]),
        (
            &["ConfigMap"],
            &[
                f(1, "metadata", Msg("ObjectMeta")),
                f(2, "data", MapStr),
                f(3, "binaryData", MapBytes),
                f(4, "immutable", Bool),
            ],
        ),
        (
            &["Secret"],
            &[
                f(1, "metadata", Msg("ObjectMeta")),
                f(2, "data", MapBytes),
                f(3, "type", Str),
                f(4, "stringData", MapStr),
                f(5, "immutable", Bool),
            ],
        ),
        (
            &["ServiceAccount"],
            &[
                f(1, "metadata", Msg("ObjectMeta")),
                r(2, "secrets", Msg("ObjectReference")),
                r(3, "imagePullSecrets", Msg("LocalObjectReference")),
                f(4, "automountServiceAccountToken", Bool),
            ],
        ),
        (
            &["Service"],
            &[
                f(1, "metadata", Msg("ObjectMeta")),
                f(2, "spec", Msg("ServiceSpec")),
            ],
        ),
        (
            &["ServiceSpec"],
            &[
                r(1, "ports", Msg("ServicePort")),
                f(2, "selector", MapStr),
                f(3, "clusterIP", Str),
                f(4, "type", Str),
                r(5, "externalIPs", Str),
                f(7, "sessionAffinity", Str),
                f(8, "loadBalancerIP", Str),
                r(9, "loadBalancerSourceRanges", Str),
                f(10, "externalName", Str),
                f(11, "externalTrafficPolicy", Str),
                f(12, "healthCheckNodePort", Int),
                f(13, "publishNotReadyAddresses", Bool),
                f(17, "ipFamilyPolicy", Str),
                r(18, "clusterIPs", Str),
                r(19, "ipFamilies", Str),
                f(20, "allocateLoadBalancerNodePorts", Bool),
                f(21, "loadBalancerClass", Str),
                f(22, "internalTrafficPolicy", Str),
            ],
        ),
        (
            &["ServicePort"],
            &[
                f(1, "name", Str),
                f(2, "protocol", Str),
                f(3, "port", Int),
                f(4, "targetPort", IntOrString),
                f(5, "nodePort", Int),
                f(6, "appProtocol", Str),
            ],
        ),
        (
            &["Pod"],
            &[
                f(1, "metadata", Msg("ObjectMeta")),
                f(2, "spec", Msg("PodSpec")),
            ],
        ),
        (
            &["PodTemplateSpec"],
            &[
                f(1, "metadata", Msg("ObjectMeta")),
                f(2, "spec", Msg("PodSpec")),
            ],
        ),
        (
            &["PodSpec"],
            &[
                r(1, "volumes", Msg("Volume")),
                r(2, "containers", Msg("Container")),
                f(3, "restartPolicy", Str),
                f(4, "terminationGracePeriodSeconds", Int),
                f(5, "activeDeadlineSeconds", Int),
                f(6, "dnsPolicy", Str),
                f(7, "nodeSelector", MapStr),
                f(8, "serviceAccountName", Str),
                f(10, "nodeName", Str),
                f(11, "hostNetwork", Bool),
                f(12, "hostPID", Bool),
                f(13, "hostIPC", Bool),
                r(15, "imagePullSecrets", Msg("LocalObjectReference")),
                f(16, "hostname", Str),
                f(17, "subdomain", Str),
                f(19, "schedulerName", Str),
                r(20, "initContainers", Msg("Container")),
                f(21, "automountServiceAccountToken", Bool),
                r(22, "tolerations", Msg("Toleration")),
                f(24, "priorityClassName", Str),
                f(25, "priority", Int),
                f(29, "runtimeClassName", Str),
                f(30, "enableServiceLinks", Bool),
            ],
        ),
        (&["Volume"], &[f(1, "name", Str)]),
        (
            &["Container"],
            &[
                f(1, "name", Str),
                f(2, "image", Str),
                r(3, "command", Str),
                r(4, "args", Str),
                f(5, "workingDir", Str),
                r(6, "ports", Msg("ContainerPort")),
                r(7, "env", Msg("EnvVar")),
                f(8, "resources", Msg("ResourceRequirements")),
                r(9, "volumeMounts", Msg("VolumeMount")),
                f(13, "terminationMessagePath", Str),
                f(14, "imagePullPolicy", Str),
                f(16, "stdin", Bool),
                f(17, "stdinOnce", Bool),
                f(18, "tty", Bool),
                f(20, "terminationMessagePolicy", Str),
            ],
        ),
        (
            &["ContainerPort"],
            &[
                f(1, "name", Str),
                f(2, "hostPort", Int),
                f(3, "containerPort", Int),
                f(4, "protocol", Str),
                f(5, "hostIP", Str),
            ],
        ),
        (&["EnvVar"], &[f(1, "name", Str), f(2, "value", Str)]),
        (
            &["ResourceRequirements"],
            &[f(1, "limits", MapQuantity), f(2, "requests", MapQuantity)],
        ),
        (
            &["VolumeMount"],
            &[
                f(1, "name", Str),
                f(2, "readOnly", Bool),
                f(3, "mountPath", Str),
                f(4, "subPath", Str),
            ],
        ),
        (
            &["Toleration"],
            &[
                f(1, "key", Str),
                f(2, "operator", Str),
                f(3, "value", Str),
                f(4, "effect", Str),
                f(5, "tolerationSeconds", Int),
            ],
        ),
        (
            &["Deployment"],
            &[
                f(1, "metadata", Msg("ObjectMeta")),
                f(2, "spec", Msg("DeploymentSpec")),
            ],
        ),
        (
            &["DeploymentSpec"],
            &[
                f(1, "replicas", Int),
                f(2, "selector", Msg("LabelSelector")),
                f(3, "template", Msg("PodTemplateSpec")),
                f(4, "strategy", Msg("DeploymentStrategy")),
                f(5, "minReadySeconds", Int),
                f(7, "paused", Bool),
                f(9, "progressDeadlineSeconds", Int),
            ],
        ),
        (
            &["DeploymentStrategy"],
            &[
                f(1, "type", Str),
                f(2, "rollingUpdate", Msg("RollingUpdate")),
            ],
        ),
        (
            &["RollingUpdate"],
            &[
                f(1, "maxUnavailable", IntOrString),
                f(2, "maxSurge", IntOrString),
            ],
        ),
        (
            &["Job"],
            &[
                f(1, "metadata", Msg("ObjectMeta")),
                f(2, "spec", Msg("JobSpec")),
            ],
        ),
        (
            &["JobSpec"],
            &[
                f(1, "parallelism", Int),
                f(2, "completions", Int),
                f(3, "activeDeadlineSeconds", Int),
                f(4, "selector", Msg("LabelSelector")),
                f(5, "manualSelector", Bool),
                f(6, "template", Msg("PodTemplateSpec")),
                f(7, "backoffLimit", Int),
                f(8, "ttlSecondsAfterFinished", Int),
                f(9, "completionMode", Str),
                f(10, "suspend", Bool),
            ],
        ),
        (
            &["CronJob"],
            &[
                f(1, "metadata", Msg("ObjectMeta")),
                f(2, "spec", Msg("CronJobSpec")),
            ],
        ),
        (
            &["CronJobSpec"],
            &[
                f(1, "schedule", Str),
                f(2, "startingDeadlineSeconds", Int),
                f(3, "concurrencyPolicy", Str),
                f(4, "suspend", Bool),
                f(5, "jobTemplate", Msg("JobTemplateSpec")),
                f(8, "timeZone", Str),
            ],
        ),
        (
            &["JobTemplateSpec"],
            &[
                f(1, "metadata", Msg("ObjectMeta")),
                f(2, "spec", Msg("JobSpec")),
            ],
        ),
        (
            &["PriorityClass"],
            &[
                f(1, "metadata", Msg("ObjectMeta")),
                f(2, "value", Int),
                f(3, "globalDefault", Bool),
                f(4, "description", Str),
                f(5, "preemptionPolicy", Str),
            ],
        ),
        (
            &["ResourceQuota"],
            &[
                f(1, "metadata", Msg("ObjectMeta")),
                f(2, "spec", Msg("ResourceQuotaSpec")),
            ],
        ),
        (
            &["ResourceQuotaSpec"],
            &[f(1, "hard", MapQuantity), r(2, "scopes", Str)],
        ),
        (
            &["Eviction"],
            &[
                f(1, "metadata", Msg("ObjectMeta")),
                f(2, "deleteOptions", Msg("DeleteOptions")),
            ],
        ),
        (
            &["DeleteOptions"],
            &[
                f(1, "gracePeriodSeconds", Int),
                f(2, "preconditions", Msg("Preconditions")),
                f(3, "orphanDependents", Bool),
                f(4, "propagationPolicy", Str),
                r(5, "dryRun", Str),
            ],
        ),
        (
            &["Preconditions"],
            &[f(1, "uid", Str), f(2, "resourceVersion", Str)],
        ),
        (
            &["Role", "ClusterRole"],
            &[
                f(1, "metadata", Msg("ObjectMeta")),
                r(2, "rules", Msg("PolicyRule")),
            ],
        ),
        (
            &["PolicyRule"],
            &[
                r(1, "verbs", Str),
                r(2, "apiGroups", Str),
                r(3, "resources", Str),
                r(4, "resourceNames", Str),
                r(5, "nonResourceURLs", Str),
            ],
        ),
        (
            &["RoleBinding", "ClusterRoleBinding"],
            &[
                f(1, "metadata", Msg("ObjectMeta")),
                r(2, "subjects", Msg("Subject")),
                f(3, "roleRef", Msg("RoleRef")),
            ],
        ),
        (
            &["Subject"],
            &[
                f(1, "kind", Str),
                f(2, "apiGroup", Str),
                f(3, "name", Str),
                f(4, "namespace", Str),
            ],
        ),
        (
            &["RoleRef"],
            &[f(1, "apiGroup", Str), f(2, "kind", Str), f(3, "name", Str)],
        ),
        (
            &["PodDisruptionBudget"],
            &[
                f(1, "metadata", Msg("ObjectMeta")),
                f(2, "spec", Msg("PodDisruptionBudgetSpec")),
            ],
        ),
        (
            &["PodDisruptionBudgetSpec"],
            &[
                f(1, "minAvailable", IntOrString),
                f(2, "selector", Msg("LabelSelector")),
                f(3, "maxUnavailable", IntOrString),
                f(4, "unhealthyPodEvictionPolicy", Str),
            ],
        ),
        (
            &["Binding"],
            &[
                f(1, "metadata", Msg("ObjectMeta")),
                f(2, "target", Msg("ObjectReference")),
            ],
        ),
        (
            &["Lease"],
            &[
                f(1, "metadata", Msg("ObjectMeta")),
                f(2, "spec", Msg("LeaseSpec")),
            ],
        ),
        (
            &["LeaseSpec"],
            &[
                f(1, "holderIdentity", Str),
                f(2, "leaseDurationSeconds", Int),
                f(3, "acquireTime", Time),
                f(4, "renewTime", Time),
                f(5, "leaseTransitions", Int),
            ],
        ),
    ];

    /// The fields Go keeps behind a pointer: there a zero on the wire is a
    /// value the writer set. Every other scalar zero is a field the writer left
    /// empty, as JSON's `omitempty` leaves it out.
    pub(crate) const SET_ZEROS: &[&str] = &[
        "activeDeadlineSeconds",
        "automountServiceAccountToken",
        "backoffLimit",
        "blockOwnerDeletion",
        "completions",
        "controller",
        "enableServiceLinks",
        "gracePeriodSeconds",
        "immutable",
        "manualSelector",
        "parallelism",
        "priority",
        "replicas",
        "startingDeadlineSeconds",
        "suspend",
        "terminationGracePeriodSeconds",
        "tolerationSeconds",
        "ttlSecondsAfterFinished",
        "value",
    ];
}

pub(crate) mod registry {
    use crate::registry::{Builtin, row};

    /// The categories and subresources the built-in rows name.
    pub(crate) const ALL: &[&str] = &["all"];
    pub(crate) const POLYLOGY: &[&str] = &["polylogy"];
    pub(crate) const STATUS: &[&str] = &["status"];
    pub(crate) const SCALE: &[&str] = &["scale", "status"];
    pub(crate) const NONE: &[&str] = &[];

    /// The resources every server serves.
    pub(crate) const BUILTINS: &[Builtin] = &[
        row("", "v1", "Binding", "bindings", true, NONE, NONE, NONE),
        row(
            "",
            "v1",
            "ConfigMap",
            "configmaps",
            true,
            &["cm"],
            NONE,
            NONE,
        ),
        row(
            "",
            "v1",
            "Endpoints",
            "endpoints",
            true,
            &["ep"],
            NONE,
            NONE,
        ),
        row("", "v1", "Event", "events", true, &["ev"], NONE, NONE),
        row(
            "",
            "v1",
            "LimitRange",
            "limitranges",
            true,
            &["limits"],
            NONE,
            NONE,
        ),
        row(
            "",
            "v1",
            "Namespace",
            "namespaces",
            false,
            &["ns"],
            NONE,
            &["finalize", "status"],
        ),
        row("", "v1", "Node", "nodes", false, &["no"], NONE, STATUS),
        row(
            "",
            "v1",
            "PersistentVolumeClaim",
            "persistentvolumeclaims",
            true,
            &["pvc"],
            NONE,
            STATUS,
        ),
        row(
            "",
            "v1",
            "PersistentVolume",
            "persistentvolumes",
            false,
            &["pv"],
            NONE,
            STATUS,
        ),
        row(
            "",
            "v1",
            "Pod",
            "pods",
            true,
            &["po"],
            ALL,
            &[
                "attach",
                "binding",
                "eviction",
                "exec",
                "log",
                "portforward",
                "status",
            ],
        ),
        row(
            "",
            "v1",
            "PodTemplate",
            "podtemplates",
            true,
            NONE,
            NONE,
            NONE,
        ),
        row(
            "",
            "v1",
            "ReplicationController",
            "replicationcontrollers",
            true,
            &["rc"],
            ALL,
            SCALE,
        ),
        row(
            "",
            "v1",
            "ResourceQuota",
            "resourcequotas",
            true,
            &["quota"],
            NONE,
            STATUS,
        ),
        row("", "v1", "Secret", "secrets", true, NONE, NONE, NONE),
        row(
            "",
            "v1",
            "ServiceAccount",
            "serviceaccounts",
            true,
            &["sa"],
            NONE,
            NONE,
        ),
        row("", "v1", "Service", "services", true, &["svc"], ALL, STATUS),
        row(
            "apiextensions.k8s.io",
            "v1",
            "CustomResourceDefinition",
            "customresourcedefinitions",
            false,
            &["crd", "crds"],
            NONE,
            STATUS,
        ),
        row(
            "apps",
            "v1",
            "ControllerRevision",
            "controllerrevisions",
            true,
            NONE,
            NONE,
            NONE,
        ),
        row(
            "authorization.k8s.io",
            "v1",
            "SelfSubjectAccessReview",
            "selfsubjectaccessreviews",
            false,
            NONE,
            NONE,
            NONE,
        ),
        row(
            "authorization.k8s.io",
            "v1",
            "SelfSubjectRulesReview",
            "selfsubjectrulesreviews",
            false,
            NONE,
            NONE,
            NONE,
        ),
        row(
            "autoscaling",
            "v2",
            "HorizontalPodAutoscaler",
            "horizontalpodautoscalers",
            true,
            &["hpa"],
            ALL,
            STATUS,
        ),
        row(
            "apps",
            "v1",
            "DaemonSet",
            "daemonsets",
            true,
            &["ds"],
            ALL,
            STATUS,
        ),
        row(
            "apps",
            "v1",
            "Deployment",
            "deployments",
            true,
            &["deploy"],
            ALL,
            SCALE,
        ),
        row(
            "apps",
            "v1",
            "ReplicaSet",
            "replicasets",
            true,
            &["rs"],
            ALL,
            SCALE,
        ),
        row(
            "apps",
            "v1",
            "StatefulSet",
            "statefulsets",
            true,
            &["sts"],
            ALL,
            SCALE,
        ),
        row(
            "batch",
            "v1",
            "CronJob",
            "cronjobs",
            true,
            &["cj"],
            ALL,
            STATUS,
        ),
        row("batch", "v1", "Job", "jobs", true, NONE, ALL, STATUS),
        row(
            "coordination.k8s.io",
            "v1",
            "Lease",
            "leases",
            true,
            NONE,
            NONE,
            NONE,
        ),
        row(
            "discovery.k8s.io",
            "v1",
            "EndpointSlice",
            "endpointslices",
            true,
            NONE,
            NONE,
            NONE,
        ),
        row(
            "networking.k8s.io",
            "v1",
            "Ingress",
            "ingresses",
            true,
            &["ing"],
            NONE,
            STATUS,
        ),
        row(
            "networking.k8s.io",
            "v1",
            "IngressClass",
            "ingressclasses",
            false,
            NONE,
            NONE,
            NONE,
        ),
        row(
            "networking.k8s.io",
            "v1",
            "NetworkPolicy",
            "networkpolicies",
            true,
            &["netpol"],
            NONE,
            NONE,
        ),
        row(
            "node.k8s.io",
            "v1",
            "RuntimeClass",
            "runtimeclasses",
            false,
            NONE,
            NONE,
            NONE,
        ),
        row(
            "policy",
            "v1",
            "PodDisruptionBudget",
            "poddisruptionbudgets",
            true,
            &["pdb"],
            NONE,
            STATUS,
        ),
        row(
            "polylogy.io",
            "v1",
            "AcceleratorClass",
            "acceleratorclasses",
            false,
            &["acc"],
            POLYLOGY,
            NONE,
        ),
        row(
            "polylogy.io",
            "v1",
            "DeviceLease",
            "deviceleases",
            true,
            &["dl"],
            POLYLOGY,
            STATUS,
        ),
        row(
            "polylogy.io",
            "v1",
            "NetworkScope",
            "networkscopes",
            false,
            &["netscope"],
            POLYLOGY,
            NONE,
        ),
        row(
            "polylogy.io",
            "v1",
            "Topology",
            "topologies",
            false,
            &["topo"],
            POLYLOGY,
            STATUS,
        ),
        row(
            "rbac.authorization.k8s.io",
            "v1",
            "ClusterRoleBinding",
            "clusterrolebindings",
            false,
            NONE,
            NONE,
            NONE,
        ),
        row(
            "rbac.authorization.k8s.io",
            "v1",
            "ClusterRole",
            "clusterroles",
            false,
            NONE,
            NONE,
            NONE,
        ),
        row(
            "rbac.authorization.k8s.io",
            "v1",
            "RoleBinding",
            "rolebindings",
            true,
            NONE,
            NONE,
            NONE,
        ),
        row(
            "rbac.authorization.k8s.io",
            "v1",
            "Role",
            "roles",
            true,
            NONE,
            NONE,
            NONE,
        ),
        row(
            "scheduling.k8s.io",
            "v1",
            "PriorityClass",
            "priorityclasses",
            false,
            &["pc"],
            NONE,
            NONE,
        ),
        row(
            "storage.k8s.io",
            "v1",
            "CSIDriver",
            "csidrivers",
            false,
            NONE,
            NONE,
            NONE,
        ),
        row(
            "storage.k8s.io",
            "v1",
            "CSINode",
            "csinodes",
            false,
            NONE,
            NONE,
            NONE,
        ),
        row(
            "storage.k8s.io",
            "v1",
            "StorageClass",
            "storageclasses",
            false,
            &["sc"],
            NONE,
            NONE,
        ),
        row(
            "storage.k8s.io",
            "v1",
            "VolumeAttachment",
            "volumeattachments",
            false,
            NONE,
            NONE,
            STATUS,
        ),
    ];

    /// The order groups appear in discovery: the core group first, then the
    /// named groups in the order Kubernetes lists them, then the rest.
    pub(crate) const GROUP_ORDER: &[&str] = &[
        "",
        "apps",
        "authorization.k8s.io",
        "autoscaling",
        "batch",
        "networking.k8s.io",
        "policy",
        "rbac.authorization.k8s.io",
        "storage.k8s.io",
        "apiextensions.k8s.io",
        "scheduling.k8s.io",
        "coordination.k8s.io",
        "node.k8s.io",
        "discovery.k8s.io",
        "polylogy.io",
    ];
}

pub(crate) mod settings {
    /// The configuration file every polylogy crate reads.
    pub const CONFIG_PATH: &str = "/etc/polylogy/config.json";
}

pub(crate) mod table {
    use crate::table::{Col, col};

    /// The columns every table answer opens with.
    pub(crate) const NAME: Col = Col {
        name: "Name",
        kind: "string",
        format: "name",
        priority: 0,
        description: "Name must be unique within a namespace.",
    };

    pub(crate) const AGE: Col = col(
        "Age",
        0,
        "CreationTimestamp is a timestamp representing the server time when this object was created.",
    );
}
