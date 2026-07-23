# Nomenclature

This file governs every abbreviation, symbol, condition label, and specialized term in `main.tex`. Predecessor terms retain the meanings given by the Connectable Data Lake and Connected Data Lake papers. Present-paper terms describe only the fixed experiment.

## Predecessor terms permitted throughout the paper

| Term | Meaning and source scope |
|---|---|
| Connectable Data Lake | Framework that automates provisioning and inter-regional synchronization of object storage and datasets; the later Connected paper calls it the Ops-centric layer for physical and logical orchestration of storage infrastructure. |
| Connected Data Lake | Dev-centric programmable storage layer that injects programmable compute capabilities into storage provisioned by Connectable. |
| independent but complementary | Connected's relation between the two frameworks; the paper does not claim an integrated implementation. |
| Data Pond | Independently deployed and managed object-storage unit. |
| Model | Connectable resource defining dataset metadata and schema. |
| ModelStorage | Connectable resource managing storage in Owned, Borrowed, or Cloned mode. |
| ModelStorageBinding | Connectable resource binding a dataset to storage in Owned or Cloned mode. |
| Owned / Borrowed / Cloned | ModelStorage modes; Borrowed is not a ModelStorageBinding mode. |
| Pull / Push | Connectable dataset-synchronization operations. |
| Always / OnCreate / OnDelete / Never | Connectable rules applied to Pull and Push. |
| storage synchronization | Continuous one-directional, one-to-one storage mirroring from source to target. |
| Direct Node Access | Connectable future direction for direct control of node resources. |
| “Decentralized Page Group” | Connectable future direction for decentralized page management and topology-aware volume placement. |
| Accelerated Data Transfer | Connectable future direction for processing or offload at network and storage layers. |
| Ops-centric / Dev-centric | Connected's names for the Connectable orchestration layer and Connected programmable-compute layer. |
| dataset provisioning | Allocation of appropriate virtual or logical storage space. |
| storage provisioning | Allocation of appropriate physical storage space. |
| physical location of the data | Connected's physical-storage consequence of dataset migration. |
| Data Source | Connected Table 6 column; the experiment adopts that vocabulary and defines its levels by selection of a fixed server-local copy or a fixed copy on a separate storage node. The selection is not provisioning, migration, or storage-placement change. |
| compute-pulls-data | Connected's conventional relation in which computation retrieves data for processing. |
| data operation offloading | Connected's relation in which data operations execute within the storage node. The experiment does not classify server-node filtering as predecessor conformance; it reproduces only the filtered-data behavior at Result Return. |
| in-storage-node | Connected property: user code executes on the same node that holds the data without an additional network hop. The experiment does not reclassify predecessor conformance. |
| Storage Provisioning | First step in Connected's five-step workflow. |
| Overlay Configuration | Second step in Connected's five-step workflow. |
| Logic Deployment | Third step in Connected's five-step workflow. |
| API Binding & Execution | Fourth step in Connected's five-step workflow. |
| Result Return | Fifth step in Connected's five-step workflow; only filtered data are sent back across the network to the client. |
| Group B | Connected experiment group that compares client-side filtering with native and WebAssembly data operations through the gateway over the same Ceph-backed block device. |
| network transfer volume | Connected Group B metric: total volume of data transmitted over the network. |

## Present-paper experimental terms

| Term | Meaning | Scope |
|---|---|---|
| Data Source selection | Selection of which of the two fixed node copies supplies the input; both copies remain available and no placement or migration operation occurs. | General after first definition; every visual defines the levels. |
| server-local Data Source | Selection of the fixed input copy on the server node; an identical copy remains on the separate storage node. | Abstract and general prose after contextual definition; every visual defines the level. |
| separate storage-node Data Source | Selection of the fixed input copy on the separate storage node; an identical copy remains on the server node. | Abstract and general prose after contextual definition; every visual defines the level. |
| client filtering | The fixed `ERROR` line-selection operation executed at the client, following the compute-pulls-data relation. | General after first definition; every visual defines it. |
| server-node filtering | The same fixed operation executed at the server node; it reproduces only the filtered-data behavior described by Result Return. | General after first definition; every visual defines it. |
| application data transmitted | Reconciled sender and receiver application-byte count on one named experiment connection. It excludes framing, transport headers, retransmissions, link-layer traffic, switch traffic, storage-internal traffic, and ambient traffic. | Abstract and general prose after contextual definition; every visual repeats the boundary. |
| storage-node--server-node connection | First named experiment connection. It is absent when the Data Source is server-local. | Abstract and general prose after contextual definition; every visual defines it. |
| server-node--client-node connection | Second named experiment connection. It carries the complete input for client filtering or the filtered result for server-node filtering. | Abstract and general prose after contextual definition; every visual defines it. |
| absent connection | Condition state in which the named scheduled connection is not opened and all associated counters remain zero; it is not a host-wide traffic observation. | General after contextual definition; every visual defines it. |
| complete input / input | The fixed 31,788,301,041-byte Thunderbird log; Table IV uses “input” after defining the exact value in its caption. | Abstract and general prose after contextual definition; every visual gives the exact length. |
| filtered result / result | The fixed correct 6,966,888-byte output for records containing `ERROR`; Table IV uses “result” after defining the exact value in its caption. | Abstract and general prose after contextual definition; every visual gives the exact length. |
| four-condition block | One occurrence of both Data Source levels crossed with both operation locations. | Introduction and general prose after contextual definition. |
| endpoint-accounting protocol | Predeclared connection-state, sender/receiver application-byte, fixed-digest, and rejection rules for the two scheduled connection positions. Endpoint reconciliation is its integrity procedure, not a claimed tracing advance. | Introduction, Analysis, Discussion, and Conclusion after definition. |
| identification test | Role-level test of whether the correct Result Return payload, fixed by byte count and digest, identifies the preceding scheduled connection state; one verified matched pair with the same payload and different preceding states rejects identification. It is not a claim about timing, another client-visible observable, or either predecessor implementation. | Introduction, Analysis, Discussion, and Conclusion after definition. |
| role-level counterexample | The complete matched pair that rejects the identification tested by the paper within the disclosed roles, workload, block, and topology. | Introduction and Discussion after the identification test is defined. |
| pass | Table IV state showing that an opened connection's received stream reproduced the applicable fixed digest. | Table IV only; defined in its caption. |
| frozen executable | Byte-identical Rust experiment program used by all three roles and identified by its Secure Hash Algorithm 256-bit digest. | Analysis only. |
| four-condition schedule | Order of the four factor combinations fixed before the first result and identified by its digest. | Analysis only. |
| physical-role manifest | Fixed physical identities, interfaces, routes, data identities, and role assignments identified by its digest. | Analysis only. |
| C locale | Locale used by the pre-campaign literal-byte evaluator that produced the result oracle independently of the frozen experiment executable. | Analysis only. |
| Supplementary Artifact 1 / companion archive | Submitted archive accompanying the paper with the frozen executable, schedule, physical-role manifest, all four attempt records, separate endpoint records, completion markers, and portable per-condition checksums. | Analysis only. |
| `ERROR` | Fixed literal byte sequence used for line selection. | Research Lineage, Analysis, results, and their captions. |

## Abbreviations and cited system names

| Form | Expansion or role | Scope |
|---|---|---|
| AIDE | Cited system name. | Related work and its table only. |
| API | Application programming interface; it appears in the exact Connected step label API Binding & Execution and is expanded at first use. | Predecessor workflow only. |
| BBR | Bottleneck Bandwidth and Round-trip propagation time congestion control. | Experimental environment table only. |
| BPF-oF | Cited remote-storage pushdown system name. | Related work and its table only. |
| CPU | Central processing unit. | Experimental environment table only. |
| CUBIC | Cubic-function Transmission Control Protocol congestion control. | Experimental environment table only. |
| CXL | Compute Express Link; it occurs only in cited titles in the rendered bibliography because the prose uses the expanded form. | Bibliography only. |
| DDS | Cited data-processing-unit-optimized Disaggregated Storage system name. | Related work and its table only. |
| EXT4 | Fourth extended filesystem. | Experimental analysis and environment table only. |
| GNU | GNU's Not Unix. | Experimental environment table only. |
| GPL | GNU General Public License. | Experimental environment table only. |
| LGPL | GNU Lesser General Public License. | Experimental environment table only. |
| MEMTIS | Cited system name. | Related work and its table only. |
| MIT | Massachusetts Institute of Technology License name. | Experimental environment table only. |
| MTU | Maximum transmission unit. | Experimental environment table only. |
| NVMe | Non-Volatile Memory Express. | Experimental environment table only after caption definition. |
| SSD | Solid-state drive. | Experimental environment table only after caption definition. |
| TCP | Transmission Control Protocol. | Experimental environment table only. |
| TPP | Transparent Page Placement cited system name. | Related work and its table only. |
| UPP | Universal Predicate Pushdown cited system name. | Related work and its table only. |
| XRP | Cited system name. | Related work and its table only. |
| Alluxio, AnyBlob, Cloudburst, DockerSSD, Duhu, FlexPushdownDB, Fusion, Nomad, OffloadFS, RackBlox, Scalio, Shredder, Skyhook, SmartSSD, Snowflake | Cited system, device, or project names, not terms introduced by this paper. | Related work and its table only. |
| Loghub | Cited log collection containing the fixed Thunderbird dataset. | Analysis after source definition. |
| Thunderbird | Fixed supercomputer-log dataset used by the predecessor and present experiment. | Abstract and general prose after contextual definition. |
| Parquet | Cited columnar data format used by Fusion. | Related work only. |

## Units

| Unit | Meaning |
|---|---|
| B | bytes |
| s | seconds |
| GB | decimal gigabytes |
| MB | decimal megabytes |
| GiB | gibibytes |
| MiB | mebibytes |
| Mb/s | megabits per second |

## Environment-only names

Supermicro SYS-220BT-DNTR, Supermicro SYS-1029U-TN10RT, QuantaGrid D52G-4U, Intel Xeon Silver 4310, Intel Xeon Bronze 3204, Intel Xeon Gold 5118, Ubuntu, Linux, Rust, GNU C Library, CUBIC, BBR, EXT4, and the disclosed license identifiers are restricted to the experimental environment. Ceph, Kubernetes, WebAssembly, and Non-Volatile Memory Express may appear elsewhere only when reproducing a predecessor or cited-system role.

## Fixed author and funding text

IITP, ITRC, MSIT, MOTIR, GIST, AI, ICT, and every grant identifier occur only in the immutable author and funding block required by `PAPER-GUIDELINE.md` item 40. They are exempt from editable first-use rules.

## Prohibited terms and claims

The manuscript must not use H/G/C machine coins, I/O byte symbols, `selected storage source`, `selected instance`, `selected supplier`, `supplying set`, `two-check reference classification`, `both checks hold`, logical path-sum metrics, or a percentage computed by summing the two connections. It must not classify the predecessor's in-storage-node conformance. It must not equate the two application-data observations with hop count, packet traffic, link-layer traffic, or complete network transfer volume. It must not claim first storage-side execution, first query pushdown, first physical co-location, first network--storage co-design, first path telemetry, or first page/tier placement.
