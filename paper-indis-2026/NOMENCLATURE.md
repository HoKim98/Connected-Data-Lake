# Nomenclature

This file governs terminology in `main.tex`. Terms are drawn from the two predecessor papers unless marked as a present-paper experimental term, cited system name, or experimental-environment name.

## Predecessor terms permitted throughout the paper

| Term | Meaning and source scope |
|---|---|
| Connectable Data Lake | Kubernetes Custom Resource Definition/Operator-based provisioning and synchronization framework for object storage and datasets; Connected frames it as Ops-centric. |
| Connected Data Lake | Dev-centric programmable data layer that adds WebAssembly data operations to provisioned storage. |
| Data Pond | Independently deployed and managed object-storage unit. |
| Model | Connectable resource defining dataset metadata and schema. |
| ModelStorage | Connectable resource that creates storage in Owned mode, refers to external storage in Borrowed mode, or replicates existing storage in Cloned mode. |
| ModelStorageBinding | Connectable resource binding a dataset to storage in Owned or Cloned mode. |
| Owned / Borrowed / Cloned | ModelStorage deployment modes; Borrowed is not a ModelStorageBinding mode. |
| Owned / Cloned | ModelStorageBinding modes for exclusive dataset management and synchronization, respectively. |
| Pull / Push | Dataset-synchronization actions. |
| Always / OnCreate / OnDelete / Never | Dataset-synchronization rules applied to Pull and Push. |
| Dataset Synchronization | Connectable dataset transfer controlled by ModelStorageBinding. |
| Data Pond Synchronization | Label in the Connectable Data Lake block of Connectable Figure 2. |
| storage synchronization | Connectable Section 4.2 relation: continuously active, one-to-one storage mirroring that is always one-directional. |
| Accelerated Data Transfer | Future-work label in the Connected Data Lake block of Connectable Figure 2; not an evaluated property. |
| Direct Node Access | Future-work label in the Connected Data Lake block of Connectable Figure 2 for direct hardware access; not a conformance rule. |
| “Decentralized Page Group” | Future-work label in the Connected Data Lake block of Connectable Figure 2 for decentralized page management and topology-aware placement; not an implemented protocol in the predecessor record. |
| Ops-centric / Dev-centric | Connected paper’s names for the Connectable orchestration axis and Connected programmable-compute axis. |
| compute-pulls-data | Connected name for the conventional relation in which computation retrieves data for processing. |
| data operation offloading | Connected's name for executing user-defined data operations within the storage node. In its evaluated log-filtering path, the gateway dispatches the operation, the filter reads the paper-labeled local block device through eDMA/io_uring, and only filtered data return to the client. |
| in-storage-node | Connected comparison-table property: execution on the same node that holds the data without an additional network hop. |
| Storage Provisioning | First step in Connected's five-step process. |
| Overlay Configuration | Second step in Connected's five-step process. |
| Logic Deployment | Third step in Connected's five-step process. |
| API Binding & Execution | Fourth step in Connected's five-step process. |
| Result Return | Fifth step in Connected's five-step process. |

## Present-paper experimental terms

| Term or symbol | Meaning | Scope |
|---|---|---|
| selected input supplier / selected input-supplying node | The physical machine whose assigned local copy supplies the operation input for one trial. This paper's operational term; it does not assert exclusive ownership because byte-identical copies remain on H and G. | General after first definition; every visual repeats the definition. |
| operation executes on C / operation executes on G | Present-paper assignments for the operation-execution machine. They are not Connected implementation modes. | General after first definition; every visual repeats the assignment. |
| G-supplied input | Input-source level in which G's local instance supplies the operation input; H retains a byte-identical copy. | General after first definition; every visual repeats the definition. |
| H-supplied input | Input-source level in which H's local instance supplies the operation input through H-to-G; G retains a byte-identical copy. | General after first definition; every visual repeats the definition. |
| H | Physical input-copy node; selected input supplier only in H-supplied trials. The private address is retained only in the experiment record. | General after first definition; every visual repeats it. |
| G | Fixed gateway, operation-execution node in G-executed trials, and selected supplier in G-supplied trials. The private address is retained only in the experiment record. | General after first definition; every visual repeats it. |
| C | Physically distinct client and operation-execution node in C-executed trials. The private address is retained only in the experiment record. | General after first definition; every visual repeats it. |
| I | Frozen complete input length: 31,788,301,041 bytes. | Experiment and results after definition; every visual repeats it. |
| O | Frozen independently computed correct-result length: 6,966,888 bytes. | Experiment and results after definition; every visual repeats it. |
| `V(H→G)` | Paper-defined reconciled application payload sent by H and received by G for a trial. It excludes framing and lower-layer headers. | General after first definition; every visual repeats it. |
| `V(G→C)` | Paper-defined reconciled application payload sent by G and received by C for a trial. It excludes framing and lower-layer headers. | General after first definition; every visual repeats it. |
| client-facing Result Return payload | In G-executed trials only, `V(G→C)` carrying the correct operation result toward C. This phrase combines Connected's Result Return boundary with the present-paper application-payload ledger; it is not full network transfer volume. | Research question, results, discussion, and conclusion only. |
| two-check reference classification | Present-paper selected-instance mapping motivated by Connected's two *in-storage-node* conditions: selected-supplier/executor identity equality and zero H-to-G operation-input payload. Both H and G retain copies, so it is not a Connected conformance judgment. Correctness and complete ledgers are eligibility checks. | General after definition; do not call it Connected's predicate, a source rule, or a new metric. |
| both checks hold / one or more checks fail / indeterminate | Manuscript labels for the present-paper reference outcomes. The first requires both checks; the second records a verified failure of either; the third records incomplete correctness or identity evidence. The raw experiment record may retain boolean classification fields. | General after the classification definition; every visual using a label repeats all three meanings. |
| preceding H-to-G operation-input transfer | Positive `V(H→G)` carrying the selected input from its source toward execution. It operationalizes the additional-network-hop phrase for this fixed topology and is not an Internet Protocol hop count. | Experiment, results, and discussion after first definition. |
| physical-machine identity / protocol fingerprint | Campaign-boundary identity tuple for the underlying physical machine, reconciled with the protocol fingerprint derived from machine and boot identifiers. Per-trial protocol fingerprints and endpoints identify participating machines; the fuller tuple is not claimed as independent per-trial evidence. | General after first definition; captions use the shorter physical-machine identity. |
| endpoint payload ledger | Reconciled sender/receiver application-payload observations for one named endpoint transfer. | General after first definition; every visual repeats it. |
| operation-input payload | Application payload carrying the complete selected input toward its execution machine. | General after first definition. |
| correctness oracle | Frozen correct-result byte length and digest computed independently before measurement. | Experiment and results after definition. |
| complete crossover block | One occurrence of all four selected-input-supplier/execution conditions. | Experiment and results after definition. |
| application framing | Bytes added by the experiment protocol and reported separately from application payload. | General after first definition; every visual repeats it. |
| `ERROR` / `Thunderbird.log` | Frozen literal selection sequence and dataset identifier used by the experiment. | Experiment and results only. |
| `op` | Figure-only abbreviation for the fixed operation. | Figure 1 only; its caption repeats the definition. |

## Abbreviations and cited system names

| Form | Expansion or role | Scope |
|---|---|---|
| API | Application Programming Interface. | General after first expansion. |
| Ops-to-Dev | Connected's name for the interaction workflow from infrastructure orchestration to programmable data operations. | Lineage after first definition. |
| BPF-oF | Cited remote-storage pushdown system name. | Related work only. |
| cgroup | Connectable's Linux control-group interface label for node-level control. | Research lineage and Direct Node Access discussion only. |
| CRD | Custom Resource Definition. | General after first expansion; captions repeat it. |
| CXL | Compute Express Link. | Research lineage only. |
| DDS | Cited data-processing-unit-optimized Disaggregated Storage system name. | Related work only. |
| DPU | Data processing unit. | Related work/captions after expansion. |
| eBPF | Extended Berkeley Packet Filter. | General after first expansion. |
| eDMA | Connected's name for an abstracted input/output instruction-set interface that connects WebAssembly modules to asynchronous input/output; the predecessor does not expand it as an acronym. | General after this source-defined role is stated. |
| EXT4 | Fourth extended filesystem. | Experimental analysis, environment, and results after first expansion; captions repeat it. |
| HTTP | Hypertext Transfer Protocol. | Published environment only. |
| I/O | Input/output. | Experimental environment and predecessor descriptions after first expansion; captions repeat it. |
| OSD | Object storage daemon. | Related-work table only; caption expands it. |
| RBD | `Ceph RBD block device`, the label used by Connected. | General after first identification; captions repeat the source label. |
| S3 | Amazon Simple Storage Service. | Lineage only after first expansion. |
| SHA-256 | Secure Hash Algorithm 256-bit digest used for the frozen input, independently computed result oracle, artifact, manifest, and schedule identities. | Experiment and results after first expansion; captions repeat it when used. |
| SSD | Solid-state drive. | Related-work table only; caption expands it. |
| TCP | Transmission Control Protocol. | Published environment only. |
| CPU | Central processing unit. | Connected measurement name and published environment. |
| GNU | GNU's Not Unix project name, used in the C library name. | Published environment only. |
| GPL | GNU General Public License. | Published environment only; the exact license identifier remains verbatim. |
| MTU | Maximum transmission unit. | Published environment only; its table caption expands it. |
| CUBIC | Cubic-function Transmission Control Protocol congestion-control algorithm. | Published environment only; its table caption defines it. |
| BBR | Bottleneck Bandwidth and Round-trip propagation time congestion control. | Published environment only; its table caption expands it. |
| Wasm | Connected's abbreviation for WebAssembly. | Only when reproducing predecessor terminology; prefer WebAssembly in prose. |
| AIDE, Alluxio, AnyBlob, Arrow, Borg, Cloudburst, Colossus, DockerSSD, Duhu, FlexPushdownDB, Fusion, OffloadFS, Parquet, RackBlox, Scalio, Shredder, Skyhook, Snowflake, UPP, XRP | Cited system or project names, not coins introduced by this paper. | Related work and evidence comparisons only. |
| SmartSSD | Cited smart-storage device name. | Related work only. |

## Units

| Unit | Meaning |
|---|---|
| s | seconds |
| ms | milliseconds |
| ns | nanoseconds |
| B | bytes |
| GB / TB | decimal gigabytes / terabytes |
| GiB / MiB / TiB | gibibytes / mebibytes / tebibytes |
| Gb/s | gigabits per second |
| Mb/s | megabits per second |

## Environment-only product and software names

Supermicro SYS-220BT-DNTR, Supermicro SYS-1029U-TN10RT, QuantaGrid D52G-4U, Intel Xeon Silver 4310, Intel Xeon Bronze 3204, Intel Xeon Gold 5118, Rust, Ubuntu, Linux, and EXT4 are limited to the experimental environment and reproducibility record. Ceph, WebAssembly, eDMA, Kubernetes, Non-Volatile Memory Express, and the remaining cited product names may appear outside the environment only when reproducing a predecessor or cited-system role. None may imply that the present experiment instantiated those mechanisms.

## Fixed author and funding text

IITP, ITRC, MSIT, MOTIR, GIST, AI, ICT, grant identifiers, and the exact punctuation in the author/funding block are immutable under `PAPER-GUIDELINE.md` item 40. Their occurrence is not editable for first-use expansion.

## Prohibited terms and coins

The manuscript must not introduce a new audit-framework name, holdout label, identifiability symbol, logical path-sum metric, or percentage derived by summing link layers. In particular, the retired Group A, Group B, B1, B2, B3, `H_A`, `H_N`, `H_S`, `B(c)`, `X/Y/Z`, and `49.99%` constructs are prohibited as present-paper experimental terms. Campaign prose must not claim an only or sole physical holder; source quotation may retain Connected's exact phrase “the same node that holds the data.” The H-supplied/G-executed condition must not be called Connected data operation offloading, storage-side execution, or *in-storage-node* execution.
