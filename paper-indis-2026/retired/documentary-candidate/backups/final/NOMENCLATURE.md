# Nomenclature

This file governs terminology in `main.tex`. Terms are drawn from the two predecessor papers unless marked as a cited system name or an experimental-environment name.

## Predecessor terms permitted throughout the paper

| Term | Meaning and source scope |
|---|---|
| Connectable Data Lake | Ops-centric, Kubernetes-based orchestration of object storage and datasets. |
| Connected Data Lake | Dev-centric programmable data layer that adds WebAssembly data operations to provisioned storage. |
| Data Pond | Independently deployed and managed object-storage unit. |
| Model | Connectable resource defining dataset metadata and schema. |
| ModelStorage | Connectable resource managing an Owned, Borrowed, or Cloned storage deployment or reference. |
| ModelStorageBinding | Connectable resource binding a dataset to storage in Owned or Cloned mode. |
| Owned / Borrowed / Cloned | ModelStorage deployment modes; Borrowed is not a ModelStorageBinding mode. |
| Owned / Cloned | ModelStorageBinding modes for owned allocation and synchronization. |
| Pull / Push | Dataset-synchronization actions. |
| Always / OnCreate / OnDelete / Never | Dataset-synchronization rules applied to Pull and Push. |
| Dataset Synchronization | Connectable dataset transfer controlled by ModelStorageBinding. |
| Data Pond Synchronization / storage synchronization | Continuous one-way, one-to-one storage mirroring. |
| Accelerated Data Transfer | Connected roadmap label in Connectable Figure 2; not an evaluated property. |
| Direct Node Access | Connected roadmap label for direct hardware access; not a conformance rule. |
| “Decentralized Page Group” | Connected roadmap label for decentralized page management and topology-aware placement; not an implemented protocol in the predecessor record. |
| Ops-centric / Dev-centric | Connected paper’s names for the Connectable orchestration axis and Connected programmable-compute axis. |
| compute-pulls-data | Connected name for the conventional B1 path. |
| data operation offloading | Connected name for B2/B3 execution through the gateway. |
| in-storage-node | Connected comparison-table property: execution on the same node that holds the data without another network hop. |
| Storage Provisioning | First step in Connected's five-step process. |
| Overlay Configuration | Second step in Connected's five-step process. |
| Logic Deployment | Third step in Connected's five-step process. |
| API Binding & Execution | Fourth step in Connected's five-step process. |
| Result Return | Fifth step in Connected's five-step process. |

## Experimental-condition coins

| Coin | Meaning | Scope |
|---|---|---|
| Group A | Connected local-baseline hardware configuration. | Lineage and environment discussion only. |
| Group B | Connected Data Lake Environment. | Throughout the manuscript after first definition; every visual containing it repeats the definition. |
| B1 | Conventional Group B condition: client retrieves raw data and filters with grep. | Must be defined at first occurrence and in every visual containing it. |
| B2 | Native gateway-offload Group B condition. | Lineage/environment only unless explicitly defined. |
| B3 | WebAssembly gateway-offload Group B condition. | Must be defined at first occurrence and in every visual containing it. |

## Abbreviations and cited system names

| Form | Expansion or role | Scope |
|---|---|---|
| API | Application Programming Interface. | General after first expansion. |
| BPF-oF | Cited remote-storage pushdown system name. | Related work only. |
| cgroup | Connectable's Linux control-group interface label for node-level control. | Research lineage and Direct Node Access discussion only. |
| CRD | Custom Resource Definition. | General after first expansion; captions repeat it. |
| CXL | Compute Express Link. | Research lineage only. |
| DDS | Cited data-processing-unit-optimized Disaggregated Storage system name. | Related work only. |
| DPU | Data processing unit. | Related work/captions after expansion. |
| eBPF | Extended Berkeley Packet Filter. | General after first expansion. |
| eDMA | Connected's name for an abstracted input/output instruction-set interface that connects WebAssembly modules to asynchronous input/output; the predecessor does not expand it as an acronym. | General after this source-defined role is stated. |
| EXT4 | Fourth extended filesystem. | Published environment only. |
| HTTP | Hypertext Transfer Protocol. | Published environment only. |
| OSD | Object storage daemon. | Related-work table only; caption expands it. |
| RBD | `Ceph RBD block device`, the label used by Connected. | General after first identification; captions repeat the source label. |
| S3 | Amazon Simple Storage Service. | Lineage only after first expansion. |
| SHA-256 | Secure Hash Algorithm 256-bit digest; used for the source-evidence file digests and retained as Connected's result-hash label. | General after first expansion; the published environment retains the predecessor result-hash role. |
| SSD | Solid-state drive. | Related-work table only; caption expands it. |
| TCP | Transmission Control Protocol. | Published environment only. |
| `SO_*` / `TCP_*` | Linux socket-option labels reproduced from the Connected experimental environment. | Published-environment table only; the table caption identifies the label family. |
| CPU | Central processing unit. | Connected measurement name and published environment. |
| Wasm | Connected's abbreviation for WebAssembly in the `B3 (Offloading, Wasm)` condition name. | Only when reproducing the published condition label; every visual defines it. |
| AIDE, AnyBlob, Cloudburst, DockerSSD, Duhu, FlexPushdownDB, Fusion, OffloadFS, RackBlox, Scalio, Shredder, Skyhook, Snowflake, UPP, XRP | Cited system names, not coins introduced by this paper. | Related work and evidence comparisons only. |
| SmartSSD | Cited smart-storage device name. | Related work only. |

## Units

| Unit | Meaning |
|---|---|
| s | seconds |
| ms | milliseconds |
| GB / TB | decimal gigabytes / terabytes |
| GiB / MiB / TiB | gibibytes / mebibytes / tebibytes |
| Gb/s | gigabits per second |

## Environment-only product and software names

AMD EPYC, Supermicro SYS-2029BZ-HNR, Supermicro SYS-1029U-TN10RT, Mellanox SN2100, Cilium, containerd, Kubespray, Rook, Rust, TuneD, Ubuntu, Wasmtime, and MinIO are limited to the research-lineage or published-environment sections. Ceph may appear throughout when reproducing the Connected topology and evidence boundary. io_uring, Kubernetes, Linux, NVIDIA DGX-2, SmartNIC, and Non-Volatile Memory Express may also appear in the introduction, related-work, analysis, storage-placement, and discussion sections only when reproducing a predecessor or cited system role. None may imply an unreported network or storage result.

## Fixed author and funding text

IITP, ITRC, MSIT, MOTIR, GIST, AI, ICT, grant identifiers, and the exact punctuation in the author/funding block are immutable under `PAPER-GUIDELINE.md` item 40. Their occurrence is not editable for first-use expansion.

## Prohibited terms and coins

The manuscript must not introduce a new audit-framework name, holdout label, identifiability symbol, logical path-sum metric, or percentage derived by summing diagram layers. In particular, the retired `H_A`, `H_N`, `H_S`, `B(c)`, `X/Y/Z`, and `49.99%` constructs are prohibited.
