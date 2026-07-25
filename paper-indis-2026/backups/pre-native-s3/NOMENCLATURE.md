# Archived nomenclature for the superseded experiment

This file governs every rendered abbreviation, symbol, condition label, and specialized term in the manuscript. Predecessor terms retain the meanings given by the Connectable Data Lake and Connected Data Lake papers. Present-paper terms describe only the fixed-copy block and the target-presence transition block.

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
| Data Source | Connected Table 6 column whose published entries include `HTTP GET from gateway (cURL)` and `eDMA/io_uring on storage node`. It records those access expressions; the present input-copy factor does not redefine the column as a replica location. |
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
| input-copy selection / input copy read | Fixed-copy-block selection of which of two byte-identical node copies supplies the input. Both copies remain available, and selection is not provisioning, migration, or storage-placement change. In the ordered transition, the input read changes together with target presence. | General after first definition; every visual using the factor defines its levels. |
| server-local input copy / server-local input | Fixed-copy-block input copy on the server node; an identical copy remains on the separate storage node. | Abstract and general prose after contextual definition; every visual using the level defines it. |
| separate storage-node input copy / separate-node input | Fixed-copy-block input copy on the separate storage node; an identical copy remains on the server node. | Abstract and general prose after contextual definition; every visual using the level defines it. |
| original source node | Separate physical node that retains the fixed input throughout the transition block and supplies it during remote-before. | Abstract, Analysis, results, storage analysis, and environment after definition. |
| client filtering | The fixed `ERROR` line-selection operation executed at the client, following the compute-pulls-data relation. | General after first definition; every visual defines it. |
| server-node filtering | The same fixed operation executed at the server node; it reproduces only the filtered-data behavior described by Result Return. | General after first definition; every visual defines it. |
| application data transmitted | Reconciled sender and receiver application-byte count on one named experiment connection. It excludes framing, transport headers, retransmissions, link-layer traffic, switch traffic, storage-internal traffic, and ambient traffic. | Abstract and general prose after contextual definition; every visual repeats the boundary. |
| framed-stream bytes | Bytes in the experiment's framed application stream. This includes the experiment framing around the payload but excludes Transmission Control Protocol and lower-layer headers, acknowledgments, retransmissions, switch traffic, and ambient traffic. | Abstract, introduction, Analysis, Network Transfer Volume, and Table IV after definition. |
| application-frame count / frame count | Number of experiment application frames observed at one endpoint. It is not a packet count. | Abstract, introduction, Analysis, and Table IV after definition. |
| source-node-to-server-node connection / source-node--server-node / source--server | First fixed physical connection position. In the fixed-copy block it joins the separate storage-node input copy to the fixed-copy server; selection of the server-local input copy makes its predeclared endpoint inapplicable. In the transition block it joins the original source node to the transition target/server during remote-before; the target-local input copy makes its predeclared endpoint inapplicable during local-after. | General after contextual definition; every visual using it defines the position. |
| server-node-to-client-node connection / server-node--client-node / server--client | Second fixed physical connection position. It carries the complete input for client filtering or the filtered result for server-node filtering. | General after contextual definition; every visual using it defines the position. |
| storage-node--server-node connection | Physical position used when describing Connected's Group B topology. It is not a redefinition of the published Data Source entries. | Predecessor description in the introduction after contextual definition. |
| not-opened connection | Scheduled-connection state in which the frozen role specification assigns neither listener nor dial target, the endpoint is inapplicable, neither role records an open or accept event, and all associated role counters remain zero. It is not a host-wide traffic observation or a claim that no other connection could exist. | General after contextual definition; every visual using the state defines it. |
| complete input / input byte value / input | The fixed 31,788,301,041-byte Thunderbird log. “Input” denotes this fixed byte value and payload; input-copy identity and location are separate experimental factors. Table IV uses “input” only after defining the exact value in its caption. | Abstract and general prose after contextual definition; every visual gives the exact length. |
| filtered result / result | The fixed correct 6,966,888-byte output for records containing `ERROR`; Table IV uses “result” after defining the exact value in its caption. | Abstract and general prose after contextual definition; every visual gives the exact length. |
| Result Return data projection / data-only projection | Present-paper projection of the server--client Result Return observation onto payload bytes, framed-stream bytes, application-frame count, and result digest. It excludes the record identifier, condition label, input-copy designation, and target state. It is narrower than Connected's condition-level network transfer volume. | Abstract, introduction, Analysis, Network Transfer Volume, Discussion, and Conclusion after definition. |
| fixed-copy block / four-condition block | One occurrence of both input-copy levels crossed with client and server-node filtering while both copies remain unchanged. | Abstract, introduction, analysis, results, discussion, and conclusion after contextual definition. |
| determinacy proposition / projection determinacy | Testable proposition that, with the input byte value, server-node filtering, and correct output fixed, the Result Return data projection determines whether the preceding source--server operation connection opened. The F1/F4 pair is an accepted counterexample only when both complete records pass, their projections are identical, and their source--server states differ. The proposition does not concern Connected's condition-level network transfer volume. | Abstract, introduction, Analysis, Network Transfer Volume, Discussion, and Conclusion after definition. |
| counterexample decision | Non-population decision for projection determinacy. One accepted F1/F4 pair suffices; the paper defines no latency, throughput, variance, significance, or condition-total-identifiability claim. Equality of the deterministic output is the semantic control; the tested finding is the many-to-one mapping from two upstream states to the data-only projection. | Introduction, Analysis, Network Transfer Volume, Discussion, and Conclusion. |
| transition block / transition sequence | Ordered remote-before, one-shot copy, and local-after stages on one fixed target/server and client. Server-node filtering remains fixed; target presence and the input copy read change together around the copy stage. | Abstract, introduction, analysis, results, storage analysis, discussion, and conclusion after contextual definition. |
| transition target / target node | Fixed server node in the transition block. Its experiment input is absent through remote-before and present after the one-shot copy. | Introduction, analysis, results, and storage analysis after definition. |
| target input presence / target-presence state | Whether the exact experiment input object is absent or present on the transition target, established by target-path state, exact byte count, and digest. | Abstract, introduction, lineage table, related-work table, analysis, results, storage analysis, and discussion. |
| target-local input / target-local copy | Exact experiment input object present on and read by the transition target after the one-shot copy. | Introduction and Analysis after target input presence is defined. |
| target materialization / target-materialization record | Absent-to-present creation and validation of one exact target copy while the original source remains present. This term distinguishes the measured copy stage from predecessor migration, relocation, movement, provisioning, or synchronization. | Abstract, introduction, Analysis, Network Transfer Volume, Storage Placement, Discussion, and Conclusion after definition. |
| remote-before | Transition operation stage in which the target input is absent, the target reads the complete input from the original source node, and the target returns the filtered result. | Analysis, results, and storage analysis after definition. |
| one-shot copy / one-shot copy stage | Separately recorded transition stage that materializes and validates one exact target copy while the original source remains present. Its order follows the one-shot mode stated for the Connectable synchronization requirement in the Connected paper. It is not called Data Pond synchronization, ModelStorageBinding, Pull, Push, Cloned, readiness, provisioning, migration, relocation, movement, or execution of Connectable. | Abstract, introduction, lineage table, related-work table, analysis, results, storage analysis, discussion, and conclusion. |
| local-after | Transition operation stage in which the target reads its exact local copy, opens no scheduled source--server connection to the original source node, and returns the filtered result. | Analysis, results, and storage analysis after definition. |
| pair of scheduled-connection records / observations | The source--server and server--client records belonging to one operation stage. The separately recorded one-shot copy is not part of either pair. | Analysis, results, storage comparison caption, and Discussion. |
| pass | Table IV state showing that a present scheduled connection satisfies endpoint equality and the applicable digest, or that T2 has exact target-object size and digest. | Table IV only; defined in its caption. |
| input/input / result/result | Table IV notation for equal sender/receiver payload observations of 31,788,301,041/31,788,301,041 bytes or 6,966,888/6,966,888 bytes. The caption independently supplies framed-stream bytes and frame counts. | Table IV only; defined in its caption. |
| \(x \rightarrow y\) | In Table IV, target state before and after one stage. In Table V, the observation in the named left condition followed by its matched right condition. | Tables IV and V only; defined independently in both captions. |
| F1 / F2 / F3 / F4 | Record labels for separate/server, separate/client, local/client, and local/server conditions in the fixed-copy block. | Tables IV and V; Table IV defines all four mappings, and Table V uses them as explicit comparison operands. |
| T1 / T2 / T3 | Record labels for remote-before, one-shot copy, and local-after in the transition sequence. | Tables IV and V; Table IV defines all three mappings, and Table V gives T1-to-T3 through T2. |
| 78/127 s | Table IV observation for time from T2 copy start to transfer completion and to validated target presence, respectively. It is not a performance distribution or synchronization-traffic measurement. | Table IV only; defined in its caption. |
| frozen executable | Byte-identical Rust experiment program used by all operation roles and identified by its Secure Hash Algorithm 256-bit digest. | Analysis only. |
| C locale | Locale used by the pre-campaign literal-byte evaluator that produced the result oracle independently of the frozen experiment executable. | Analysis only. |
| Supplementary Artifact 1 | Archive `indis26-core-oneblock-02.tar.gz` in the INDIS supplementary-material bundle co-submitted with the paper. It preserves the fixed-copy block and is identified by its archive digest. Together, the two archives contain the frozen experiment specification, physical manifest, complete role records, checksum index, executable, validation decisions, and inspection instructions. | Introduction footnote and Analysis. |
| Supplementary Artifact 2 | Archive `indis26-sync-transition-03.tar.gz` in the INDIS supplementary-material bundle co-submitted with the paper. It preserves the transition block and is identified by its archive digest. Together, the two archives contain the frozen experiment specification, physical manifest, complete role records, checksum index, executable, validation decisions, and inspection instructions. | Introduction footnote and Analysis. |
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
| eDMA | Connected's source-paper name for its abstracted input/output instruction-set interface; the source gives no full-form expansion. | Introduction, Research Lineage, Discussion, and lineage table after first-use definition. |
| GNU | GNU's Not Unix. | Experimental environment table only. |
| GET | Hypertext Transfer Protocol retrieval method reproduced in Connected Table 6. | Research Lineage only; defined at first use. |
| GPL | GNU General Public License. | Experimental environment table only. |
| HTTP | Hypertext Transfer Protocol. | Research Lineage only; expanded at first use. |
| io_uring | Connected's source-paper name for the Linux asynchronous input/output interface; it has no full-form expansion. | Introduction, Research Lineage, Discussion, and lineage table after first-use definition. |
| LGPL | GNU Lesser General Public License. | Experimental environment table only. |
| MEMTIS | Cited system name. | Related work and its table only. |
| MIT | Massachusetts Institute of Technology License name. | Experimental environment table only. |
| MTU | Maximum transmission unit. | Experimental environment table only. |
| Nagle | Transmission Control Protocol small-packet coalescing algorithm; the experiment disables it. | Experimental environment table only, where its role is stated. |
| NVMe | Non-Volatile Memory Express. | Experimental environment table only after caption definition. |
| SSD | Solid-state drive. | Experimental environment table only after caption definition. |
| TCP | Transmission Control Protocol. | Experimental environment table only. |
| TPP | Transparent Page Placement cited system name. | Related work and its table only. |
| UPP | Universal Predicate Pushdown cited system name. | Related work and its table only. |
| XRP | Cited system name. | Related work and its table only. |
| cURL | Tool name used verbatim in Connected Table 6; the source gives no full-form expansion. | Research Lineage only. |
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

Supermicro SYS-220BT-DNTR, Supermicro SYS-1029U-TN10RT, NVIDIA DGX A100, QuantaGrid D52G-4U, Intel Xeon Silver 4310, Intel Xeon Bronze 3204, AMD EPYC 7742, Intel Xeon Gold 5118, Micron 2200, Samsung MZ1LB1T9HALS, Ubuntu, Linux, Rust, GNU C Library, `bond0`, `enp216s0f0np0`, `master`, `enp94s0f0`, CUBIC, BBR, EXT4, `/12` network-prefix notation, the SPDX `WITH` operator, and the disclosed license identifiers are restricted to the experimental environment. Ceph, Kubernetes, WebAssembly, and Non-Volatile Memory Express may appear elsewhere only when reproducing a predecessor, cited-system, or experimental-environment role.

## Fixed author and funding text

IITP, ITRC, MSIT, MOTIR, GIST, ICT, R&D, No., and every grant identifier occur in the immutable author and funding block required by `PAPER-GUIDELINE.md` item 40. AI also occurs in one cited title. These forms are exempt from editable first-use rules in fixed text.

## Bibliography-only forms

ACM, CCGrid, DBMS, DBMSs, DPU, DSN, eBPF, HTAP, IEEE, IFIP, ISSRE, JBOF, K8S, KIISE, NSDI, NVMe-oF, OSDI, SAN, USENIX, and VLDB occur only in cited publication or paper titles and venue names. They are not terms introduced by the present paper. The bibliography may also repeat cited-system forms already defined above.

## Prohibited terms and claims

The manuscript must not use H/G/C machine coins, I/O byte symbols, `selected storage source`, `selected instance`, `selected supplier`, `supplying set`, `two-check reference classification`, `both checks hold`, logical path-sum metrics, or a percentage computed by summing the two connections. It must not redefine Connected Table 6 Data Source entries as replica locations or classify the predecessor's in-storage-node conformance. It must not equate the payload, framed-stream, or frame observations with packet traffic, link-layer traffic, complete network transfer volume, or one-shot synchronization traffic. It must not claim that Connected's condition totals are equal, reconstruct or decompose those totals from the present observations, or test whether those totals identify an upstream state. It must not include condition, input-copy, target-state, or record identifiers in the Result Return data projection. It must not present deterministic output equality as the finding rather than the semantic control. It must not treat the T2 target-object size as measured network traffic or claim that T3 eliminates lifecycle data transfer. It must not infer a single-factor target-presence effect from the ordered transition because target presence and the input copy read change together. It must not state that T2 alone makes the input target-local; T3 selects the materialized copy in the ordered sequence. It must not call the one-shot copy or target materialization a Data Pond synchronization, ModelStorageBinding, Cloned mode, Pull, Push, readiness, provisioning, migration, relocation, movement, or an execution of the Connectable implementation. It must not call the operation stages an execution or conformance test of Connected. It must not claim first storage-side execution, first query pushdown, first physical co-location, first network--storage co-design, first path telemetry, or first page/tier placement.
