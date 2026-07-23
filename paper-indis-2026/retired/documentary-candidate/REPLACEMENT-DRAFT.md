# Replacement Draft: Physical Measurement Required

## Front-matter constraints

**Title (retain the current title core):**

> From Connectable to Connected: Separating Result Return Payload from the Selected Storage Source in a Programmable Data Lake

Copy the author, affiliation, corresponding-author, and funding blocks from `main.tex` verbatim when this draft is inserted. Do not alter their text, punctuation, or formatting.

All bracketed result fields below are intentionally blank. They may be completed only from the frozen physical campaign. Qualification, loopback, network-namespace, and remote-filesystem runs are not paper evidence. Citation keys refer to `refs.bib`.

**Keywords:** data lakes; data operation offloading; in-storage-node execution; network transfer volume; storage provisioning.

## Abstract

Connectable Data Lake and Connected Data Lake operate independently but form a complementary relationship. Connected describes Connectable as the Ops-centric layer for physical and logical orchestration of storage infrastructure and itself as the Dev-centric layer that injects programmable compute into provisioned storage. Connected defines *in-storage-node* execution by two conditions: user code executes on the same node that holds the data and does so without an additional network hop. Its Result Return step exposes the result to the client, whereas the two conditions concern the data/execution relation before that boundary. We test whether client-facing result payload is sufficient to recover the selected input instance and a preceding operation-input transfer. In a controlled physical crossover, byte-identical input instances remain on an input-copy machine and a gateway. Each trial selects one instance to supply the input and executes one immutable operation on either the gateway or a physically distinct client. Reconciled endpoint records measure application payload from the input-copy machine to the gateway and from the gateway to the client. Physical identity records establish the selected-supplier/executor relation, while frozen byte lengths and digests establish correctness. **[RESULT: report all four exact observed payload pairs and the complete-block count in one sentence, without undefined symbols.]** **[MATCHED RESULT: report whether the two execution-on-gateway cells returned the same correct client-facing payload while selected-supplier/executor and preceding-transfer evidence differed.]** The contribution is foundational: for the fixed three-machine topology, dataset, and operation, **[state whether the repeated physical comparison shows that Result Return payload alone does not recover the two present-paper reference outcomes.]** The paper adds no storage function, placement mechanism, or integrated predecessor implementation.

## 1. Introduction

Connected contrasts the conventional *compute-pulls-data* model with data operation offloading. In its evaluated path, a client sends one filtering request to the gateway. The gateway routes that request to a native or WebAssembly filter module, the module reads a local block device, and only filtered data return to the client \cite{kim2026connected}. Storage-side execution and query pushdown predate Connected \cite{zhang2019shredder,chakraborty2022skyhook,zhong2022xrp}. For this experiment, an execution label alone is not accepted as evidence that the executing machine is the same node that supplies the selected input. The present-paper operation-execution machine is C or G; neither assignment implements Connected's WebAssembly, eDMA input/output abstraction, registry, or Application Programming Interface (API) workflow.

Connectable Data Lake defines a Data Pond as an independently deployed and managed object-storage unit \cite{kim2026connectable}. Across Data Ponds, it coordinates dataset-space allocation, reference, synchronization, and movement. Direct Node Access, the ``Decentralized Page Group,'' and Accelerated Data Transfer are future-work labels in the Connected Data Lake block of Connectable's architecture. They concern device access, topology-aware volume placement, and network- or storage-layer preprocessing. The present experiment does not instantiate those directions. It instead makes a paper-defined operational mapping from the source descriptions of dataset-space coordination and physical storage space to the machine supplying a selected local input instance.

Connected Data Lake describes an Ops-to-Dev interaction workflow comprising Storage Provisioning, Overlay Configuration, Logic Deployment, API Binding \& Execution, and Result Return \cite{kim2026connected}. API Binding \& Execution binds a WebAssembly module to a provisioned dataset endpoint; it does not define whether this paper's operation executes on C or G. Connected defines *in-storage-node* execution as user code executing on the same node that holds the data without an additional network hop. Its central hypothesis associates execution within the storage node with lower processing time and network transfer volume. The present experiment records endpoint application payload on two named endpoint transfers; it does not measure that broader quantity in full.

This paper turns the two conditions in that definition into one physical experiment. Byte-identical input copies remain on physical machine H and the fixed gateway G. Each trial selects which local copy supplies the invocation and whether the same immutable operation executes on G or on a physically distinct client C. The H-supplied/G-executed cell is a negative control constructed by this paper. It is not Connected data operation offloading, storage-side execution, or *in-storage-node* execution.

Let `V(H→G)` and `V(G→C)` denote reconciled application payload at the named endpoints. The matched comparison fixes execution on G and requires the same correct result. It asks whether client-facing `V(G→C)` is sufficient to determine whether the selected input instance was supplied by G and whether a preceding H-to-G operation-input transfer occurred. Operation-input payload means application bytes carrying the selected input toward its execution machine. For this experiment only, Connected's same-node phrase is operationalized for the selected local input instance that actually supplies the invocation. This selected-instance check does not assert exclusive ownership of the byte sequence or attribute a replica rule to Connected; the byte-identical unselected instance remains present. Within the frozen topology, positive `V(H→G)` establishes a preceding source-to-execution transfer leg; “hop” is not used as an Internet Protocol hop count. The resulting two-check classification is computed independently of `V(G→C)`; it is a present-paper reference determination operationalized from the source definition, not the proposition being tested.

The contribution is foundational experimental evidence rather than an integrated system. It does not integrate the predecessor implementations or add a controller, storage function, programming model, or placement algorithm. It contributes:

1. a source-grounded separation of client-facing Result Return payload from the present-paper selected-instance/executor relation and preceding operation-input transfer;
2. a four-condition physical crossover with independent H-to-G and G-to-C application-payload ledgers, correctness digests, and a two-check reference classification; and
3. **[RESULT CONTRIBUTION: state whether every included G-executed matched pair had identical correct `V(G→C)=O` but different selected-instance/preceding-transfer outcomes, together with the exact `V(H→G)` values and complete-block count; leave blank until the physical campaign is complete.]**

### Figure 1 content plan: selected-input-supplier/execution crossover

Use one two-column figure with four cells. Every cell contains H, G, C, and both byte-identical input-copy icons. Orange fill denotes the copy selected to supply the invocation; the unselected copy has a gray outline. Blue denotes the fixed operation. An orange arrow denotes H-to-G application payload, and a blue arrow denotes G-to-C application payload. A missing H-to-G arrow means that the protocol opens no H-to-G trial connection. Do not place result numbers in this figure.

```text
                         operation executes on C          operation executes on G

G supplies input    [H: copy] [G: selected] --> [C: op]  [H: copy] [G: selected + op] --> [C]

H supplies input    [H: selected] --> [G: copy]           [H: selected] --> [G: copy + op]
                                      --> [C: op]                           --> [C]
```

**Proposed caption.** Selected-input-supplier/execution crossover operationalized from Connected's two conditions. H and G retain byte-identical copies; orange selects the input-supplying copy, gray marks the unselected copy, blue marks the fixed operation, and `op` abbreviates that operation. `V(H→G)` and `V(G→C)` are independently reconciled endpoint application-payload ledgers. The rows select H or G as supplier; the columns execute on C or G.

## 2. Research Lineage

### 2.1 Connectable Data Lake

Connectable Data Lake is a provisioning and synchronization framework for object storage and datasets built with Kubernetes Custom Resource Definitions and Operators \cite{kim2026connectable}. A Data Pond is an independent object-storage unit deployed and managed through Kubernetes. A Model defines dataset metadata and schema. ModelStorage creates storage in Owned mode, refers to external storage in Borrowed mode, or replicates existing storage in Cloned mode. ModelStorageBinding binds a dataset to storage in Owned or Cloned mode. Pull and Push rules govern movement of a cloned dataset. Figure 2 labels Data Pond Synchronization in the Connectable Data Lake block. Section 4.2 separately describes storage synchronization as continuously active one-to-one mirroring that is always one-directional. Together, these resources coordinate dataset provisioning and synchronization across Data Ponds.

Connectable describes Connected Data Lake as the next stage for active dataset orchestration. In the Connected Data Lake block of its Figure 2, it labels Direct Node Access, the “Decentralized Page Group,” and Accelerated Data Transfer as future directions. They respectively concern direct control of node resources, topology-aware volume placement, and preprocessing or offload at network and storage layers. They are lineage terms rather than implemented properties of the present experiment.

Connected's description of the Connectable layer distinguishes dataset provisioning from storage provisioning \cite{kim2026connected}. Dataset provisioning allocates virtual storage space, whereas storage provisioning allocates physical storage space. Dataset provisioning should also support migration that changes the physical location of data. The experiment performs neither provisioning nor migration. It keeps byte-identical local copies on H and G, selects which copy supplies each trial, and verifies the supplying machine independently of a pathname, namespace, or role label.

### 2.2 Connected Data Lake

Connected Data Lake is a Dev-centric programmable storage layer \cite{kim2026connected}. Connectable and Connected operate independently but form a complementary relationship: Connectable handles the physical and logical orchestration of storage infrastructure, and Connected injects programmable compute capabilities into provisioned storage. In the predecessor architecture, a developer registers a WebAssembly data operation, binds it to a provisioned dataset endpoint, and invokes it through the gateway. The gateway dispatches the request to the matching operation within the storage node and returns the result to the client.

The predecessor workflow has five named steps: Storage Provisioning, Overlay Configuration, Logic Deployment, API Binding \& Execution, and Result Return. API Binding \& Execution binds a WebAssembly module to a provisioned dataset endpoint and dispatches it within the storage node; it does not select between C and G. The campaign begins from pre-existing local files and a fixed operation. It does not execute the provisioning, overlay, deployment, registry, or binding steps. Complete correct result availability at C supplies only the experiment's result-return boundary.

Connected's architectural comparison defines *in-storage-node* with two conditions: user code executes on the same node that holds the data, and there is no additional network hop. Its experimental rationale states the central hypothesis that executing data operations within the storage node reduces processing time and network transfer volume. For this topology, the paper maps the first condition to equality of the selected input-supplying and execution-machine identities and the second to zero H-to-G operation-input payload. The first mapping concerns the copy actually selected for the invocation; it does not claim that the other byte-identical copy ceases to exist or that Connected defines a selected-supplier rule. Correctness and complete endpoint ledgers determine whether a trial is eligible for that present-paper reference classification; they are not added to Connected's definition. End-to-end duration is retained only as a descriptive observation because fixed host and link differences do not permit a hardware-independent duration claim.

The paper differs from the predecessors in its experimental object. Connectable studies dataset and storage orchestration. Connected studies programmable data operations. This paper changes and integrates neither implementation. It asks whether the client-facing Result Return boundary can by itself recover the selected-instance and preceding-transfer outcomes of the present-paper mapping. Table I fixes what is quoted from the predecessors and what is introduced by this paper.

**Table I. Source expressions and experimental boundary.** H and G retain byte-identical local copies; one is selected to supply each invocation. `V(H→G)` and `V(G→C)` are present-paper endpoint application-payload ledgers. Application Programming Interface (API) Binding \& Execution, Result Return, and *in-storage-node* retain the Connected meanings.

| Predecessor expression | Present-paper use and boundary |
|---|---|
| Connectable coordinates dataset-space allocation, reference, synchronization, and movement across Data Ponds | Hold bytes fixed and select the H-local or G-local instance; do not claim provisioning, synchronization, or migration. |
| Dataset provisioning allocates virtual space; storage provisioning allocates physical space | Establish the input-supplying physical machine from source-host, local-input, endpoint, and machine-identity evidence rather than a logical label. |
| Connectable and Connected are independent but complementary | Cross the selected input-supplying machine with the operation-execution machine; do not claim an integrated workflow. |
| API Binding \& Execution; Result Return | Instantiate no binding; retain one immutable operation and complete correct result availability at C as the experiment's result-return boundary. |
| *In-storage-node*: execution on the same node that holds the data, without an additional network hop | For the selected copy used by the invocation, compare supplier/executor identity and H-to-G operation-input payload independently of client-facing `V(G→C)`; do not treat this mapping as Connected conformance. |

## 3. Related Work

### 3.1 Storage functions and data operation offloading

Storage-side execution predates both this paper and Connected Data Lake. Shredder runs isolated tenant functions in an in-memory storage node and includes WebAssembly as a function form \cite{zhang2019shredder}. Skyhook resolves files to Reliable Autonomic Distributed Object Store objects and invokes Arrow or Parquet processing through object-class methods on the object storage daemons that hold those objects \cite{chakraborty2022skyhook}. XRP places extended Berkeley Packet Filter functions in the Non-Volatile Memory Express driver and propagates selected kernel state to preserve filesystem semantics \cite{zhong2022xrp}. Universal Predicate Pushdown executes complex predicates over variable-length columns on SmartSSD devices \cite{jeong2025upp}. These systems establish storage functions, predicate pushdown, and execution at a named storage component. The present paper claims none of those mechanisms as new.

Disaggregated systems move the execution boundary to remote targets and devices. BPF-oF executes storage functions at a remote Non-Volatile Memory Express over Fabrics target and coordinates versioned file-to-block mappings with client caches \cite{zarkadas2023bpfof}. Data-processing-unit-optimized Disaggregated Storage executes eligible reads in the storage path \cite{zhang2024dds}. DockerSSD places containerized functions at a computational solid-state-drive front end, while OffloadFS offloads authorized tasks to a target storage node or selected peer \cite{kwon2025dockerssd,moon2026offloadfs}. These systems already cover target, data-processing-unit, device-front-end, and peer execution. Execution of the operation on G is therefore an experimental assignment here, not a mechanism contribution.

### 3.2 Query pushdown and physical placement

Query systems connect logical input to physical placement explicitly. AIDE prescreens version indexes into visible canonical tuple locators so a computational-storage operation reads the intended snapshot \cite{lee2023aide}. Fusion preserves Parquet column chunks under erasure coding and uses a chunk-location map to dispatch pushed operations to nodes where those chunks reside \cite{lu2025fusion}. Skyhook similarly resolves files to objects and their object storage daemons. These designs already establish holder-aware dispatch. The present experiment instead verifies the machine supplying the selected immutable input instance and the execution machine; it introduces no dispatch mechanism.

Disaggregated analytics show that remote access, caching, and pushdown are different decisions. Snowflake places ephemeral caches with compute and schedules work around cached files \cite{vuppalapati2020snowflake}. FlexPushdownDB selects between cache-local work and storage pushdown, whereas AnyBlob uses concurrent asynchronous remote-object access with its object/data cache disabled \cite{yang2021flexpushdown,durner2023anyblob}. Production experience with an Alluxio local cache shows that cache placement changes network demand \cite{tang2024alluxio}. The physical campaign introduces no reusable application-level content cache and does not use a gateway-local pathname as evidence of the selected input source. It makes no cold-cache or stable-cache-state claim.

### 3.3 Network-storage coordination

Network-storage systems expose physical path state directly. RackBlox allows a software-defined network to observe solid-state-drive state and coordinate network and storage scheduling \cite{reidys2023rackblox}. Bazzaz et al. add top-of-rack-utilization-aware task placement and migration to Borg and, separately, top-of-rack-capacity-aware chunk placement to Colossus \cite{bazzaz2025hotspot}. Scalio couples data-processing-unit network offload with storage-cache consistency \cite{sun2025scalio}. Wang et al. decompose endpoint, network, and solid-state-drive service and propagate per-hop congestion and target-drive load in switched and switchless Non-Volatile Memory Express over Fabrics networks \cite{wang2026nvmeof}. These systems already establish network-aware placement and path decomposition. The two endpoint-transfer ledgers below are an experiment method, not a scheduling or traffic-control mechanism.

Cloudburst is the closest placement relation: it combines logical disaggregation with physical co-location by placing mutable state caches beside function executors and enforcing session consistency \cite{sreekanti2020cloudburst}. Zhao et al.'s transactional stateful serverless framework assigns exclusive leases by data--function affinity and transfers them according to a global task-precedence graph \cite{zhao2025rtsfaas}. Duhu partitions shared disaggregated memory into single-owner segments and records access and recovery metadata for ownership reassignment and write-ahead-log replay \cite{men2026duhu}. Those systems manage mutable cache copies, leases, or ownership. This paper only verifies which machine supplied a selected immutable input instance and whether that execution incurred a preceding input transfer.

**Table II. Closest related evidence and the boundary retained by this experiment.** DPU means data processing unit; DDS denotes the cited data-processing-unit-optimized Disaggregated Storage system; OSD means object storage daemon; SSD means solid-state drive. AIDE, BPF-oF, and XRP are cited system names.

| Systems | Execution placement | Data-placement relation | Network observation | Role in this experiment |
|---|---|---|---|---|
| Shredder; XRP \cite{zhang2019shredder,zhong2022xrp} | Storage node; device driver | In-memory records; propagated kernel state | Request/result or driver performance | Storage functions and driver execution are established |
| Skyhook \cite{chakraborty2022skyhook} | Ceph OSD | File-to-object-to-OSD resolution | Client-received traffic | Holder-aware dispatch is established |
| AIDE; Fusion \cite{lee2023aide,lu2025fusion} | Computational device; holder node | Snapshot-to-tuple locator; column-chunk-to-holder map | Device access; reassembly/result traffic | Snapshot visibility and holder-aware dispatch are established |
| Cloudburst; Zhao et al.; Duhu \cite{sreekanti2020cloudburst,zhao2025rtsfaas,men2026duhu} | Function executor; leased worker; memory owner | Co-located cache; affinity lease; owner segment | Cache access; lease transfer; ownership recovery | Physical co-location and mutable-state placement are established |
| BPF-oF; DDS \cite{zarkadas2023bpfof,zhang2024dds} | Remote target; DPU | Versioned file-to-block; client-to-DPU-to-host-to-SSD | Host-target and component measurements | Remote execution is not assumed to be holder co-location |
| DockerSSD; OffloadFS \cite{kwon2025dockerssd,moon2026offloadfs} | SSD front end; target or peer | Container or authorized-task placement | Device or target performance | Offload location is not a novelty claim |
| RackBlox; Scalio; Wang et al. \cite{reidys2023rackblox,sun2025scalio,wang2026nvmeof} | Rack; DPU; target drive | Device, cache, queue, and drive state | Named network and storage path segments | Named-path observation is established practice |

The related systems delimit the contribution. Near-data execution, arbitrary storage functions, WebAssembly support, holder-aware dispatch, logical disaggregation with physical co-location, network-aware placement, and per-path observation already exist. The object of this paper is narrower: whether client-facing Result Return payload is sufficient evidence for the present-paper selected-instance and preceding-transfer checks in the controlled topology. It does not validate an integrated Connectable-to-Connected workflow.

## 4. Analysis Boundaries

### 4.1 Experimental question and proposition

The experiment asks whether client-facing `V(G→C)` is sufficient to recover the outcomes of the present-paper selected-instance and preceding-transfer checks. The independent variables are the selected input-supplying machine and the operation-execution machine. Both H and G retain byte-identical local copies on the fourth extended filesystem (EXT4). A trial selects either H or G to supply the input, and the fixed operation executes either on client C or on G. H, G, and C are physically distinct machines.

The repeated proposition concerns matched G-executed trials. Within every included crossover block, the G-supplied/G-executed and H-supplied/G-executed trials must produce the same correct Result Return payload, `V(G→C)=O`, while the present-paper selected-instance and preceding-transfer checks differ. The G-supplied trial must have equal selected-supplier/executor identities and `V(H→G)=0`; the H-supplied trial must have unequal identities and `V(H→G)=I`. Therefore, identical `V(G→C)` cannot by itself determine the outcomes of those two reference checks. Failure of any required relation rejects the repeated proposition. Incomplete correctness, identity, or endpoint evidence makes the corresponding matched pair indeterminate and unable to support it.

The two-check reference classification is a present-paper selected-instance mapping computed independently of `V(G→C)`. It reports `both checks hold` only when the selected supplier and executor are the same physical machine and `V(H→G)=0`, `one or more checks fail` when either verified check fails, and `indeterminate` when required evidence is incomplete. Because both H and G retain copies, this classification is not a Connected conformance judgment. The H-supplied/G-executed cell is the negative control and is never called Connected data operation offloading, storage-side execution, or *in-storage-node* execution. The two C-executed cells retain the complete 2 × 2 control and the `V(G→C)=I` relation, but they do not decide the central proposition.

### 4.2 Frozen supplier/execution crossover

Let `I` denote the frozen input byte length and `O` the independently frozen correct-result byte length. The same input bytes, literal `ERROR` line-selection operation, gateway, client, and endpoint network paths are retained throughout the campaign. The selected-input-supplier assignment selects which existing local EXT4 instance supplies the operation input. The execution assignment selects where the same operation runs, and a frozen digest establishes its identity.

The four frozen conservation identities are reported with their observations in Table IV rather than duplicated here. When the operation executes on C, G-to-C carries the complete input; when it executes on G, G-to-C carries the operation result. When H supplies the selected input, H-to-G carries the complete input regardless of execution location. When G supplies it, the protocol opens no H-to-G trial flow. The repeated transfer in the H-supplied/C-executed condition is reported on both endpoint transfers and is never collapsed into a unique-byte count.

### 4.3 Measurement boundaries and correctness

This paper defines `V(H→G)` as the application payload sent by H and received by G for a trial. It is zero by protocol when the G-local instance supplies the input because that condition has no H-to-G trial flow. `V(G→C)` is the application payload sent by G and received by C. Each value is accepted only when sender and receiver payload counts agree and the streamed-content digest reconciles with the frozen input or result. Application framing means protocol bytes added around application payload and is recorded separately. Transport and link-layer headers are not estimated as application payload.

The data operation selects complete line records containing the literal byte sequence `ERROR` and concatenates them in their original order without changing their bytes. A record split across chunks remains one record, and a final unterminated record is evaluated without adding a terminator. The input is the Loghub Thunderbird supercomputer log introduced by Oliner and Stearley and distributed by Loghub for research or academic work \cite{oliner2007supercomputers,zhu2023loghub}. The selected `Thunderbird.log` state is 31,788,301,041 bytes with Secure Hash Algorithm 256-bit digest `3e8659d6efdf048bca6d682d376c74cf742a43cac66cb2a514241a103284f289`. The independent reference output is 6,966,888 bytes with digest `256358e3c3faf140412d17fac0ec40981c97301a9a5c54c8a9bc4e238c114aac`. These values define the frozen input and correctness oracle; they are not campaign outcomes.

Source-host identity evidence, local-input observations, and peer endpoints identify the selected input-supplying and execution machines rather than inferring them from logical labels. At the campaign boundary, each physical identity is recorded as the source address, virtualization state, system vendor and product, active physical interface and permanent hardware address, boot identifier, and, where applicable, active bond member and link-failure baseline. The protocol fingerprint derived from machine and boot identifiers is reconciled with that boundary record. C runs in a host-network container pinned to one QuantaGrid host and exposes that host's system and physical-interface identity; a container identifier is not treated as a physical identity. Per-trial records retain the participating endpoint and protocol fingerprint, while the fuller hardware tuple is a campaign-boundary record rather than a claim of packet capture or independent per-trial observation. Both input instances are checked before and after the campaign. Each trial computes the observed input digest during its single measured input traversal. The campaign performs no preliminary per-trial file read or host-wide cache reset; it therefore does not establish a controlled cache state.

### 4.4 Physical environment

**Table III. Fixed physical environment.** H supplies the selected input only in H-supplied trials; G is the fixed gateway and supplies it only in G-supplied trials; C is the physically distinct client. CPU means central processing unit; EXT4 is the fourth extended filesystem; GiB means gibibytes; Mb/s means megabits per second; MTU means maximum transmission unit; TCP means Transmission Control Protocol; B and s mean bytes and seconds; I/O means input/output. CUBIC is the cubic-function congestion-control algorithm, and BBR denotes Bottleneck Bandwidth and Round-trip propagation time congestion control. GNU identifies the GNU's Not Unix C Library, and GPL means GNU General Public License. Routes, endpoints, identity records, and the complete version inventory remain in the campaign record.

| Category | H: input-copy node | G: gateway | C: client |
|---|---|---|---|
| Physical system | Supermicro SYS-220BT-DNTR | Supermicro SYS-1029U-TN10RT | QuantaGrid D52G-4U |
| Operating system; kernel | Ubuntu 24.04; Linux 6.17.0-35 | Ubuntu 24.04; Linux 6.14.0-35 | Ubuntu 24.04; Linux 6.17.0-29 |
| CPU; memory | 2 × Xeon Silver 4310; 48 logical; 54.6 GiB | 2 × Xeon Bronze 3204; 12 logical; 62.5 GiB | 2 × Xeon Gold 5118; 48 logical; 125.5 GiB |
| Data filesystem/device | Local EXT4; **[campaign-end model/size]** | Local EXT4; Intel SSDPE2KX010T8 NVMe | No input copy |
| Active link; TCP | Bonded 100,000 Mb/s; 9000-B MTU; CUBIC; **[NIC/driver]** | 100,000 Mb/s; 1500-B MTU; BBR; **[NIC/driver]** | 1,000 Mb/s; 1500-B MTU; BBR; **[NIC/driver]** |
| Workload | `Thunderbird.log`; fixed input digest | Byte-identical input; fixed operation | Fixed operation; fixed result oracle |
| Build and protocol | Rust 1.98.0-nightly; GNU C Library 2.39; standard library only | Nagle disabled; 1,048,576-B data frame | 60-s connect, 300-s accept, 1,800-s I/O deadlines |
| License | GPL-3.0-or-later WITH Classpath-exception-2.0 | Same frozen executable | Same frozen executable |

H and G have different processors and storage devices, and the G-to-C path is slower than the H-to-G path. Those fixed properties do not alter the directional byte identities. They do prevent a hardware-independent causal interpretation of duration. The paper makes no direct-input/output, cold-device, storage-media, or causal duration claim.

The physical campaign contains ten complete crossover blocks and forty included measured trials. Each block contains all four conditions in a pseudorandom order frozen before the first trial. Qualification records do not enter the paper results.

Every measured trial binds the selected physical roles, input-supplier assignment, fixed operation identity, and frozen input state. Actual peer endpoints and protocol fingerprints provide trial-level identity evidence reconciled with the physical boundary record. End-to-end duration begins with one request and ends at complete correct result availability. The campaign instantiates no Connected registry or API binding. The two endpoint payload ledgers are reconciled independently, the input and output are checked against their frozen length and digest, and the two-check reference classification is evaluated per trial. A correctness mismatch is retained as a failure, not excluded. Any determinate failure of a required relation in a G-executed matched pair rejects the repeated proposition; it is not an outlier.

Payload identities, digests, and classification values are exact per-trial outcomes. They receive no confidence interval, fitted model, reduction percentage, or inferential test. End-to-end duration is measured from client request issuance to complete correct result availability at C. For each condition separately, the ten included durations are sorted: the lower quartile is observation 3, the median is the arithmetic mean of observations 5 and 6, and the upper quartile is observation 8. This order-statistic rule was recorded before the campaign completed. No duration outlier is removed. Infrastructure interruption, route change, missing endpoint record, or counter reset is retained as an excluded record with its reason, and the complete block is repeated at the end.

## 5. Network Transfer Volume

### 5.1 Endpoint-transfer results

Connected names network transfer volume in its central hypothesis. The present experiment observes the narrower endpoint application-payload boundary on two named transfers; it does not estimate transport or link-layer traffic. Table IV is the complete primary payload result. Each cell reports the ordered pair `(V(H→G),V(G→C))`; the two components are never collapsed. Populate each observation only from the immutable physical campaign record. When every included trial in a condition has one identical pair, report that pair and the matching count. Otherwise list every observed pair in the supplement rather than substituting a mean.

**Table IV. Expected and observed endpoint application payload.** `I=31,788,301,041` B is the frozen input and `O=6,966,888` B is the frozen correct result. Each cell is expected pair `→` observed pair `(V(H→G),V(G→C))`, followed by the included-trial count. Expected pairs are frozen conservation relations, not measurements.

| Selected input-supplying machine | Operation executes on C | Operation executes on G |
|---|---|---|
| G supplies selected input | `(0,I) →` **[blank]**, `n=` **[blank]** | `(0,O) →` **[blank]**, `n=` **[blank]** |
| H supplies selected input | `(I,I) →` **[blank]**, `n=` **[blank]** | `(I,O) →` **[blank]**, `n=` **[blank]** |

**Result paragraph A — endpoint reconciliation.** Across **[blank]** complete blocks, the H sender and G receiver ledgers **[blank]**, and the G sender and C receiver ledgers **[blank]**. Input and result length/digest checks **[blank]**. The campaign retained **[blank]** correctness failures, **[blank]** measured infrastructure exclusions, and **[blank]** prelaunch orchestration exclusions. Application framing on a complete-input transfer was **[blank]**, while result-return framing was **[blank]**. H-to-G has complete-input framing only when H supplies the selected input; G-to-C has complete-input framing when the operation executes on C and result framing when it executes on G. These quantities remain separate from application payload.

**Result paragraph B — primary G-executed matched pair.** With execution on G fixed, the G-supplied and H-supplied trials both produced correct `V(G→C)=` **[blank]**, while `V(H→G)` was **[blank]** and **[blank]**, respectively. Supplier/executor identity was **[blank]** in the G-supplied trial and **[blank]** in the H-supplied trial. This relation held in **[blank]** of **[blank]** included crossover blocks. State only exact observed values and the corresponding reference determinations.

**Result paragraph C — complete 2 × 2 control.** With G fixed as the selected supplier, changing the execution machine from C to G changed `V(G→C)` from **[blank]** to **[blank]**, while `V(H→G)` was **[blank]** in both cells. With H fixed as the selected supplier, the same execution change produced `V(G→C)=` **[blank]** and **[blank]**, while `V(H→G)` was **[blank]** in both cells. Do not combine these endpoint-transfer values into a unique-byte total or an aggregate reduction percentage.

### 5.2 Duration as a secondary observation

End-to-end duration does not decide the proposition or reference classification. Report it after the exact byte results in one compact sentence or inset: G-supplied/C-executed **[median blank; interquartile range blank]**, H-supplied/C-executed **[blank]**, G-supplied/G-executed **[blank]**, and H-supplied/G-executed **[blank]**. The campaign performs full-file identity reads before and after measurement and no per-trial cache reset. The interpretation is restricted to these fixed physical systems, links, dataset, operation, and disclosed cache protocol; it does not assume a stable cache state. No pairwise significance test or causal locality statement is permitted.

## 6. Storage Placement

### 6.1 Selected-instance reference checks

Connected distinguishes dataset provisioning in virtual storage space from storage provisioning in physical storage space; Connectable lists topology-aware volume placement on its path toward Connected. The experiment performs neither provisioning nor movement: both copies remain fixed, and this section establishes which physical machine supplied the selected copy. That supplier is established independently of the endpoint application-payload values. H, G, and C must have three distinct physical identities. In G-supplied cells, G's local copy supplies the operation input and there is no H-to-G trial flow. In H-supplied cells, H's local copy supplies the operation input and H-to-G carries that input; G's byte-identical copy still exists but is not selected for that invocation. The campaign introduces no reusable application-level content cache. Both local EXT4 instances must match the frozen input before and after the campaign.

**Table V. Present-paper reference checks operationalized from Connected's definition.** Same selected-instance identity means that the machine supplying the selected input instance is also the executor. A preceding transfer is present when H-to-G carries positive operation-input payload. With complete correctness and identity evidence, report `both checks hold` only when the identities match and no preceding transfer exists; report `one or more checks fail` when either verified check fails; otherwise report `indeterminate`. These labels classify this paper's selected input path, not conformance of either predecessor.

| Condition | Selected-instance/executor identity | Preceding H-to-G input transfer | Reference outcome (`n`) |
|---|---|---|---|
| G-supplied/C-executed | **[blank]** | **[blank]** | **[blank]** |
| H-supplied/C-executed | **[blank]** | **[blank]** | **[blank]** |
| G-supplied/G-executed | **[blank]** | **[blank]** | **[blank]** |
| H-supplied/G-executed | **[blank]** | **[blank]** | **[blank]** |

### 6.2 Selected-instance reference outcomes

**Result paragraph D — identity.** Campaign-start and campaign-end records established **[blank]** distinct physical-machine identities for H, G, and C, and reconciled their protocol fingerprints. The selected input-supplying node agreed with the assignment in **[blank]** of **[blank]** included trials, and the observed execution host agreed with the execution assignment in **[blank]** of **[blank]** trials. The pre-campaign and post-campaign input identities **[blank]**.

**Result paragraph E — reference outcomes.** The G-supplied/G-executed condition was **[blank: both checks hold / one or more checks fail / indeterminate]** in **[blank]** included trials, with selected-instance/executor identities **[blank]** and `V(H→G)=` **[blank]**. The H-supplied/G-executed condition was **[blank]**, with identities **[blank]** and `V(H→G)=` **[blank]**. The C-executed conditions were **[blank]** because the verified execution machine C **[blank]** the selected input-supplying machine.

The repeated proposition is supported only if every included block contains a determinate G-executed matched pair with the same correct `V(G→C)=O` and the different selected-instance/preceding-transfer outcomes specified in Section 4.1. An indeterminate pair cannot support it. A missing H-supplied input transfer is a manipulation failure rather than evidence for transfer removal.

### 6.3 Interpretation against the source definition

Use the following sentence only after Tables IV and V are complete: **[RESULT INTERPRETATION: “Across [n] complete blocks, the same correct client-facing Result Return payload [did / did not] coexist with different outcomes of the present-paper selected-instance and preceding-transfer checks; `V(G→C)` alone therefore [was / was not] sufficient to recover those outcomes in this topology.”]** This statement neither attributes an inference to either predecessor nor treats the selected-instance mapping as Connected conformance. Never describe the H-supplied/G-executed condition as Connected data operation offloading, storage-side execution, or *in-storage-node* execution.

## 7. Discussion

The crossover separates two endpoint transfers controlled by different assignments. The operation-execution machine determines whether G-to-C carries the complete input for execution on C or the selected result after execution on G. The selected input-supplying machine determines whether the complete input first crosses H-to-G. **[Insert the exact Table IV identities here. If all frozen relations hold: “Execution on G produced the same `V(G→C)=O` for both selected suppliers, whereas `V(H→G)=0` only when G supplied the selected input.” If any relation fails, replace this sentence with the exact failure.]**

The H-supplied/G-executed condition is the negative control, not Connected data operation offloading. The selected input comes from H while execution occurs on G, so the complete input must reach G. The G-supplied/G-executed condition joins the two present-paper checks operationalized from the source definition. **[Insert the two observed reference outcomes from Table V and state whether their identical client-facing payload formed the repeated matched-pair evidence.]**

Connectable and Connected are independent but complementary. Connected's description of the Connectable layer distinguishes virtual dataset provisioning from physical storage provisioning. Connected's API Binding \& Execution binds a module to an endpoint but does not define whether this paper's operation executes on C or G. The selected-input-supplier/execution crossover and its selected-instance mapping are this paper's design. Its contribution is a controlled physical separation of Result Return from selected-instance and preceding-transfer evidence, not a conformance test, integrated workflow, or framework component.

Direct Node Access, the “Decentralized Page Group,” and Accelerated Data Transfer remain future-work labels in the Connected Data Lake block of Connectable's Figure 2. The campaign implements and evaluates none of those directions. It records only the selected input supplier, execution machine, and two present-paper application-payload ledgers needed to compare Result Return with the selected-instance and preceding-transfer evidence.

Skyhook, AIDE, and Fusion already associate logical inputs with physical storage components. Cloudburst already names logical disaggregation with physical co-location. BPF-oF, Data-processing-unit-optimized Disaggregated Storage, DockerSSD, and OffloadFS already execute operations at remote targets, devices, or peers. RackBlox, Scalio, and Wang et al. already coordinate or observe named network-storage paths. These systems foreclose claims of first storage-side execution, holder-aware dispatch, physical co-location, network-aware placement, or per-path observation. This paper contributes only the topology-specific evidence that client-facing result payload and the present-paper selected-instance/preceding-transfer outcomes can differ as evidentiary objects.

The primary claim concerns exact application-payload identities, selected supplier/executor machine relations, and the repeated G-executed matched pair for one immutable log-selection operation on the frozen three-node topology. `V(H→G)` and `V(G→C)` exclude application framing, transport headers, link-layer headers, retransmissions, and ambient traffic; the paper therefore does not equate either ledger with full network transfer volume. End-to-end duration is descriptive because processor, storage-device, link-rate, maximum-transmission-unit, and congestion-control differences remain fixed with the physical roles. The paper does not generalize duration across hardware, infer storage-media behavior, or claim direct input/output or cold-device execution.

## 8. Conclusion

Connectable Data Lake coordinates dataset-space allocation, reference, synchronization, and movement across Data Ponds. The Connected paper's description of the Connectable layer distinguishes virtual dataset provisioning from physical storage provisioning. Connected defines *in-storage-node* execution as user code running on the same node that holds the data without an additional network hop. This paper selects one of two existing local input copies, crosses that supplier with operation execution on C or G, and records H-to-G and G-to-C application payload independently. **[FINAL RESULT: state all four exact payload pairs, the two G-executed selected-instance/preceding-transfer outcomes, and the count of complete correct blocks; leave blank until physical measurement.]** The contribution is limited to the controlled topology: **[state whether identical correct `V(G→C)=O` coexisted with different outcomes of the present-paper selected-instance and preceding-transfer checks, and therefore whether client-facing Result Return payload alone was insufficient to recover those outcomes.]** The selected-instance mapping is not a Connected conformance judgment.

## Post-measurement insertion checklist (not paper prose)

- Replace every `**[blank]**` and `**[RESULT ...]**` field only from the immutable physical campaign.
- Keep `V(H→G)` and `V(G→C)` separate in the abstract, results, discussion, and conclusion.
- Never describe the H-supplied/G-executed cell as Connected data operation offloading, storage-side execution, or *in-storage-node* execution.
- Report qualification, loopback, network-namespace, and remote-filesystem runs nowhere in the paper results.
- Add every abbreviation and role symbol to `NOMENCLATURE.md` before LaTeX insertion; define H, G, C, and all abbreviations again in each caption.
- Insert exact build versions, transport parameters, package licenses, artifact digest, campaign-manifest digest, exclusions, and trial counts before submission.
- Preserve the current author, affiliation, corresponding-author, and funding blocks verbatim.
