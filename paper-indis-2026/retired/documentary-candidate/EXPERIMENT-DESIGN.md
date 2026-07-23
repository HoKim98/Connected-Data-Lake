# Connectable-to-Connected Selected-Input-Supplier/Execution Experiment

Date: 2026-07-22 UTC  
Status: physical topology, factors, input, correctness oracle, release artifact, physical manifest, conservation predictions, and trial order frozen before measurement; result fields remain unfilled until the campaign completes

Post-freeze terminology amendment (2026-07-22 UTC): after complete rereading of both predecessor papers, campaign-facing “holder” and “handoff” shorthand was replaced with “selected input supplier” and a controlled selected-instance mapping motivated by the two conditions in Connected's `in-storage-node` definition. Because both H and G retain copies, that mapping is not a Connected conformance rule. The amendment also states that the experiment does not instantiate Data Ponds, provisioning, migration, WebAssembly, eDMA, registry, or API binding. It changes no role, factor, condition, input, oracle, artifact, endpoint, schedule row, conservation prediction, inclusion rule, or decision rule. Before the campaign completed, the descriptive duration rule was made explicit: for ten observations per condition, the median is the arithmetic mean of sorted observations 5 and 6, the lower quartile is sorted observation 3, and the upper quartile is sorted observation 8. Duration remains secondary and non-inferential.

Analysis clarification (2026-07-22 UTC, entered after 14 of 40 scheduled rows had completed and while the campaign remained in progress): the original question asked whether the G-supplied/G-executed cell met checks already determined by its factor assignment and protocol. That circular question is retired as the primary analysis. The two-check classification remains unchanged as a present-paper selected-instance reference determination. The primary analysis now compares the G-supplied/G-executed and H-supplied/G-executed trials within every block: it asks whether the same correct client-facing Result Return payload can coexist with different selected-instance/executor and preceding-transfer evidence. This clarification changes the analysis claim, but no physical role, factor, condition, schedule row, executable, input, oracle, endpoint, measurement, inclusion rule, frozen conservation identity, or recorded result.

## 1. Scope and evidence retirement

This pre-registration defines the only experiment that may support the replacement INDIS 2026 paper. It replaces rather than extends the inherited evaluation and analysis.

- The Connected Data Lake B1, B2, and B3 conditions, the Group B topology, their duration, processor, memory, and network-transfer results, and every comparison derived from them are retired from the new paper's experiment, results, analysis, discussion, and conclusion.
- The Connectable Data Lake allocation and synchronization measurements remain predecessor results. They are not observations, baselines, or validation evidence for this experiment.
- The documentary analysis of missing metric boundaries, storage suppliers, public-interface identity joins, and unreported paths is retired as a result and contribution. `SOURCE-EVIDENCE.md`, the retired frozen PDF, and its review record are historical material only.
- No value, percentage, figure, table, confidence interval, or conclusion from either predecessor evaluation will be copied into the replacement results.
- Only the predecessors' terminology, architectural relations, central hypothesis, and the two conditions in the `in-storage-node` definition are retained. Every result in the replacement paper must come from the physical experiment defined here.

The experiment does not test allocation throughput, synchronization throughput, WebAssembly overhead, object-storage-interface throughput, or a combination of those topics. It tests one question derived from Connected's definition and Result Return step: whether client-facing `V(G→C)` alone can determine the selected-input-instance/executor relation and whether a preceding H-to-G operation-input transfer occurred.

## 2. Source anchors

The following local predecessor records govern the experiment. Page numbers are PDF pages; the parenthetical number is the printed page where it differs.

- Connectable source PDF SHA-256: `072e91896d389c05c3c9ef5fe68bbd6fb468e535e939dd28339ef058ab818dcd`
- Connected source PDF SHA-256: `e31f7001a49a0c321bd5de1a9044a4b573f9fd1b8ea7923bab05b49510b290fb`

| Source locator | Controlling expression or relation | Use in this experiment |
|---|---|---|
| `related-works/k8s-orchestrated-connectable-data-lake.pdf`, p. 5 (printed p. 187), Section 3.1 | Connectable Data Lake coordinates dataset-space allocation, reference, synchronization, and movement across Data Ponds. A Data Pond is an independently deployed and managed object-storage unit. | This paper maps the source relation to fixed dataset bytes while selecting which byte-identical local instance supplies a trial. |
| Same source, p. 5 (printed p. 187), Section 3.1.1 | Direct physical-device access and placement that reflects regional and node topology are stated as future directions toward Connected Data Lake. | These are lineage terms, not implemented properties of the experiment. |
| Same source, p. 6 (printed p. 188), Section 3.1.2 | Connectable Data Lake provides access to provision and synchronize object storage and datasets; Connected Data Lake is described as actively orchestrating datasets. | The experiment starts from pre-existing local files and does not instantiate provisioning, synchronization, or migration. |
| `related-works/From_Ops_to_Dev_A_Dual-Layer_Programmable_Data_Lake_with_Kubernetes_and_WebAssembly-based_Offloading.pdf`, p. 4, Section IV-A | Connectable and Connected are independent but complementary. Connectable performs physical and logical storage orchestration; Connected injects programmable compute into provisioned storage. | The selected input-supplying machine and operation-execution machine are crossed as independent factors. |
| Same source, pp. 4-5, Section IV-A, Steps 1-5 | Storage Provisioning; Overlay Configuration; Logic Deployment; API Binding & Execution; Result Return. | The experiment instantiates none of Steps 1--4 and uses complete correct result availability only as its result-return boundary. |
| Same source, p. 5, Table 1 caption | `in-storage-node` means that “user code executes on the same node that holds the data, without an additional network hop.” | For the copy selected to supply an invocation, this paper compares supplier/executor identity and H-to-G operation-input payload. Both copies remain, so this is not Connected conformance. |
| Same source, pp. 5-6, Section IV-B | Dataset provisioning allocates virtual storage space, whereas storage provisioning allocates physical storage space; dataset provisioning must support migration of physical data location. | A logical dataset label is not accepted as input-source evidence. The serving process, local-input record, endpoint, and machine fingerprint identify the selected supplier. |
| Same source, p. 16, Section VII-A.3 | The central hypothesis associates execution of data operations within the storage node with lower processing time and network transfer volume. | The experiment records endpoint application payload separately on H-to-G and G-to-C; it does not measure full network transfer volume. |

The Table 1 definition has two conditions. Execution on G alone is not `in-storage-node`. The H-supplied/G-executed condition is this paper's negative control and must never be described as Connected data operation offloading, storage-side execution, or `in-storage-node` execution.

## 3. Research question and falsifiable proposition

The research question is: when the same immutable operation executes on G and produces the same correct result, is client-facing application payload `V(G→C)` sufficient to determine whether the selected input instance was supplied by G, the execution machine, and whether a preceding H-to-G operation-input transfer occurred? Positive `V(H→G)` establishes that transfer leg in this topology; it is not an Internet Protocol hop count.

The clarified analysis proposition is repeated within every included crossover block. The G-supplied/G-executed and H-supplied/G-executed trials must produce the same correct Result Return payload, `V(G→C)=O`, while differing in selected-instance and preceding-transfer evidence. The G-supplied trial must have equal selected-supplier/executor identities and `V(H→G)=0`; the H-supplied trial must have unequal identities and `V(H→G)=I`. Thus `V(G→C)` alone is not sufficient to recover the outcomes of those two present-paper checks. A determinate failure of any required relation rejects the repeated proposition. Incomplete correctness, identity, or endpoint evidence makes the corresponding matched pair indeterminate and unable to support it.

The H-supplied/G-executed condition is the negative control. It retains execution on G while selecting H's local input copy. It must show one complete H-to-G input transfer and must receive a false present-paper reference determination. This condition separates the execution assignment from the selected-supplier assignment. The two-check determination is not the proposition being validated or a Connected conformance judgment; its role is to show whether two trials with the same `V(G→C)` have different selected-instance and preceding-transfer records.

## 4. One 2 × 2 selected-input-supplier/execution crossover

### 4.1 Physical roles and fixed input

- **Input-copy node (H):** Supermicro SYS-220BT-DNTR physical machine with one byte-identical local input copy; it is the selected input supplier only in H-supplied trials.
- **Gateway node (G):** fixed gateway and operation-execution machine in G-executed trials; Supermicro SYS-1029U-TN10RT physical machine.
- **Client node (C):** result-receiving role and operation-execution machine in C-executed trials, running in a host-network container on a physically distinct QuantaGrid D52G-4U machine. A container identifier is not a substitute for the underlying physical-machine identity.
- **Selected dataset state:** `Thunderbird.log`, stored as local EXT4 files on H and G, exactly 31,788,301,041 bytes, with Secure Hash Algorithm 256-bit digest `3e8659d6efdf048bca6d682d376c74cf742a43cac66cb2a514241a103284f289` on both local copies.

Private network addresses are excluded from this document. They are retained only in the raw physical-run manifest. The fixed environment is:

| Role | Operating system and kernel | Processor and memory | Active network configuration |
|---|---|---|---|
| H | Ubuntu 24.04; Linux 6.17.0-35 | two Intel Xeon Silver 4310 processors; 48 logical processors; 54.6 GiB memory | bonded active link; 100,000 Mb/s full duplex; 9000-byte maximum transmission unit; CUBIC congestion control |
| G | Ubuntu 24.04; Linux 6.14.0-35 | two Intel Xeon Bronze 3204 processors; 12 logical processors; 62.5 GiB memory | 100,000 Mb/s full duplex; 1500-byte maximum transmission unit; BBR congestion control |
| C | Ubuntu 24.04; Linux 6.17.0-29 | two Intel Xeon Gold 5118 processors; 48 logical processors; 125.5 GiB memory | 1,000 Mb/s full duplex; 1500-byte maximum transmission unit; BBR congestion control; client in a host-network container |

H, G, and C are mutually reachable physical machines. The effective G-to-C path is bounded by C's 1,000 Mb/s link. Physical model and machine fingerprints, the two local EXT4 path classes, route, active interface, link state, and dataset digests are captured at campaign start and end. Private addresses, interface hardware addresses, and complete machine fingerprints remain in the raw manifest.

### 4.2 Independent variables

1. **Selected input-supplying machine**
   - **G-supplied input:** the operation opens G's local copy. No H-to-G trial connection is opened.
   - **H-supplied input:** the operation opens H's local copy and streams it to G. G's byte-identical copy still exists but is not selected for the invocation.
2. **Operation-execution machine**
   - **Operation executes on C:** G streams the complete input to C, and C executes the immutable data-operation artifact. This is this paper's realization of the predecessor's `compute-pulls-data` relation; it is not B1.
   - **Operation executes on G:** G executes the same immutable artifact and sends its result to C. This is a present-paper assignment. It does not instantiate Connected's WebAssembly, eDMA, registry, or API Binding & Execution workflow.

The four conditions are:

| Selected input-supplying machine | Operation executes on C | Operation executes on G |
|---|---|---|
| G supplies the selected input | G sends the complete input to C; C executes. | G's local copy supplies execution on G; both present-paper checks hold if identity and ledger evidence are complete. |
| H supplies the selected input | H sends the complete input to G; G forwards it to C; C executes. | H sends the complete input to G; G executes and sends the result to C. This is not `in-storage-node`. |

One complete crossover block contains all four conditions with the same input bytes, operation artifact, H, G, C, and network. The selected-input-supplier assignment selects which byte-identical local EXT4 instance is opened and streamed. Execution changes only where the same operation artifact runs.

## 5. Frozen data operation and correctness oracle

This paper defines a deterministic realization of Connected's log-filtering scenario. It selects complete line records containing the fixed byte sequence `ERROR` and concatenates them in original order without changing their bytes. A record split across input chunks remains one record. A final unterminated record is evaluated and, when selected, returned without an added terminator.

The operation-artifact digest, reference-output byte length, and reference-output Secure Hash Algorithm 256-bit digest are frozen in the run manifest before measurement:

- operation-artifact digest: **`9aca3359c962a5bf71e3360e260c1558e8e0fa3b38de5f5898052321f0fb5311`**
- reference-output byte length: **6,966,888 bytes**
- reference-output digest: **`256358e3c3faf140412d17fac0ec40981c97301a9a5c54c8a9bc4e238c114aac`**

An independent `LC_ALL=C` literal `ERROR` evaluation produces the canonical output before timed measurement. Execution on C and G must emit exactly that byte sequence. Equality of digest is accompanied by equality of byte length. The two input instances receive a complete pre-campaign and post-campaign hash. No trial performs a preliminary full-file read or hash: the expected length and digest come from the frozen manifest, and the trial computes its observed digest incrementally during its one measured input stream. A second read before the measured stream is prohibited because it would alter page-cache state and double storage work. No host-wide cache drop or per-trial cache reset is performed; this protocol does not establish a stable cache state. A changed input, operation artifact, pattern, or reference output invalidates the campaign.

## 6. Primary endpoint-transfer measurements

Let `I` be 31,788,301,041 input bytes and let `O` be the frozen correct-result byte length after it is computed. The primary endpoint application-payload variables are not one logical unique-byte count:

- `V(H→G)`: paper-defined application payload bytes sent by H and received by G. It is zero by protocol when G's local copy supplies the input and no H-to-G trial connection is opened.
- `V(G→C)`: application payload bytes sent by G and received by C on the named G-to-C transfer.

Each named transfer has independent sender and receiver counters. A transfer value is accepted only when the two endpoint payload counts are equal and their streamed-content digest reconciles with the frozen input or result. Application framing bytes are recorded separately at both endpoints. Transmission Control Protocol and link-layer headers are not represented as application payload and are not estimated.

The stage interpretation follows the verified execution machine. When the operation executes on C, G-to-C is input-to-execution transfer; when H supplies the input, H-to-G is an additional transfer of the same input. There is no distinct execution-to-client trial-flow payload because execution and result availability are both on C. When the operation executes on G, H-to-G is input-to-execution if H supplies the input, while G-to-C is execution-to-client Result Return. The two endpoint transfers are never relabeled as one unique-byte stage.

The pre-registered identities are:

| Selected input-supplying machine | Operation-execution machine | `V(H→G)` | `V(G→C)` | Meaning of the two transfers | Reference-determination expectation |
|---|---|---:|---:|---|---|
| G supplies selected input | C | `0` | `I` | G-to-C is input-to-execution transfer. | `false`: C differs from selected supplier G. |
| H supplies selected input | C | `I` | `I` | Both endpoint transfers form the input-to-execution chain; the same input crosses twice. | `false`: C differs from selected supplier H. |
| G supplies selected input | G | `0` | `O` | Input-to-execution is local; G-to-C is Result Return. | `true` if all checks hold. |
| H supplies selected input | G | `I` | `O` | H-to-G is input-to-execution; G-to-C is Result Return. | `false`: H and G differ and a preceding transfer exists. |

This table contains conservation predictions, not measured results. `V(H→G)` and `V(G→C)` remain separate primary outcomes. Their sum may be shown only as a derived arithmetic check beside both components; it may not replace them, be presented as a unique-byte count, or hide the additional H-to-G transfer inside an aggregate reduction percentage.

For every included trial, the following endpoint identities must hold:

```text
H supplies selected input: H payload sent = G payload received = I
G supplies selected input: H payload sent = G payload received = 0
operation executes on C: G payload sent = C payload received = I
operation executes on G: G payload sent = C payload received = O
```

Correctness requires the operation input digest to equal the frozen input digest and the operation output byte length and digest to equal the frozen reference. Endpoint application-payload bytes, hashes, and reference determinations are deterministic outcomes; they receive no confidence interval or hypothesis test.

## 7. Two-check reference classification

Serving-process records, local-input records, endpoints, and machine fingerprints identify the selected input-supplying and execution machines rather than inferring them from role labels, hostnames, mount paths, namespaces, or container identifiers. The present-paper selected-instance reference determination is evaluated in every condition:

```text
true iff
  selected_input_supplier_id = physical_execution_id
  AND V(H→G) = 0

false iff
  the verified supplier and execution IDs differ
  OR a verified additional H-to-G input transfer occurs.

indeterminate iff
  input or output correctness fails,
  OR a required physical identity or endpoint ledger cannot be verified.
```

Thus both C-executed cells are `false` under this operationalization because C is physically distinct from the selected supplier. The G-supplied/G-executed cell is `true` if both checks hold. There is no tolerance threshold or averaging. The H-supplied/G-executed cell must be `false` with `V(H→G)=I`; a zero value there is a selected-supplier, caching, or instrumentation failure, not favorable evidence. These determinations are compared at the same `V(G→C)=O`; they are not themselves the proposition being validated.

The immutable raw records retain `true`, `false`, and `indeterminate`. The manuscript renders them as `both checks hold`, `one or more checks fail`, and `indeterminate`, respectively; this is a label translation, not a change to the recorded decision rule.

## 8. Manipulation checks

All checks are evaluated per trial before duration is inspected.

1. H, G, and C have three distinct verified physical-machine identity records, reconciled with their protocol fingerprints.
2. The selected condition, input-supplying machine, and execution host agree at all three roles.
3. The G-supplied assignment opens G's local EXT4 input. The H-supplied assignment opens H's local EXT4 input and establishes the H-to-G stream.
4. Both input instances have the frozen byte length and digest before and after the campaign.
5. The operation-artifact digest is identical at C and G.
6. `V(H→G)` agrees at H's sender and G's receiver. `V(G→C)` agrees at G's sender and C's receiver.
7. The streamed input and result digests reconcile with the frozen input and independent reference output.
8. The operation process starts without a reusable cross-trial application-level content cache. Each serving process handles one trial and terminates. Dataset identification uses the frozen manifest and never pre-reads the file; length and digest are checked during the single measured stream.
9. Active interface, route, link state, and nominal rate are unchanged across the trial. A route or link change makes the record incomplete.
10. Application payload and framing ledgers are kept separate. Ambient host traffic cannot change the trial-flow payload counters.

H and G have different processors and local Non-Volatile Memory Express devices, and the G-to-C path is slower than the H-to-G path. These fixed differences do not alter the exact directional byte identities. They do prevent a pure hardware-independent locality interpretation of duration. Existing reads are buffered. The experiment makes no Direct Input/Output, cold-device, storage-media, or causal duration claim.

## 9. Randomized trial order

The physical campaign contains ten complete crossover blocks, for forty measured trials. Within each block, the four conditions are assigned a pseudorandom permutation. The seed input contains the exact frozen legacy byte string `INDIS26 placement crossover`, the raw 32-byte input digest, the raw 32-byte operation-artifact digest, and `ERROR`; the legacy wording is immutable provenance, not a current factor name. Its Secure Hash Algorithm 256-bit digest is `da41e154295f4663f8911e74803087e771e43ab2155cca78c434a054891ad73a`. The frozen schedule digest is `c6b9cffb8dc2d2cdddf47eacbcaef8408a13039a21ab957850553b749aa60962`.

One unmeasured qualification pass per condition precedes the campaign. Qualification verifies identities, selected-supplier enforcement, endpoint reconciliation, filtering correctness, and record completeness. Qualification output cannot enter paper results or alter the frozen conditions, identities, exclusions, or decision rules.

For each measured trial:

1. select the condition from the published order;
2. verify physical roles, selected-supplier assignment, artifact, frozen input manifest, route, and link state without pre-reading the dataset;
3. snapshot both endpoint ledgers;
4. issue one request for the fixed operation and wait for complete correct result availability;
5. close and reconcile `V(H→G)` and `V(G→C)` independently;
6. verify the input digest computed during that single stream and verify the output length and digest;
7. apply the expected supplier/executor relation and two-check reference classification; and
8. append the immutable trial record before the next condition.

No condition is rerun because its duration or framing overhead is unfavorable.

## 10. Predeclared exclusions and failure handling

- A trial interrupted by a power failure, process crash, link loss, route change, counter reset, or missing endpoint record is retained as excluded with its reason. The complete four-condition block is repeated at the end with the same within-block order. The original record is never deleted.
- A correctness mismatch is not an exclusion. It is a correctness failure, is retained, and prevents that condition from supporting any payload or reference-determination claim.
- A determinate positive `V(H→G)` in the G-supplied/G-executed condition is not an exclusion. It makes the corresponding matched pair fail the clarified proposition.
- An H-supplied/G-executed trial without `V(H→G)=I` is a manipulation failure. The campaign stops until supplier selection, caching, or instrumentation is repaired; the failed record remains visible.
- Packet loss, retransmission, scheduler delay, and long duration are not exclusion criteria. No duration outlier is removed or winsorized.
- Records are not pooled across changes to physical roles, dataset bytes, filter pattern, operation artifact, or network route.

Exactly ten complete, correct, fully reconciled blocks form the deterministic evidence set. Extra attempts exist only to replace predeclared infrastructure exclusions and remain reported.

## 11. Analysis and decision rules

`V(H→G)`, `V(G→C)`, endpoint equality, digests, and the two-check reference classification are reported per trial as exact values. They receive no mean, confidence interval, hypothesis test, fitted model, or reduction percentage.

The clarified proposition is supported only if every included block has a determinate G-executed matched pair in which both trials have the same correct `V(G→C)=O`, the G-supplied trial has equal supplier/executor identities and `V(H→G)=0`, and the H-supplied trial has unequal identities and `V(H→G)=I`. One determinate failure rejects the repeated proposition. An indeterminate pair cannot support it. The four conservation identities hold only if all four cells match their separate endpoint ledgers. In particular, H-supplied/C-executed must expose `(I,I)` and H-supplied/G-executed must expose `(I,O)`. These components may not be collapsed before interpretation.

End-to-end duration is recorded from client request issuance to complete correct result availability at C. It is a non-deterministic observational variable, not evidence for the clarified proposition. Only duration receives descriptive statistics across the ten observations per condition. After sorting each condition, the median is the arithmetic mean of observations 5 and 6, the lower quartile is observation 3, and the upper quartile is observation 8. No inferential test, causal attribution, outlier deletion, or cross-host generalization is made.

## 12. Diagnostic runs versus paper-grade evidence

A loopback run on one machine is an instrumentation diagnostic only. It can check request classification, endpoint-transfer ledgers, filtering, conservation, and hashes, but it cannot instantiate the separate H input-copy machine selected to supply a trial. A protocol transfer over loopback with one machine fingerprint remains non-paper-grade.

A local-file versus opaque network-filesystem comparison is also diagnostic only. When a service does not disclose the physical node supplying the selected input or permit endpoint-ledger reconciliation, it cannot establish this paper's mapping of the Table 1 definition. It also changes filesystem and cache behavior together. Such a run may be labeled `remote-filesystem pilot`; it is excluded from paper results.

The paper-grade run uses the secured H, G, and C physical roles in Section 4. H and G each hold the byte-identical dataset on local EXT4. H-to-G and G-to-C payloads reconcile at participating endpoints. Serving records, peer endpoints, and protocol fingerprints identify each participating supplier and executor and are reconciled with the campaign-boundary physical identity records. No private address appears in this design.

## 13. Result fields reserved for measurement

| Field | Value |
|---|---|
| Physical campaign and manifest digest | `indis26-crossover-01`; frozen pre-measurement manifest **`65587cc8b7468e0bc6a0d2565c977d979281f5d1e0ac538c9f4492d6d14b5de1`** |
| Operation-artifact digest | **`9aca3359c962a5bf71e3360e260c1558e8e0fa3b38de5f5898052321f0fb5311`** |
| Correct output bytes and digest | Frozen oracle: **6,966,888 bytes**; **`256358e3c3faf140412d17fac0ec40981c97301a9a5c54c8a9bc4e238c114aac`** |
| G-supplied/C-executed: `V(H→G)`, `V(G→C)`, framing bytes | **[blank]** |
| H-supplied/C-executed: `V(H→G)`, `V(G→C)`, framing bytes | **[blank]** |
| G-supplied/G-executed: `V(H→G)`, `V(G→C)`, framing bytes | **[blank]** |
| H-supplied/G-executed: `V(H→G)`, `V(G→C)`, framing bytes | **[blank]** |
| Per-condition present-paper reference outcomes | **[blank]** |
| Complete G-executed matched pairs satisfying the clarified proposition | **[blank]** |
| Correctness failures and exclusions | **[blank]** |
| Observed duration median and interquartile range | **[blank]** |

No blank may be replaced with a predecessor value, loopback value, pilot value, estimate, or documentary inference.

## 14. Implementation and publication constraints

- Any new experiment implementation is written only in Rust under `contrib/` and follows `PAPER-GUIDELINE.md` item 47. No code is authorized or modified by this design document.
- The paper describes the experiment through roles, state, variables, controls, measurement boundaries, and decision rules. It does not include functions, files, crates, command lines, source layout, log formats, or procedural implementation details.
- The replacement paper preserves its large section structure wherever the new experiment permits, but inherited experiment and analysis content is replaced rather than appended.
- The exact existing author, affiliation, corresponding-author, funding text, punctuation, and formatting remain immutable under guideline item 40 and user requirement U08. They are intentionally not reproduced here.
- Git commands, branch operations, staging, and `.git` access remain permanently prohibited.
- The retired PDF and its eight review rounds do not qualify the replacement candidate. A new PDF can be frozen and reviewed only after the physical result fields above are measured and incorporated.
