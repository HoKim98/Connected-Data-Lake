# Hostile Review Round 06 — Reviewer B

Verified PDF SHA-256: `f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9`

For this independent round, all eight pages were freshly rendered and inspected top-to-bottom. The review is restricted to architectural identity, abstraction boundaries, and logical-to-physical mapping evidenced inside the frozen PDF.

## 51 milestone statuses

| # | Milestone | Status | Basis |
|---:|---|---|---|
| 1 | Title names both architectural dimensions | Accept | Network volume and storage placement are explicit. |
| 2 | Title does not imply an implemented integration | Minor Revision | R6-E |
| 3 | Abstract distinguishes the two predecessor systems | Accept | It calls them independent but complementary. |
| 4 | Abstract exposes the storage-abstraction mismatch | Major Revision | R6-A |
| 5 | Core architectural boundary is motivated | Accept | Page 1 distinguishes execution host, remote block path, and physical suppliers. |
| 6 | Storage claim is non-tautological | Major Revision | R6-E |
| 7 | Storage claim has an identity-safe falsifier | Major Revision | R6-C |
| 8 | Network and placement claims remain independent | Accept | Section VII explicitly says one does not prove the other. |
| 9 | Contribution demonstrates an architectural advance | Major Revision | R6-E |
| 10 | “Dataset state” is defined across both systems | Major Revision | R6-A |
| 11 | Research questions are explicit | Accept | Page 2 gives one network and one storage question. |
| 12 | Questions are answerable against the declared public record | Accept | The documentary yes/no rule is stated. |
| 13 | Data Pond/S3 semantics are preserved | Accept | Section II-A describes object-store units and S3-compatible rules. |
| 14 | Ceph RBD/EXT4 semantics are preserved | Accept | Table III identifies the 10-TiB EXT4-formatted RBD. |
| 15 | Object-to-file/block transformation is represented | Major Revision | R6-A |
| 16 | ModelStorageBinding-to-RBD mapping is defined | Major Revision | R6-A, R6-C |
| 17 | Dataset endpoint identity has a canonical key | Major Revision | R6-C |
| 18 | Invocation identity has a canonical key | Major Revision | R6-C |
| 19 | Temporal co-reference is defined | Major Revision | R6-C |
| 20 | Equivalent provenance encodings are admissible | Major Revision | R6-D |
| 21 | Supplier means actual I/O contributor | Major Revision | R6-B |
| 22 | Supplier means eligible replica placement | Major Revision | R6-B |
| 23 | Actual and eligible suppliers are distinguished | Major Revision | R6-B |
| 24 | Supplier set is scoped to byte/object ranges | Major Revision | R6-B |
| 25 | Supplier set is scoped to a time window | Major Revision | R6-B |
| 26 | Cache hits are handled by the supplier definition | Major Revision | R6-B |
| 27 | Node/replica/daemon/device levels are typed | Major Revision | R6-H |
| 28 | Monitor roles are separated from data suppliers | Minor Revision | R6-H |
| 29 | Same-node criterion is stated | Accept | Page 2 requires the node that holds data without another network hop. |
| 30 | Same-node criterion handles replicated ranges | Major Revision | R6-B |
| 31 | Logical block attachment is not confused with physical co-location | Accept | Section VI-B says gateway execution over remote RBD is not storage-node execution. |
| 32 | Figure 1 preserves logical/physical layers | Minor Revision | R6-H |
| 33 | Table V is a mechanically usable relation schema | Major Revision | R6-B, R6-H |
| 34 | Cross-paper join has a positive control | Major Revision | R6-E |
| 35 | Cross-paper join has a held-out validation case | Major Revision | R6-E |
| 36 | Public corpus can be independently reconstructed | Major Revision | R6-F |
| 37 | Identity tracing can be replayed | Major Revision | R6-F, R6-G |
| 38 | Search sensitivity is tested | Major Revision | R6-G |
| 39 | Negative relations are limited to the corpus | Accept | The paper repeatedly rejects implementation-level inference. |
| 40 | Related systems are compared at the same abstraction layer | Major Revision | R6-I |
| 41 | Comparator granularity is normalized | Major Revision | R6-I |
| 42 | Network boundary is not inferred from diagram arrows | Accept | Section IV-B explicitly withholds that inference. |
| 43 | Replica count is not treated as supplier identity | Accept | Sections IV-A and VI-B expressly separate them. |
| 44 | Configuration supports architectural reconstruction | Major Revision | R6-J |
| 45 | Roadmap terms are not treated as requirements | Accept | Section VI-C explicitly says they are not conformance rules. |
| 46 | Alternative internal telemetry is allowed | Accept | Section VII notes relations may exist outside the corpus. |
| 47 | Limitations cover cross-system semantic mismatch | Major Revision | R6-A, R6-E |
| 48 | Conclusion is corpus-bounded | Accept | Page 8 confines the result to the declared corpus. |
| 49 | Conclusion distinguishes record from implementation | Accept | It states this explicitly. |
| 50 | Architectural evidence is easy to trace | Minor Revision | R6-K |
| 51 | Source-evidence artifact is durably identified | Major Revision | R6-F |

## 12-element review matrix

| Element | Status | Finding |
|---|---|---|
| Title | Minor Revision | R6-E: it can suggest a achieved connection although no integrated instance exists. |
| Abstract | Major Revision | R6-A: it does not foreground the object-store versus RBD/filesystem semantic bridge that is missing. |
| Core claim | Major Revision | R6-B–R6-E: supplier, join, admissible equivalence, and non-tautology conditions are unresolved. |
| Contributions | Major Revision | R6-E: the decomposition is not validated on any positive integrated instance. |
| Hypotheses/questions | Major Revision | R6-A, R6-B: the storage question lacks a common data model and exact supplier semantics. |
| Method/evidence design | Major Revision | R6-C, R6-F, R6-G: joins and source tracing cannot be replayed. |
| Controls/statistical judgment | Major Revision | R6-E, R6-J: no positive architectural control; configuration has an internal inconsistency. |
| Results | Major Revision | R6-A, R6-E: the storage absence is partly induced by comparing unintegrated, differently layered systems. |
| Related work | Major Revision | R6-I: evidence is compared across non-normalized abstraction levels. |
| Conclusion | Accept | It carefully limits absence to records, not implementation. |
| Format | Minor Revision | R6-H: the figure/table flatten node, replica, daemon, and device levels. |
| Readability | Minor Revision | R6-K: cross-layer terms require repeated reconstruction. |

## Non-Accept findings

### R6-A — The cross-paper storage join lacks a common data abstraction (Major Revision)

- **Exact PDF locator:** page 2, Section II-A description of Data Ponds as S3-compatible object-store units and ModelStorageBinding; page 3, Figure 1; page 6, Table III “10-TiB EXT4-formatted Ceph RBD”; page 6, Section VI-A.
- **Premise:** A logical-to-physical placement claim needs an explicit transformation from the logical dataset/object identity to filesystem extents, RBD objects, placement groups, and physical suppliers.
- **Reproducible counterexample:** Copy bytes from `s3://pond-A/log` into `/mnt/rbd/log`, then invoke the gateway on the file. A content hash can prove byte equality, but neither the S3 key nor ModelStorageBinding identifies the EXT4 inode or RBD objects. Conversely, the same path can later contain different bytes. The PDF gives no rule deciding whether either case is the “same dataset state.”
- **Failure chain:** object-store identity and block/filesystem identity are unbridged -> cross-paper dataset equality is indeterminate -> supplier relation cannot be joined -> the storage gap may reflect incompatible schemas rather than missing operational evidence. Define the conversion/provenance chain and identity invariants.

### R6-B — “Supplying set” conflates placement eligibility with actual service (Major Revision)

- **Exact PDF locator:** page 4, Section IV-A completeness rule; page 6, Section VI-B discussion of three replicas and service ranges; page 7, Table V “Set supplying input ranges not reported.”
- **Premise:** In replicated block storage, the replica-placement set, primary/acting set, and devices that actually return bytes during a particular invocation are different relations and require range and time scope.
- **Reproducible counterexample:** A Ceph object has replicas on OSDs 1, 2, and 3; the gateway read is served by OSD 1, while a repeated read is satisfied by gateway page cache. Depending on whether “supplying” means configured replicas, acting set, network contributors, or ultimate durable holders, the required set is `{1,2,3}`, `{1}`, or empty. All are compatible with the PDF’s wording.
- **Failure chain:** supplier semantics unspecified -> valid records produce different sets -> completeness/falsifier outcome changes -> core storage result is not deterministic. Define typed relations for placement, acting service, observed I/O, cache provenance, range, and invocation interval.

### R6-C — Co-reference has no keys, provenance edges, or temporal constraints (Major Revision)

- **Exact PDF locator:** page 2, exact co-referenced-record falsifier; page 5, Section IV-C’s four followed elements; page 6, Section VI-A; page 7, Table V.
- **Premise:** Joining binding, state, invocation, host, and suppliers requires canonical identifiers and explicit equality/provenance rules.
- **Reproducible counterexample:** Two namespaces each contain a binding called `logs`; two invocations run on the same gateway on different days; one RBD image is recreated under the same name. A name-based join falsely merges them, while an implementation-specific UUID join may reject a valid lineage edge. The PDF specifies neither namespace, run ID, state version, timestamp relation, nor admissible provenance edge.
- **Failure chain:** identity rule absent -> records can be over- or under-joined -> exact falsifier becomes reviewer-dependent -> binary absence claim is not repeatable. Publish a typed schema with keys, versioning, cardinalities, and temporal predicates.

### R6-D — The completeness rule rejects semantically equivalent provenance (Major Revision)

- **Exact PDF locator:** page 1 abstract and page 4 Section IV-A requirement for ModelStorageBinding, dataset state, invocation, execution host, and supplier set; page 6 Section VI-A.
- **Premise:** Evidence completeness should be semantic, not tied to one predecessor’s CRD name, when another durable chain proves the same relation.
- **Reproducible counterexample:** An invocation record contains a content-addressed dataset digest, RBD image UUID, immutable snapshot ID, host ID, and per-range OSD trace, but never records a `ModelStorageBinding` object because the data arrived through a different controller. It fully proves state-to-invocation placement yet fails the printed required-element test.
- **Failure chain:** implementation-specific field required -> equivalent evidence classified incomplete -> false gap recorded -> generality beyond the two predecessors collapses. Define invariant semantics and accepted equivalent evidence patterns.

### R6-E — The storage absence is largely induced by the study construction (Major Revision)

- **Exact PDF locator:** page 2, statements that the papers are independent and supply “no shared dataset, binding, or invocation instance”; page 5, Section IV-C statement that no shared operational instance is reported; page 8, first conclusion sentence.
- **Premise:** Requiring an exact shared operational record across two systems already declared never to have an integrated instance makes the negative result nearly entailed; a useful method needs a positive control or nontrivial test case.
- **Reproducible counterexample:** Select any two independent papers, one defining a logical dataset binding and another benchmarking an unrelated gateway, then require a shared binding/invocation UUID. Absence follows from study selection without searching. The PDF supplies no integrated positive case demonstrating that its method recognizes a complete relation.
- **Failure chain:** independent systems selected -> shared record structurally unlikely/undefined -> negative answer predetermined -> evidentiary search adds little discriminating information -> contribution/significance are overstated. Add a known connected instance and a near-miss control, or recast the result explicitly as an integration requirement analysis.

### R6-F — The claimed identity trace cannot be independently obtained (Major Revision)

- **Exact PDF locator:** page 1 abstract’s supplement sentence; page 2 named supplement paragraph; page 4 Section IV-A’s 18-file inventory and SHA-256 claim.
- **Premise:** An identity-tracing result depends on the exact artifact manifest and locators being persistently resolvable from the PDF.
- **Reproducible counterexample:** Starting with only the PDF, attempt to retrieve a CRD, follow a producer/consumer field, or verify one claimed file digest. The supplement has a title but no embedded manifest, hash of its own, URL, DOI, repository ID, or archive accession.
- **Failure chain:** evidence package unresolved -> identity path cannot be replayed -> absence judgments cannot be verified -> architectural conclusions lack inspectable provenance. Include decisive traces and a persistent, hashed artifact citation.

### R6-G — Identity tracing has no recall or adjudication control (Major Revision)

- **Exact PDF locator:** page 4, Section IV-A’s full-text/visual search, term list, two-pass procedure, and public-interface identity tracing.
- **Premise:** Tracing across heterogeneous CRDs, code, figures, and prose needs exact traversal rules plus validation against known links and independent coding.
- **Reproducible counterexample:** Encode a relation through Kubernetes owner references, a content digest, and a Ceph image UUID without using the paper’s listed natural-language terms. The PDF does not say how aliases, indirect edges, generated identifiers, figure OCR, or transitive paths are handled and reports no seeded link or second reviewer.
- **Failure chain:** traversal grammar/recall unknown -> valid cross-layer edge can be missed -> record labeled incomplete -> binary storage finding can flip. Publish executable traversal rules, positive controls, and disagreement resolution.

### R6-H — Figure and table flatten incompatible entity levels (Minor Revision)

- **Exact PDF locator:** page 3, Figure 1 Ceph RBD box (“four storage nodes; three replicas; three monitors”); page 7, Table V rows “Ceph RBD declaration” and “Storage-supplier record.”
- **Premise:** Nodes, replicas, monitors, OSD daemons, devices, logical RBD images, and actual suppliers are different typed entities and should not be combined in one unlabeled set/box.
- **Reproducible counterexample:** Attempt to draw a relational schema from the figure/table. “Three replicas” has no object identity, monitors do not serve data, one node may host several OSDs/devices, and an RBD image spans placement groups. No cardinality edges tell which entity Table V expects.
- **Failure chain:** entity levels flattened -> “set” type ambiguous -> evidence records cannot be serialized consistently -> readers may treat topology counts as supplier identity. Use a layered, typed diagram and explicit schema.

### R6-I — Related systems are compared at non-equivalent layers (Major Revision)

- **Exact PDF locator:** pages 3–4, Section III; page 5, Table II rows spanning in-memory records, device drivers, Ceph OSDs, tuple holders, DPU mappings, and network state.
- **Premise:** A comparative evidence table must normalize what object is placed, what executes, and whether a record denotes configuration, potential placement, or observed service.
- **Reproducible counterexample:** Compare Skyhook’s file-to-OSD resolution with a device performance counter and with a versioned tuple-holder map. One is logical placement, one is observed traffic/performance, and one is state versioning; the table’s shared columns make them appear interchangeable evidence for the proposed supplier relation.
- **Failure chain:** abstraction levels not normalized -> apparent precedents are not commensurate -> boundary/novelty inference is unstable -> related-work support weakens. Add typed comparison criteria and mark unavailable/non-equivalent dimensions.

### R6-J — Architectural configuration contains an unresolved capacity contradiction (Major Revision)

- **Exact PDF locator:** page 6, Table III Storage row.
- **Premise:** Physical-topology reconstruction requires inventory totals to reconcile before replication and usable-capacity semantics are applied.
- **Reproducible counterexample:** Four nodes with six 5.8-TB drives each yield 139.2 TB, not the table’s 154-TB cluster. Neither decimal/binary conversion nor three-way replication explains the larger printed total.
- **Failure chain:** physical inventory inconsistent -> cluster model has multiple interpretations -> per-device/node placement reconstruction is unreliable -> the architectural evidence table cannot serve as a stable baseline. State raw model capacity, formatted capacity, and usable replicated capacity separately.

### R6-K — Architectural traceability is obscured by repeated prose-level aliases (Minor Revision)

- **Exact PDF locator:** pages 1–2 uses of dataset/binding/endpoint; pages 3–7 alternation among storage node, replica, daemon, device, set, RBD, and Data Pond.
- **Premise:** Cross-layer analysis needs a compact glossary/schema that maps every alias to an entity type and relation.
- **Reproducible counterexample:** Follow the phrase “storage set” from the abstract to Table V. It variously gestures at nodes, replicas, daemons, and devices without a canonical identifier or level, forcing the reader to infer type from nearby prose.
- **Failure chain:** alias/type burden -> inconsistent mental joins -> evidence requirements are misread -> verification errors rise. Add a typed entity/relation glossary and reuse exact names throughout.
