# Nomenclature

This file governs every editable abbreviation, unit, symbol, and specialized
term in the practical data-operation-offloading revision. Meanings attributed
to Connectable Data Lake and Connected Data Lake follow the supplied 2026
papers. Visuals avoid abbreviations unless a concise caption defines them.

## Predecessor terms permitted throughout

| Term | Meaning and source scope |
|---|---|
| Connectable Data Lake / Connectable | Framework for provisioning and inter-regional synchronization of object storage and datasets. Connected describes it as the Ops-centric base layer that handles physical and logical orchestration of storage infrastructure. |
| Connected Data Lake / Connected | Dev-centric programmable layer that injects programmable compute capabilities into provisioned storage and executes user-defined logic within storage nodes. |
| Ops-centric base layer | Connected's description of the Connectable role. |
| infrastructure-provisioning layer | Connected's description of the Connectable role that provisions physical nodes, storage volumes, network endpoints, and datasets. |
| Dev-centric programmable layer | Connected's description of its storage-node execution role for data developers. |
| operate independently but form a complementary relationship | Connected's stated relation between Connectable and Connected. |
| physical and logical orchestration | Connected's description of the storage-infrastructure responsibility handled by the Connectable layer. |
| Data Pond | Independently deployed and managed object-storage unit in Connectable. |
| dataset provisioning | Allocation of virtual or logical storage space under capacity, bandwidth, and latency requirements. Connected explicitly includes Delta Lake and Apache Iceberg as examples with a metadata layer above the storage space. |
| storage provisioning | Allocation of corresponding physical storage space. |
| provisioned storage | Storage environment supplied by the Ops-centric layer to the Dev-centric layer. |
| physical storage space | Physical allocation held fixed across all three experimental paths. |
| compute-pulls-data | Connected's term for the conventional path in which an external compute framework pulls data across the network before applying a data operation. |
| data operation offloading | Connected's path in which a data operation executes within a storage node. |
| storage application | User-defined operation executed in a Wasm sandbox within a storage node. |
| filtering, aggregation, transformations | Examples of Dev-supplied data operations stated by Connected. |
| Result Return | Connected's final cross-layer step in which only the processed result is sent across the network to the client. |
| eDMA | Connected's source-paper name for an abstraction layer that presents a stable input/output instruction-set interface to Wasm modules while allowing flexible host input/output backends. The source does not provide a full-form expansion. |
| io_uring | Linux asynchronous input/output interface used by Connected beneath eDMA. The name has no full-form expansion. |
| Wasm | WebAssembly execution form used by Connected for portable storage applications. Expand as WebAssembly (Wasm) at first editable use. |
| Apache Iceberg with SQL support for advanced analysis | Connected's explicit example of a data-lake interface supplied through dataset provisioning. This statement is background, not a claim that Connected evaluated Iceberg. |

## Present-paper experimental terms

| Term | Meaning | Scope |
|---|---|---|
| practical lakehouse query | A fixed query derived from the filtering, projection, and scalar aggregation structure of TPC-H Query 6 over an Apache Iceberg table backed by Parquet. It is not characterized as a complete TPC-H benchmark. | Abstract after plain-language introduction; Introduction through Conclusion. |
| open-source lakehouse stack | Apache Iceberg table metadata, Parquet data files, and an official open-source analytical-engine integration used by the conventional condition. | Introduction, Related Work, Experimental Design, and environment table. |
| conventional condition | The compute-pulls-data path: DataFusion reads the provisioned Parquet data across the client–storage network and computes the query result outside the storage node after its normal projection and pruning. | Experimental Design onward. |
| serial eDMA schedule | The Dev-supplied filtering-and-aggregation operation executes within storage-node Wasm. Every asynchronous eDMA read completes before the next read is submitted. Result Return sends the equivalent final scalar to the client. | Experimental Design onward. |
| batch asynchronous eDMA schedule | The identical storage-node Wasm operation consumes the identical ordered storage-input range multiset while submitting up to eight asynchronous eDMA reads as a batch. The exact batch size is this paper's experimental control, not a predecessor claim. | Abstract after definition; Introduction onward. |
| core experiment | Six two-path cycles and twelve records comparing only serial and batch asynchronous eDMA schedules for the identical Wasm operation. These records alone test the completion-time counter-hypothesis and traffic guard. | Experimental Design, Table V, Network Acceleration, and Discussion. |
| practical validation | Six three-path cycles and eighteen records containing every ordering of compute-pulls-data, serial eDMA, and batch eDMA exactly once. These records alone supply the practical Iceberg/Parquet bandwidth traces and joint acceleration test. | Abstract after the stack definition; Experimental Design onward. |
| disjoint schedules | The core and practical experiments share no recorded query. Neither experiment may use the other experiment's records as evidence. | Experimental Design, Table V, and Discussion. |
| fixed storage control | The same provisioned dataset, physical storage space, Parquet files, metadata state, and storage-node placement are used by all three paths. | General after first definition. |
| result equivalence | All three paths produce the same typed analytical result for the same table snapshot and query parameters. | Experimental Design and result table. |
| client-link bandwidth | Bidirectional byte-counter increase on the measured client interface, multiplied by eight and divided by the actual sample duration and by \(10^9\), in gigabits per second. Samples use nominal 100-millisecond intervals while retaining the actual duration of partial boundary bins. Each record admits only its exact registered S3 and, for storage-side execution, Result Return endpoint flows. | Experimental Design, Figure 1, Network Acceleration, Discussion. |
| transferred network traffic | Total traffic observed on the controlled client–storage path during the end-to-end query interval. | Experimental Design, Figure 1, Table V, Network Acceleration. |
| end-to-end elapsed time | Time between the start-boundary tuple recorded immediately before Iceberg metadata access and planning and the end-boundary tuple recorded immediately after the complete equivalent analytical result arrives. | Experimental Design, Figure 1, Table V, Network Acceleration. |
| network acceleration | Joint reduction in transferred network traffic and end-to-end elapsed time by the batch-eDMA storage-node path relative to the conventional condition, admitted only after the full five-part pre-registered decision rule passes. | Title is protected and does not use this term; Section V, Discussion, and Conclusion. |
| complete traffic reduction | Compute-pulls-data traffic minus batch-eDMA storage-node traffic, divided by compute-pulls-data traffic. | Experimental Design and results. |
| complete elapsed-time reduction | Compute-pulls-data elapsed time minus batch-eDMA storage-node elapsed time, divided by compute-pulls-data elapsed time. | Experimental Design and results. |
| serial offloading traffic reduction | Compute-pulls-data traffic minus serial-eDMA storage-node traffic, divided by compute-pulls-data traffic. This descriptive contrast is not attributed to Result Return alone. | Experimental Design and results. |
| batch-scheduling completion-time reduction | Core serial-eDMA elapsed time minus core batch-eDMA elapsed time, divided by core serial-eDMA elapsed time. Practical serial/batch records cannot supply this core result. | Experimental Design and results. |
| bandwidth timeline | Client-link bandwidth from the eighteen practical-validation records on fixed boundary-relative 100-millisecond bins. Core records are excluded. Actual counter-sample interval rates are mapped by overlap-duration weighting; zero rate fills the interval after completion before the path mean is computed. Exact traffic comes from experiment-boundary counter differences. | Figure 1 and Network Acceleration. |

## Open-source stack and benchmark names

| Form | Role | Permitted scope |
|---|---|---|
| Apache Iceberg | Open table format used to identify the table snapshot and data files. | Background after citation; Related Work and Experimental Design. |
| Parquet | Standard columnar file format backing the evaluated table. Do not expand. | Abstract after context; Introduction onward. |
| Apache DataFusion | Recognizable open-source Rust analytical query engine used as the conventional reference client through its official Iceberg integration. Do not characterize it as the most widely deployed lakehouse engine. Define its projection and Parquet pruning role at first use. | Related Work and Experimental Design onward. |
| TPC-H Query 6 | Scan-oriented selection and aggregation query whose fixed structure is used by the experiment. Define its selected columns, predicates, aggregate, scale factor, and parameter values in Experimental Design. Do not characterize the single-query experiment as a complete TPC-H benchmark. | Experimental Design and result table. |
| S3 | Standard object-storage interface term. Do not expand in the manuscript. | Background, Related Work, and Experimental Design when the admitted stack uses it. |
| SQL | Standard query-language term. Do not expand in the manuscript. | Background onward. |
| HTTP | Standard application-transport term. Do not expand in the manuscript. | Experimental Design and environment table. |
| TCP | Standard transport term. Do not expand in the manuscript. | Experimental Design and environment table. |
| TLS | Standard transport-security term. Do not expand in the manuscript. | Experimental Design and environment table. |

## Statistical terms and symbols

The final pre-registration must define the analysis unit, repetition count,
summary estimator, uncertainty interval, hypothesis test, multiplicity rule
when applicable, and the joint improvement decision before measurement. These
terms are restricted to Experimental Design and Table V. No significance test,
probability value, corrected threshold, effect-size statistic, or robustness
test may appear in the abstract.

## Units

| Unit | Meaning and scope |
|---|---|
| Gbit/s | Gigabits per second for client-link bandwidth. Define in Figure 1's caption. |
| GiB | Gibibytes for dataset scale or transferred traffic in Experimental Design and Table V. |
| ms | Milliseconds for the fixed 100-millisecond bandwidth sampling interval. |
| s | Seconds for end-to-end elapsed time. |

## Environment-only names

Processor models, memory capacity, network-interface model, link rate, operating
system, kernel, Kubernetes, Rook, Ceph, admitted Iceberg, Parquet, and DataFusion versions,
congestion-control names, maximum transmission unit, and disclosed licenses are
restricted to Table III unless a cited-system or experimental role requires
the corresponding general name elsewhere. Network-driver names, driver
versions, and firmware identifiers are prohibited in the manuscript.

## Fixed author and funding text

AI, IITP, ITRC, MSIT, MOTIR, GIST, ICT, R&D, No., and every grant identifier
occur in the immutable author and funding block required by guideline item 39.
That block is exempt from editable first-use rules because it cannot be changed.

## Bibliography-only forms

Venue abbreviations, organization abbreviations, system names, and terminology
that occur only inside rendered bibliography titles are not paper terms. They
may remain in the bibliography without becoming editable manuscript coins.

## Prohibited terms and claims

The manuscript must not contain findings from any discarded core, transition,
bandwidth, or native-S3 campaign. It must not present native-Rust versus Wasm
S3 execution, object-size convergence, client/server log filtering,
remote/local access, an additional-hop comparison, byte digests, frames,
endpoint states, or transition records as the active experiment. It must not
claim that Connectable itself executes during measurement or that a storage
allocation change produced the measured improvement. It must not call Apache
Iceberg, Parquet, Apache Spark, or TPC-H an evaluated component until the exact
stack is admitted and run. It must not claim traffic or elapsed-time
improvement until complete measurements satisfy the predeclared joint decision.
It must not claim a new architecture, storage mechanism, offloading mechanism,
or first-of-kind result without direct primary-source support. It must not
expose source files, functions, crates, commands, hashes, credentials,
kubeconfig paths, PVC procedures, build repairs, deployment steps, logs, or
other implementation details.
