# Nomenclature

This file records every editable abbreviation, unit, coined phrase, and
specialized system name used by the paper. A term may appear in its stated
scope only after the manuscript gives a self-contained first definition.
Short forms may follow that definition. A table or figure defines every
nonstandard abbreviation that it uses in its own caption. The standard
protocol names and compact units registered below remain unexpanded in a
compact display. Meanings assigned to Connectable Data Lake, Connected Data
Lake, and eDMA come from the supplied predecessor papers rather than from the
present paper.

## Source-attributed predecessor terminology

| Term | Meaning and source attribution | Permitted scope |
|---|---|---|
| Connectable Data Lake / Connectable | The Connectable paper's framework for provisioning and inter-regional synchronization of object storage and datasets. The Connected paper later positions Connectable as the Ops-centric base and infrastructure-provisioning layer. | Abstract onward after the full name and role are stated. |
| Connected Data Lake / Connected | The Connected paper's Dev-centric programmable layer, which injects programmable compute capabilities into provisioned storage and executes user-defined logic within storage nodes. | Abstract onward after the full name and role are stated. |
| operators (Ops) | Connected's name for the role that manages storage infrastructure for stability. | Abstract onward after “operators (Ops)” is defined. |
| data developers (Dev) | Connected's name for the role that supplies data-processing logic. | Abstract onward after “data developers (Dev)” is defined. |
| Ops-centric base layer / infrastructure-provisioning layer | Connected's terms for the Connectable role that provisions physical nodes, storage volumes, network endpoints, and datasets. | Abstract onward with attribution to Connected. |
| Dev-centric programmable layer | Connected's term for its storage-node execution role for data developers. | Abstract onward with attribution to Connected. |
| dual-layer model | Connected's separation of Ops-side infrastructure management from Dev-side processing logic. | Abstract onward after both roles are defined. |
| operate independently but form a complementary relationship | Connected's stated relationship between Connectable and Connected. | Abstract, Introduction, Background, and Conclusion with attribution to Connected. |
| physical and logical orchestration | Connected's description of the storage-infrastructure responsibility handled by Connectable. | Introduction onward with attribution to Connected. |
| Data Pond | Connectable's independently deployed and managed object-storage unit. | Introduction and Background after definition; Related Work taxonomy after the Introduction definition. |
| dataset provisioning | Connected's allocation of virtual or logical storage space under capacity, bandwidth, and latency requirements. Connected names Delta Lake and Apache Iceberg as examples that add a metadata layer above that space. | Introduction onward after definition. |
| storage provisioning | Connected's allocation of the corresponding physical storage space. | Background onward after definition. |
| provisioned storage | Storage environment supplied by the Ops-centric layer to the Dev-centric layer in Connected's model. | Abstract onward after the dual-layer roles are defined. |
| physical storage space | Connected's term for the physical allocation. The present experiment holds this allocation fixed across both paths. | Abstract onward after Ops is described as provisioning that physical allocation. |
| compute-pulls-data | Connected's term for a conventional path in which an external compute framework pulls data across the network before applying a data operation. | Abstract onward after the plain-language opening states that the remaining scan bytes travel from storage to a separate compute client. |
| data operation offloading | Connected's path in which a data operation executes within a storage node. | Abstract onward after definition. |
| storage node | Connected's execution location within provisioned storage for a Dev-supplied storage application. This is the sole manuscript name for that endpoint. | Abstract onward after the Connected role is stated. |
| storage application | Connected's user-defined operation executed as WebAssembly within a storage node. | Abstract onward after definition. |
| filtering, aggregation, and transformation | Connected's examples of Dev-supplied data operations. | Background and later source comparisons. |
| five-stage cross-layer handoff | Connected's sequence of Storage Provisioning, Overlay Configuration, Logic Deployment, API Binding and Execution, and Result Return. | Background only with attribution to Connected. |
| Storage Provisioning | Connected's first cross-layer handoff stage, in which Ops provisions physical storage nodes organized as Data Ponds and allocates datasets on them. | Background only as part of the source-attributed five-stage sequence. |
| Overlay Configuration | Connected's second cross-layer handoff stage, in which Ops binds datasets to provisioned storage and applies infrastructure policies. | Background only as part of the source-attributed five-stage sequence. |
| Logic Deployment | Connected's third cross-layer handoff stage, in which Dev supplies the data operation as a WebAssembly module. | Background only as part of the source-attributed five-stage sequence. |
| API Binding and Execution | Connected's fourth cross-layer handoff stage, in which Dev binds the WebAssembly operation to the provisioned dataset endpoint and the storage node executes it. API is a standard form carrying no expansion, like S3, GET, HTTP, TCP, and TLS. | Background only as a source-defined stage name. |
| Result Return | Connected's final cross-layer step that sends the processed result across the network to the client. | Abstract onward after the returned result is stated. |
| eDMA | Connected's source-paper name for an abstracted input/output instruction-set interface that exposes common asynchronous read, write, send, and receive tasks to WebAssembly storage applications independently of the selected host implementation. The Connected paper uses eDMA as an unexpanded name. | Abstract onward after this source-attributed definition; every visual that uses eDMA defines it in its caption. |
| WebAssembly (Wasm) | Connected's portable execution form for storage applications. | Abstract onward after “WebAssembly (Wasm)” is defined. |
| tasks whose bottleneck is input/output or computing | Connected's distinction between WebAssembly tasks according to whether input/output or computing is their bottleneck; Connected calls for detailed follow-up experiments and runtime tuning. | Background or Related Work only with attribution to Connected. |
| Apache Iceberg with SQL support for advanced analysis | Connected's example of a data-lake interface supplied through dataset provisioning. | Background only with attribution to Connected. |

## Present-paper stack and workload

| Term | Self-contained meaning | Permitted scope |
|---|---|---|
| programmable data operation offloading | Title-level name for a Dev-supplied storage application that completes a data operation within provisioned storage and returns the processed result. | Title; Abstract onward after data operation offloading, the storage application, and Result Return are introduced. |
| Iceberg/Parquet data lake | Title-level name for the evaluated Apache Iceberg table backed by Parquet. | Title; Abstract onward after the table and backing format are stated. |
| Apache Iceberg / Iceberg | Open table format whose metadata identifies the table snapshot and candidate data files. | Abstract onward after the full name and role are stated; “Iceberg” is the subsequent short form. |
| Parquet | Standard columnar file format backing the evaluated Iceberg table. The name is not expanded. | Abstract onward after its columnar-storage role is stated. |
| Apache DataFusion / DataFusion | Open-source analytical query engine used for the compute-pulls-data reference. Its evaluated path plans the scan from Iceberg metadata, applies column projection and predicate-based Parquet pruning, and executes the final filter and aggregate at the client. | Abstract onward after the full name and reference role are stated; “DataFusion” is the subsequent short form. |
| Apache Arrow / Arrow | Columnar memory representation and library used by the cited Skyhook storage libraries. | Related Work after the full name is stated. |
| TPC-H Query 6 / Query 6 | The decision-support selection-and-aggregation query whose fixed structure is instantiated over the TPC-H line-item table. TPC-H is retained as the source-defined benchmark name rather than expanded. The evaluation scope is Query 6, with its projected columns, predicates, aggregate, scale factor, and parameter values stated explicitly. | “TPC-H decision-support Query 6” appears in the Abstract; “Query 6” is the subsequent short form; every visual using Query 6 defines it in the caption. |
| TPC-H line-item table / line-item Query 6 | Plain-language name for the benchmark table used by Query 6 and the compact taxonomy form for its evaluated paths. | Related Work taxonomy after TPC-H Query 6 is introduced in the Abstract; Experimental Design and environment table under the full table name. |
| practical lakehouse query | The fixed filtering, projection, and scalar-aggregation operation derived from TPC-H Query 6 over an Iceberg table backed by Parquet. | Abstract onward after the stack and operation are described. |
| open-source lakehouse stack | Apache Iceberg table metadata, Parquet data files, and Apache DataFusion in the compute-pulls-data reference. | Abstract onward after all three components and their roles are stated. |
| S3 | Standard object-storage interface term. It is not expanded in the manuscript. | Experimental Design and the evaluated data path. |
| SQL | Standard query-language term. It is not expanded in the manuscript. | Background and Related Work. |
| API | Standard interface term inside Connected's source-defined stage name. It is not expanded in the manuscript. | Background within the five-stage handoff names. |

## Present-paper performance vocabulary

| Term | Self-contained meaning | Permitted scope |
|---|---|---|
| DataFusion compute-pulls-data reference | Reference path that plans from Iceberg metadata, applies column projection and predicate-based Parquet pruning, reads the resulting Iceberg/Parquet scan across the client link, and computes the final filter and aggregate at the client. | Abstract onward after DataFusion and compute-pulls-data are defined. |
| WebAssembly data operation offloading / Wasm+eDMA path | Storage-node path in which the Dev-supplied Wasm application reads through eDMA, completes the Query 6 filter and aggregate beside the Parquet files, and sends the scalar through Result Return. | Abstract onward after Wasm, eDMA, and Result Return are defined. |
| network-performance experiment | Twelve records in six balanced paired cycles comparing DataFusion compute-pulls-data with Wasm+eDMA data operation offloading; it supplies both bandwidth traces and the paired traffic and elapsed-time comparison. | Abstract onward after both paths and responses are stated. |
| fixed storage control / fixed physical storage placement | The same provisioned dataset, physical storage space, Parquet files, metadata state, and storage-node placement for both paths. | Abstract onward after those controlled quantities are stated. |
| scalar equivalence / scalar equality | Both paths produce the same typed analytical scalar for the same table snapshot and query parameters. | Abstract onward after the scalar result is described. |
| client link | Measured network path between the analytical client and the storage node. | Abstract onward after both endpoints are identified. |
| client-link bandwidth | Bidirectional traffic rate on the client link. Experimental Design gives the exact counter-based calculation and sampling interval. | Abstract onward after this plain-language definition; “bandwidth” may be used subsequently when the client link is unambiguous. |
| transferred network traffic | Total bidirectional data observed on the client link during the end-to-end query interval. | Abstract onward after definition; “traffic” may be used subsequently when this quantity is unambiguous. |
| end-to-end elapsed time | Time from the beginning of Iceberg metadata access and query planning until the complete equivalent scalar becomes available at the client. Experimental Design states the exact interval boundaries. | Abstract onward after definition; “elapsed time” may be used subsequently. |
| network acceleration | Joint reduction in transferred network traffic and end-to-end elapsed time for Wasm+eDMA data operation offloading relative to DataFusion compute-pulls-data. | Title; Introduction onward after both measured quantities and the comparison are defined. |
| traffic reduction | DataFusion-reference traffic minus Wasm+eDMA traffic, divided by DataFusion-reference traffic. | Experimental Design and Network Acceleration. |
| elapsed-time reduction | DataFusion-reference elapsed time minus Wasm+eDMA elapsed time, divided by DataFusion-reference elapsed time. | Experimental Design and Network Acceleration. |
| paired DataFusion-to-Wasm+eDMA contrast | Comparison that measures the complete traffic and end-to-end effect of data operation offloading within each balanced cycle. | Experimental Design onward after both path labels are established. |
| bandwidth timeline | Client-link bandwidth from the network-performance experiment on fixed boundary-relative 100-millisecond bins. Rates are assigned by overlap-duration weighting, records are zero-padded after completion, and the six records for each path form an arithmetic-mean trace. | Bandwidth figure and Network Acceleration. |

## Related-work system names

The following names denote cited systems rather than contributions or
components of the present experiment. Except where a broader scope is stated,
they are restricted to Related Work and are defined by their cited role at
first use.

| Name | Cited role | Permitted scope |
|---|---|---|
| Delta Lake | Lakehouse format and Connected dataset-provisioning example. | Background and Related Work. |
| Apache Hudi / Hudi | Lakehouse format discussed alongside Delta Lake and Apache Iceberg. | Related Work only; use the full name at first use. |
| Spark SQL | Open analytical engine representing extensible optimization and columnar execution. | Related Work only. |
| F3 | Source-defined name for an open-source analytical data-file format. | Related Work only. |
| mdx II | Source-defined cloud-platform name in a cross-disciplinary data-science performance study. | Related Work only. |
| AIDE | Source-defined name for a computational-storage architecture for hybrid transactional and analytical database systems. | Related Work only. |
| HANA native query engine / HANA native data-lake query engine | Cited database engine that combines open-table-format access, Parquet scanning, optimization, and caching. HANA is retained as the source-defined product name. | Related Work only; the prose introduces “HANA native query engine” before the taxonomy uses “HANA native data-lake query engine.” |
| Fusion | Analytics object store that co-designs erasure coding and file placement for Parquet pushdown. | Related Work only. |
| Universal Predicate Pushdown | Cited approach that maps predicates to smart storage. | Related Work only. |
| FlexPushdownDB | Cited system that combines caching and query pushdown. | Related Work only. |
| Skyhook | Arrow-native storage system that embeds data-access libraries in Ceph. | Related Work only. |
| Presto | Cited distributed query engine integrated with object-based computational storage. | Related Work only. |
| object-based computational storage / Presto with computational storage | Cited storage architecture and the taxonomy's self-contained label for its integration with Presto. “Presto--OCS” is registered as the source shorthand but has no permitted scope in the current manuscript. | Related Work only; the prose introduces the full architecture name before the taxonomy uses “Presto with computational storage.” |
| Substrait | Source-defined portable query-plan representation used by the cited Presto computational-storage connector. | Related Work taxonomy only. |
| Active Data Lakes / Active Data Lake server | Cited architecture that virtualizes file access while retaining engine-native projection and pruning; its server performs translation, indexing, and buffering. | Related Work only; use the plural paper/system name in prose and the singular server name only for taxonomy placement. |
| Shredder | Cited storage-function system spanning a serverless execution boundary. | Related Work only. |
| XRP | Source-defined proper name for a cited in-kernel storage-function system. | Related Work only. |
| BPF-oF | Source-defined proper name for a cited storage-function system that pushes operations across a network boundary. | Related Work only. |
| OffloadFS | Cited system for computation offloading to disaggregated storage. | Related Work only. |
| WAF | Source-defined proper name for a WebAssembly execution environment for database user-defined functions. | Related Work only. |
| WIO | Source-defined proper name for uploadable actors in computational storage. | Related Work only. |
| ePipe | Cited system that decomposes WebAssembly streaming input/output. | Related Work only. |
| Wasm-IO | Cited interface for low-level device interaction from WebAssembly. | Related Work only. |
| Roadrunner | Cited Wasm serverless data-delivery system that maps function memory into a sidecar data hose. | Related Work only. |
| Cloudburst | Cited stateful serverless-function system. | Related Work only. |
| WasABI | Source-defined name for hierarchical WebAssembly integration in serverless systems. | Related Work only. |
| RackBlox | Cited rack-scale network--storage co-design. | Related Work only. |
| NVM Express over Fabrics (NVMe-oF) | Cited disaggregated-storage transport whose traffic-control behavior is studied. | Related Work only; define the full form at first use. |
| DoCeph | Cited system that offloads Ceph storage messaging. | Related Work only. |
| StreamBus | Cited system that gives the network a storage-like semantic role. | Related Work only. |
| AnyBlob | Cited object-retrieval system for analytical workloads. | Related Work only. |
| Alluxio | Cited data-caching system for analytical workloads. | Related Work only. |
| POSIX | Standard source-defined host-access interface named in the cited storage-path comparison. | Related Work only. |
| Longhorn | Cited cloud-native software-defined storage engine. | Related Work only. |
| kSFS | Source-defined name for a cited in-kernel file-system architecture. | Related Work only. |
| ScaLiO | Source-defined name for a cited key-value-store target on a data-processing unit. | Related Work only. |

## Related-work taxonomy vocabulary

The manuscript states differences from cited systems only through the taxonomy
in Related Work. These axis names and the compact system labels above therefore
have no permitted scope outside that section and its taxonomy table.

| Taxonomy term | Meaning | Permitted scope |
|---|---|---|
| data-lake access path / data-lake access axis | How a query reaches table metadata and data files. | Related Work taxonomy only. |
| computation placement / computation axis | Where the selected data operation completes. | Related Work taxonomy only. |
| programmability and storage control / programmability axis | Which layer supplies executable logic and which layer controls storage provisioning or access. | Related Work taxonomy only. |
| network response / network-response axis | Network traffic, latency, throughput, hop, or query-time quantity exposed by a cited system. | Related Work taxonomy only. |
| Network and Storage Taxonomy | Subsection name for the four-axis placement of cited systems, Connectable, Connected, and this paper. | Related Work subsection heading only. |
| Data-lake execution taxonomy | Caption name for that four-axis placement. | Related Work taxonomy-table caption and its immediately preceding prose only. |
| Iceberg-planned, Parquet-pruned line-item Query 6 paths | Compact taxonomy description of the two evaluated paths after Iceberg planning, predicate-based Parquet pruning, and TPC-H Query 6 are introduced. | Related Work taxonomy table only. |

## Statistical vocabulary

Statistical vocabulary is restricted to Experimental Design, the results
table, Network Acceleration, and result-dependent Discussion. It does not
appear in the abstract.

| Term | Meaning |
|---|---|
| record | One complete measured execution of one query path. |
| cycle | One complete set of paths paired by the experiment schedule. |
| arithmetic mean | Sum of the six record values for a path divided by six. |
| 95% Student confidence interval | Two-sided interval for a condition mean or paired mean difference across six observations. |
| exact paired sign-flip test | Test that enumerates all 64 sign assignments of six paired differences and includes ties. |
| one-sided probability | Tail probability used for the directional traffic or elapsed-time comparison. |
| joint network-performance criterion | Requirement that Wasm+eDMA storage-node execution reduce both transferred traffic and end-to-end elapsed time relative to the DataFusion reference under the stated probability thresholds. |

## Units and symbols

Full unit names are preferred in the abstract. Abbreviated units are permitted
in compact quantitative displays and result sentences after their meanings are
registered here. GiB, KiB, and s are standard unit symbols known to the
workshop readership; like S3, GET, HTTP, TCP, and TLS, they carry no caption
gloss anywhere in the paper.

| Unit or symbol | Meaning and scope |
|---|---|
| Gbit/s | Gigabits per second for client-link bandwidth in the bandwidth figure or results table. |
| GiB | Gibibytes for compact transferred-traffic results in Network Acceleration and its visuals. Standard symbol; no caption definition. |
| KiB | Kibibytes for compact transferred-traffic results in Network Acceleration and its visuals. Standard symbol; no caption definition. |
| ms | Milliseconds for the bandwidth sampling interval in Experimental Design or a quantitative display. |
| s | Seconds for end-to-end elapsed time in Network Acceleration result prose and quantitative displays. Standard symbol; no caption definition. |
| % | Percent for reductions and confidence levels in Experimental Design or result-dependent sections. |
| $p$ | Query-path index with values $\mathrm{pull}$ and $\mathrm{offload}$ in the Network Path Model. |
| $i$ | Record index from one through six within a query path in the Network Path Model. |
| $t$ | Record-relative query time in the Network Path Model, measured from the registered record start. |
| $b_{p,i}(t)$ | Client-link bandwidth for path $p$, record $i$, at record-relative time $t$. |
| $T_{p,i}$ | Bidirectional transferred traffic for path $p$ and record $i$. |
| $E_{p,i}$ | End-to-end elapsed time for path $p$ and record $i$. |
| $\bar b_p(t)$, $\bar T_p$, $\bar E_p$ | Six-record arithmetic means of client-link bandwidth, transferred traffic, and end-to-end elapsed time for path $p$. |

## Cited infrastructure names

| Name | Meaning | Permitted scope |
|---|---|---|
| Kubernetes | Orchestration system named by Connectable. | Background with predecessor citation; environment table with version. |
| Ceph | Storage system named by the cited Skyhook and DoCeph work. | Related Work; environment table with version. |

Driver and firmware identifiers have no permitted manuscript scope. Processor
models, memory capacities, operating-system and kernel versions, open-source
package versions, licenses, and transport parameters appear in the
experimental-environment table as guideline-25 environment facts. “Storage
node” is used consistently for the evaluated execution endpoint.

| Environment name or symbol | Meaning and scope |
|---|---|
| Intel Xeon Bronze 3204 / AMD EPYC 7742 | Processor product names of the client and storage hosts. Environment table only. |
| GHz / TiB / LTS | Standard frequency, binary-capacity, and long-term-support forms. No gloss anywhere; environment table only. |
| MTU / IPv4 / BBR | Standard network forms for maximum transmission unit, Internet Protocol version 4, and the BBR congestion-control algorithm. Expert-known; no gloss; environment table only. |
| Apache-2.0 / LGPL | Standard open-source license identifiers. No gloss; environment table only. |
| DECIMAL(38,4) | Standard SQL exact-decimal type notation for the Query 6 scalar. Experimental Design and environment table. |
| wasmtime | WebAssembly runtime product name with version. Environment table only. |
| versitygw | Read-only S3 gateway product name with version. Environment table only. |
| CephFS / Rook | Storage-platform product names backing the provisioned volume. Environment table only (Ceph also remains registered for Related Work). |

## Visual self-containment register

| Visual | Caption-local definitions and registered compact forms |
|---|---|
| Dual-layer roles table | The caption defines Ops, Dev, and eDMA. |
| Data-lake execution taxonomy | The caption defines Ops, Dev, eDMA, TPC-H Query 6, and compute-pulls-data. The table uses the self-contained “Presto with computational storage” label and spells out WebAssembly where the full term is needed. |
| Experimental-environment table | The caption defines eDMA and Query 6. Rows carry guideline-25 environment facts; standard forms and product names carry no gloss. |
| Controlled-query-paths table | The caption defines eDMA, TPC-H Query 6, and compute-pulls-data; the table spells out WebAssembly. |
| Client-link-bandwidth figure | The caption defines Wasm and eDMA; both axis units are written as full unit names; standard unit symbols carry no gloss. |
| Network-performance table | The caption defines Wasm, eDMA, and compute-pulls-data. Bound result rows use only registered standard unit symbols and compact quantitative symbols. |
| SF100 | TPC-H scale factor 100, the dataset size used in the measurement | experiment-section only |

## Fixed author and funding text

AI, IITP, ITRC, MSIT, MOTIR, GIST, ICT, R&D, No., and every grant identifier
occur in the immutable author and funding block required by guideline item 39.
That block is exempt from editable first-use rules because it cannot be changed.

## Bibliography-only forms

Venue abbreviations, organization abbreviations, system names, and terminology
that occur only inside rendered bibliography titles are not editable manuscript
terms. They may remain in the bibliography without a manuscript definition.

## Vocabulary outside manuscript scope

Source files, functions, crates, commands, concrete application-programming
interface identifiers, hashes, credentials, deployment procedures, and log
formats are implementation vocabulary and have no permitted manuscript scope
under guideline item 50.
