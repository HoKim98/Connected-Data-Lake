# Nomenclature

This file records every editable abbreviation, unit, coined phrase, and
specialized system name used by the paper. A term may appear in its stated
scope only after the manuscript gives a self-contained first definition.
Short forms may follow that definition. A table or figure defines every
abbreviation that it uses in its own caption. Meanings assigned to Connectable
Data Lake, Connected Data Lake, and eDMA come from the supplied predecessor
papers rather than from the present paper.

## Source-attributed predecessor terminology

| Term | Meaning and source attribution | Permitted scope |
|---|---|---|
| Connectable Data Lake / Connectable | The Connectable paper's framework for provisioning and inter-regional synchronization of object storage and datasets. The Connected paper later positions Connectable as the Ops-centric base and infrastructure-provisioning layer. | Title; Abstract onward after the full name and role are stated. |
| Connected Data Lake / Connected | The Connected paper's Dev-centric programmable layer, which injects programmable compute capabilities into provisioned storage and executes user-defined logic within storage nodes. | Title; Abstract onward after the full name and role are stated. |
| operators (Ops) | Connected's name for the role that manages storage infrastructure for stability. | Abstract onward after “operators (Ops)” is defined. |
| data developers (Dev) | Connected's name for the role that supplies data-processing logic. | Abstract onward after “data developers (Dev)” is defined. |
| Ops-centric base layer / infrastructure-provisioning layer | Connected's terms for the Connectable role that provisions physical nodes, storage volumes, network endpoints, and datasets. | Abstract onward with attribution to Connected. |
| Dev-centric programmable layer | Connected's term for its storage-node execution role for data developers. | Abstract onward with attribution to Connected. |
| dual-layer model | Connected's separation of Ops-side infrastructure management from Dev-side processing logic. | Abstract onward after both roles are defined. |
| operate independently but form a complementary relationship | Connected's stated relationship between Connectable and Connected. | Abstract, Introduction, Background, and Conclusion with attribution to Connected. |
| physical and logical orchestration | Connected's description of the storage-infrastructure responsibility handled by Connectable. | Introduction onward with attribution to Connected. |
| Data Pond | Connectable's independently deployed and managed object-storage unit. | Introduction, Background, Predecessor Boundary, and Storage Provisioning after definition. |
| dataset provisioning | Connected's allocation of virtual or logical storage space under capacity, bandwidth, and latency requirements. Connected names Delta Lake and Apache Iceberg as examples that add a metadata layer above that space. | Introduction onward after definition. |
| storage provisioning | Connected's allocation of the corresponding physical storage space. | Background onward after definition. |
| provisioned storage | Storage environment supplied by the Ops-centric layer to the Dev-centric layer in Connected's model. | Abstract onward after the dual-layer roles are defined. |
| physical storage space | Connected's term for the physical allocation. The present experiment holds this allocation fixed across all three paths. | Abstract onward after the fixed-control role is stated. |
| compute-pulls-data | Connected's term for a conventional path in which an external compute framework pulls data across the network before applying a data operation. | Introduction onward after definition. |
| data operation offloading | Connected's path in which a data operation executes within a storage node. | Abstract onward after definition. |
| storage application | Connected's user-defined operation executed as WebAssembly within a storage node. | Abstract onward after definition. |
| filtering, aggregation, and transformation | Connected's examples of Dev-supplied data operations. | Background and later source comparisons. |
| five-stage cross-layer handoff | Connected's sequence of Storage Provisioning, Overlay Configuration, Logic Deployment, application programming interface Binding and Execution, and Result Return. | Background only with attribution to Connected. |
| Overlay Configuration | Connected's second cross-layer handoff stage, in which Ops binds datasets to provisioned storage and applies infrastructure policies. | Background only as part of the source-attributed five-stage sequence. |
| Logic Deployment | Connected's third cross-layer handoff stage, in which Dev supplies the data operation as a WebAssembly module. | Background only as part of the source-attributed five-stage sequence. |
| application programming interface (API) Binding and Execution | Connected's fourth cross-layer handoff stage, in which Dev binds the WebAssembly operation to the provisioned dataset endpoint and the storage node executes it. | Background only after “application programming interface (API)” is defined. |
| Result Return | Connected's final cross-layer step in which only the processed result is sent across the network to the client. | Abstract onward after the returned result is stated. |
| eDMA | Connected's source-paper name for an abstraction layer that presents a stable input/output instruction-set interface to WebAssembly modules while allowing flexible host input/output backends. The Connected paper uses eDMA as an unexpanded name. | Abstract onward after this source-attributed definition; every visual that uses eDMA defines it in its caption. |
| WebAssembly (Wasm) | Connected's portable execution form for storage applications. | Abstract onward after “WebAssembly (Wasm)” is defined. |
| input/output-bound and computing-bound tasks | Connected's performance dichotomy for WebAssembly tasks and its motivation for selecting an input/output strategy. | Introduction onward with attribution to Connected. |
| Apache Iceberg with SQL support for advanced analysis | Connected's example of a data-lake interface supplied through dataset provisioning. | Background and Predecessor Boundary with attribution to Connected. |

## Present-paper stack and workload

| Term | Self-contained meaning | Permitted scope |
|---|---|---|
| Apache Iceberg / Iceberg | Open table format whose metadata identifies the table snapshot and candidate data files. | Abstract onward after the full name and role are stated; “Iceberg” is the subsequent short form. |
| Parquet | Standard columnar file format backing the evaluated Iceberg table. The name is not expanded. | Abstract onward after its columnar-storage role is stated. |
| Apache DataFusion / DataFusion | Open-source analytical query engine used for the compute-pulls-data reference. Its evaluated role includes Iceberg planning, column projection, and applicable Parquet pruning before client-side execution. | Abstract onward after the full name and reference role are stated; “DataFusion” is the subsequent short form. |
| TPC-H Query 6 / Query 6 | The selection-and-aggregation query whose fixed structure is instantiated over the TPC-H line-item table. The evaluation scope is this query, with its projected columns, predicates, aggregate, scale factor, and parameter values stated explicitly. | Abstract onward after the query structure is described; “Query 6” is the subsequent short form. |
| TPC-H line-item table | Plain-language name for the benchmark table used by Query 6. | Abstract onward. |
| LINEITEM | TPC-H's uppercase table identifier for the line-item table. | Experimental Design and environment table only, after the plain-language name has appeared. |
| practical lakehouse query | The fixed filtering, projection, and scalar-aggregation operation derived from TPC-H Query 6 over an Iceberg table backed by Parquet. | Abstract onward after the stack and operation are described. |
| open-source lakehouse stack | Apache Iceberg table metadata, Parquet data files, and Apache DataFusion in the compute-pulls-data reference. | Abstract onward after all three components and their roles are stated. |
| S3 | Standard object-storage interface term. It is not expanded in the manuscript. | Abstract onward when describing the predecessor evidence or the evaluated data path. |
| SQL | Standard query-language term. It is not expanded in the manuscript. | Background and Related Work. |
| HTTP | Standard application-transport term. It is not expanded in the manuscript. | Experimental Design and environment table. |
| TCP | Standard transport term. It is not expanded in the manuscript. | Experimental Design and environment table. |
| TLS | Standard transport-security term. It is not expanded in the manuscript. | Experimental Design and environment table. |

## Present-paper performance vocabulary

| Term | Self-contained meaning | Permitted scope |
|---|---|---|
| DataFusion compute-pulls-data reference | Reference path in which DataFusion reads the provisioned Iceberg/Parquet data across the client--storage network and computes the final filter and aggregate at the client after its normal planning, projection, and pruning. | Abstract onward after DataFusion and compute-pulls-data are defined. |
| serial eDMA schedule | Storage-node WebAssembly path in which each asynchronous eDMA read completes before the next read is submitted and Result Return sends the final scalar. | Abstract onward after eDMA and Result Return are defined. |
| batch asynchronous eDMA schedule | Storage-node WebAssembly path that submits up to eight asynchronous eDMA reads as a batch over the same ordered storage inputs and returns the same scalar. The present paper defines eight as the experimental batch size. | Abstract onward after eDMA and the scheduling contrast are defined. |
| network-performance experiment | Eighteen records covering every ordering of the DataFusion, serial-eDMA, and batch-eDMA paths; it supplies the bandwidth traces and the DataFusion-to-batch comparison. | Experimental Design onward. |
| input/output scheduling experiment | Twelve records comparing only serial and batch eDMA for the same WebAssembly operation and storage inputs; it supplies the scheduling comparison. | Experimental Design onward. |
| separate scheduling and network-performance experiments | The two experiments share no recorded query. | Abstract onward after both purposes are stated. |
| fixed storage control | The same provisioned dataset, physical storage space, Parquet files, metadata state, and storage-node placement for all three paths. | Abstract onward after those controlled quantities are stated. |
| scalar equivalence | All three paths produce the same typed analytical scalar for the same table snapshot and query parameters. | Abstract onward after the scalar result is described. |
| client link | Measured network path between the analytical client and the storage application node. | Abstract onward after both endpoints are identified. |
| client-link bandwidth | Bidirectional traffic rate on the client link. Experimental Design gives the exact counter-based calculation and sampling interval. | Abstract onward after this plain-language definition; “bandwidth” may be used subsequently when the client link is unambiguous. |
| transferred network traffic | Total bidirectional data observed on the client link during the end-to-end query interval. | Abstract onward after definition; “traffic” may be used subsequently when this quantity is unambiguous. |
| end-to-end elapsed time | Time from the beginning of Iceberg metadata access and query planning until the complete equivalent scalar arrives. Experimental Design states the exact interval boundaries. | Abstract onward after definition; “elapsed time” may be used subsequently. |
| network acceleration | Joint reduction in transferred network traffic and end-to-end elapsed time for batch-eDMA storage-node execution relative to the DataFusion compute-pulls-data reference. | Introduction onward after both measured quantities and the comparison are defined. |
| complete traffic reduction | DataFusion-reference traffic minus batch-eDMA traffic, divided by DataFusion-reference traffic. | Experimental Design and Network Acceleration. |
| complete elapsed-time reduction | DataFusion-reference elapsed time minus batch-eDMA elapsed time, divided by DataFusion-reference elapsed time. | Experimental Design and Network Acceleration. |
| serial-offloading traffic reduction | DataFusion-reference traffic minus serial-eDMA traffic, divided by DataFusion-reference traffic. | Experimental Design and Network Acceleration. |
| batch-scheduling elapsed-time reduction | Serial-eDMA elapsed time minus batch-eDMA elapsed time within the input/output scheduling experiment, divided by serial-eDMA elapsed time. | Experimental Design and Network Acceleration. |
| bandwidth timeline | Client-link bandwidth from the network-performance experiment on fixed boundary-relative 100-millisecond bins. Experimental Design states the binning and averaging method. | Bandwidth figure and Network Acceleration. |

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
| Fusion | Analytics object store that co-designs erasure coding and file placement for Parquet pushdown. | Related Work only. |
| Universal Predicate Pushdown | Cited approach that maps predicates to smart storage. | Related Work only. |
| FlexPushdownDB | Cited system that combines caching and query pushdown. | Related Work only. |
| Skyhook | Arrow-native storage system that embeds data-access libraries in Ceph. | Related Work only. |
| Apache Arrow / Arrow | Columnar data representation used by Skyhook's cited storage libraries. | Related Work only; use the full name at first use. |
| Shredder | Cited storage-function system spanning a serverless execution boundary. | Related Work only. |
| XRP | Source-defined proper name for a cited in-kernel storage-function system. | Related Work only. |
| BPF-oF | Source-defined proper name for a cited storage-function system that pushes operations across a network boundary. | Related Work only. |
| OffloadFS | Cited system for computation offloading to disaggregated storage. | Related Work only. |
| WAF | Source-defined proper name for a WebAssembly execution environment for database user-defined functions. | Related Work only. |
| WIO | Source-defined proper name for uploadable actors in computational storage. | Related Work only. |
| ePipe | Cited system that decomposes WebAssembly streaming input/output. | Related Work only. |
| Wasm-IO | Cited interface for low-level device interaction from WebAssembly. | Related Work only. |
| RackBlox | Cited rack-scale network--storage co-design. | Related Work only. |
| NVM Express over Fabrics (NVMe-oF) | Cited disaggregated-storage transport whose traffic-control behavior is studied. | Related Work only; define the full form at first use. |
| DoCeph | Cited system that offloads Ceph storage messaging. | Related Work only. |
| StreamBus | Cited system that gives the network a storage-like semantic role. | Related Work only. |
| AnyBlob | Cited object-retrieval system for analytical workloads. | Related Work only. |
| Alluxio | Cited data-caching system for analytical workloads. | Related Work only. |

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
| joint network-performance criterion | Requirement that batch-eDMA storage-node execution reduce both transferred traffic and end-to-end elapsed time relative to the DataFusion reference under the stated probability thresholds. |
| scheduling criterion | Requirement that batch eDMA reduce elapsed time relative to serial eDMA within the separate input/output scheduling experiment under the stated probability threshold. |

## Units and symbols

Full unit names are preferred in the abstract and running prose. Abbreviated
units are restricted to compact quantitative displays after their meanings are
given.

| Unit or symbol | Meaning and scope |
|---|---|
| Gbit/s | Gigabits per second for client-link bandwidth in the bandwidth figure or results table. |
| GiB | Gibibytes for dataset scale or transferred traffic in Experimental Design and the results table. |
| ms | Milliseconds for the bandwidth sampling interval in Experimental Design or a quantitative display. |
| s | Seconds for end-to-end elapsed time in a quantitative display. |
| % | Percent for reductions and confidence levels in Experimental Design or result-dependent sections. |

## Environment names

| Name | Meaning | Permitted scope |
|---|---|---|
| Ubuntu | Operating-system distribution used by the client and storage application node. | Environment table only. |
| Linux | Operating-system kernel used by the client and storage application node. | Environment table only. |
| Kubernetes | Orchestration system used by Connectable and by the provisioned experimental storage. | Background with predecessor citation; environment table for the evaluated version and license. |
| Rook | Storage orchestrator used for the provisioned experimental storage. | Environment table only. |
| Ceph | Storage system used beneath the provisioned volume and by cited Skyhook and DoCeph work. | Related Work and environment table. |
| Wasmtime | WebAssembly runtime used by the storage application node. | Environment table only. |
| VersityGW | S3-compatible storage interface used by the storage application node. | Environment table only. |
| ConnectX-6 | Network-interface model used by the storage application node. | Environment table only. |
| EPYC | Source-defined processor product name used for the storage application node. | Environment table only. |
| GNU General Public License / GNU Lesser General Public License | Official license names stated for Linux and Ceph. | Environment table only. |

Processor models, memory capacity, link rate, congestion-control name, maximum
transmission unit, versions, and disclosed licenses are restricted to the
environment table. Network-driver names, driver versions, and firmware
identifiers have no permitted manuscript scope.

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
