# Related Work and Novelty Evidence — ePipe over CXL

Companion to `Research-Proposal_IEEE-TPDS.md`, which holds the formal model
(coordination domains, axioms Ext/Vis/Atm/Iso, alphabets, predicates
$P_1$–$P_7$, theorems). This file positions the lineages and fixes claim-safe
language.

## 1. Claim Boundary

The paper proposes **ePipe over CXL**: a stationary-stream architecture in
which a WebAssembly guest's bounded scalar request admits an exact two-vertex
graph whose source and sink execute in different coordination domains, while
every accepted payload interval keeps constant object coordinates in one
shared extent from producer seal to consumer release. The paper claims neither
scalar calls, RPC, shared memory, nor lock-free rings as new. Its research
objects are: (i) the transport-erased trace contract — a prefix-closed safety
language whose alphabet contains no domain, placement, or transport symbol —
with its seven sufficient, relatively irredundant predicates; (ii) the four
named substrate axioms under which the witness realizes the contract at every
domain assignment; (iii) the cross-domain stationarity and progress theorems;
and (iv) the measured two-domain witness with its structural falsifiers.
Compute Express Link 3.0 shared fabric-attached memory is cited only as the
fabric class whose published interface supplies Ext, Vis, and Atm at
specification level; no claim concerns any physical device's behavior.

## 2. Fabric-Memory and Distributed-Shared-Memory Lineages

Software distributed shared memory established location transparency across
machines: Ivy's coherent shared virtual memory (Li and Hudak, ACM TOCS 7(4),
1989) and TreadMarks' release-consistent user-level pages (Amza et al., IEEE
Computer 29(2), 1996). These systems make remote pages nameable and coherent;
they bind no request to an admitted graph, grant no affine authority, and
state no seal-to-release interval identity. RDMA data planes (FaRM,
Dragojević et al., NSDI 2014) established remote byte access without remote
CPU involvement, again without a guest-facing admission contract.

CXL memory research established the modern fabric interface this paper
consumes as an axiom class: memory pooling for clouds (Pond, Li et al.,
ASPLOS 2023), transparent tiered placement (TPP, Maruf et al., ASPLOS 2023),
direct-access disaggregation (DirectCXL, Gouk et al., USENIX ATC 2022),
device measurement (Sun et al., MICRO 2023), and partial-failure-resilient
shared-memory management over CXL (Zhang et al., SOSP 2023). The CXL
Consortium's Specification Revision 3.0 (2022) defines multi-host shared
fabric-attached memory with hardware coherence. Each of these establishes
pooling, tiering, access, or management of fabric memory; none states a
stream contract over the pool, a guest-resource exclusion result, or a
transport-erased conformance statement. The relationship is consumptive, not
competitive: the paper's axioms name what this lineage provides.

## 3. WebAssembly Lineages

WebAssembly's design (Haas et al., PLDI 2017) and typed component interfaces
establish payload-free scalar endpoints and typed resource transfer. Faasm
(Shillaker and Pietzuch, USENIX ATC 2020) exposes runtime-managed shared
state to stateful WebAssembly functions; serverless communication shims and
sidecar mappings establish efficient runtime-managed exchange. These decide
different boundaries: their state is guest-visible by design, whereas the
evaluated dedicated interface keeps graph and payload strictly host-side and
proves it by census. The paper does not claim the first payload-free
WebAssembly interface; WebAssembly input/output streams already name
transfers through typed resources and scalar lengths.

## 4. Concurrency and Systems Lineages

Lamport's single-producer/single-consumer publication (CACM 20(11), 1977),
linearizability (Herlihy and Wing, ACM TOPLAS 12(3), 1990), wait-free
synchronization (Herlihy, ACM TOPLAS 13(1), 1991), and hazard-pointer
point-of-use identity (Michael, IEEE TPDS 15(6), 2004) supply the progress
vocabulary and reclamation discipline; release/acquire semantics follow the
C++ memory-model formalization (Batty et al., POPL 2011). Fbufs (Druschel and
Peterson, SOSP 1993) and IO-Lite (Pai et al., OSDI 1999) established
immutable cross-domain buffers that avoid repeated copies; virtio (Russell,
SIGOPS OSR 42(5), 2008) and vhost-user established descriptor protocols over
guest-visible buffers; Capsicum (Watson et al., USENIX Security 2010)
established rights-limited delegation; Xen grant tables (Barham et al.,
SOSP 2003) established revocable page-level memory grants between isolated
domains, the closest host-mediated authority ancestor of the installed
grant. The paper composes these established
ideas under a new contract; the ideas themselves are prior art, and the
composition's novelty is the observationally closed request-to-release
binding across domains.

Gay and Vasconcelos, "Linear Type Theory for Asynchronous Session Types,"
*Journal of Functional Programming* 20(1), 2010, DOI 10.1017/S0956796809990268,
supply the affine-endpoint lineage. Abadi and Lamport, "The Existence of
Refinement Mappings," *Theoretical Computer Science* 82(2), 1991, DOI
10.1016/0304-3975(91)90224-P, supply the parameter-preserving trace-relation
lineage. Birrell and Nelson, "Implementing Remote Procedure Calls," *ACM
Transactions on Computer Systems* 2(1), 1984, DOI 10.1145/2080.357392,
establish client-authored requests with server-side execution; a sufficiently
specialized procedure could realize all seven predicates, so the contribution
is the contract characterization and witness, not mechanism exclusivity.

## 5. Predecessor Manuscript — Supplementary File S1

S1 is the unpublished 20-page manuscript **ePipe: Decomposing the WebAssembly
Streaming I/O Tax into Data-Path and Guest-Computation Costs** (Ho Kim and
JongWon Kim, version dated June 23, 2026), SHA-256
`078d2bc8cda0bf67d67672f1bdaaf3d64a9ba34ac4ccde4ddd7ed1e5b965bc96`, no
asserted venue or DOI. Exact locators:

| Predecessor fact | Locator in S1 |
|---|---|
| Data-path and guest-computation cost decomposition | p. 1, Abstract and Section I; p. 2, first contribution; p. 9, Section VI-A |
| Programmable ePipe graph | p. 9, Section V-D; p. 10, Fig. 3 and Algorithm 1 |
| Fixed evaluated pipeline without a request-authorship claim | p. 9, Section VI-C; pp. 9–10, Section VI-D |
| Host trust, pool authority, and descriptor namespace | p. 7, Fig. 2 and Section V-A; p. 8, continuation of Section V-A |
| Guest-resident payload path and alternative external host pool | p. 7, Fig. 2; p. 8, Section V-B |
| H3 in-flight device-page/guest-view stability | p. 4, Section III-C; p. 8, Section V-B; pp. 15–16, Section VII-F and Table 9 |

The delta is architectural, not incremental: S1 studies where streaming cost
falls on one host; this paper defines coordination domains, erases the
transport from the contract, proves stationarity and progress across domains,
and measures a placement axis S1 cannot express. H3 concerns an in-flight
device-written page and guest view on one host; the stationarity theorem
concerns producer-sealed object-relative bytes adopted and released in a
different domain.

## 6. Claim-Safe Language

Recommended novelty statement:

> Shared memory, RPC, and lock-free publication are established. The
> foundational contribution of ePipe over CXL is a transport-erased,
> observationally closed request-to-release contract with four named substrate
> axioms, under which one WebAssembly-originated request binds an exact
> cross-domain graph and every accepted interval keeps constant object
> coordinates from seal to release with lock-free coordination; the
> two-domain witness and its falsifiers realize and defend the contract.

Statements to avoid:

- "The first payload-free WebAssembly interface" or "the first shared-memory
  stream."
- Any statement about a physical CXL device's latency, bandwidth,
  availability, or product status.
- "The seven predicates are globally minimal."
- "No operation can finish after deadline $D_u$."
- "The memory experiment proves no payload mirror can exist."
- "Pipe/TCP ratios isolate the causal effect of request authorship."
- Population, confidence-interval, or pooled-campaign inference; only
  complete finite schedules and randomization-null sign statements.
- Any erasure of a concrete action with a guest-visible scalar, resource,
  mapping, or byte effect.
- Any whole-stream completion conclusion inferred from a per-slot model
  rather than the independent $P_7$ oracle.
- Code, function, file, package, command-line, concrete-interface,
  log-format, or source-layout identifiers in paper-facing documents.
