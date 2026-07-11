# Research Proposal — IEEE TPDS

## Working Title

**ePipe over CXL: A Stationary-Stream Architecture for WebAssembly across Coordination Domains**

**Authors:** Ho Kim and JongWon Kim, Gwangju Institute of Science and Technology
**Target venue:** *IEEE Transactions on Parallel and Distributed Systems*
**Keywords:** WebAssembly (Wasm), ePipe, Compute Express Link (CXL), shared fabric memory, stationary streams, trace contract

## 1. Core Thesis

A cross-domain stream is conventionally a channel: bytes leave the producer's memory, traverse a transport, and arrive in the consumer's memory. This paper dismantles that assumption for the WebAssembly streaming plane. It re-founds the stream as a **stationary** object: payload bytes are written once into a shared byte-addressable extent and never move again; only authority and visibility change, and both are carried by single-word atomic transitions inside the same extent. The architecture, **ePipe over CXL**, extends the ePipe lineage (Supplementary File S1) from one host-resident data path to multiple mutually isolated **coordination domains** that share nothing except the extent. Compute Express Link 3.0 shared fabric-attached memory is the fabric class that publishes the three memory axioms this architecture consumes (the fourth, isolation, is the embedding's obligation); the paper's obligations are stated as four substrate axioms rather than as properties of any device.

The evaluated witness runs an actual WebAssembly guest that authors a bounded scalar request $C=(c,A,T,\chi)$ inside the consumer domain. The opaque selector $c$ authorizes one bounded request; after its affine take it authorizes nothing. The admitted graph's source materializes in the producer domain, the draining sink folds in the consumer domain, and the accepted byte intervals live in the shared extent from producer seal to consumer release. Neither guest ever holds a post-admission graph resource or direct payload-memory access. The complete coordination vocabulary is lock-free: the data plane uses only plain, release, and acquire word operations, and the sole read-modify-write operation is control-plane tag reservation.

The foundational contribution is the **transport-erased trace contract**: a prefix-closed safety language over typed guest and host events whose alphabet contains no transport or domain symbol, together with four named substrate axioms (Ext, Vis, Atm, Iso) under which, for a fixed installation (installed grant table and admitted geometry), the witness protocol realizes the contract identically at every domain assignment. The integrated contribution is the witness itself: a two-domain WebAssembly-originated realization whose conformance, stationarity, progress, and relative performance are measured, and whose falsifiers (interface census, destructive mutation, memory residency, blocking-transition census) close each structural attack surface.

## 2. Research Question and Predecessor Delta

The research question is: **Can one WebAssembly-originated ePipe execution bind its request to an exact admitted graph whose source and sink execute in different coordination domains, while every accepted payload interval keeps constant object coordinates from seal to release, coordination remains free of locks and of data-plane read-modify-write operations, and the request-to-release safety contract holds unchanged from the single-domain case?** The affirmative answer is useful independently of any device: it shows that the domain boundary can be erased from the contract language itself, so a fabric that supplies the axioms inherits the architecture without new obligations.

Supplementary File S1 is the 20-page unpublished ePipe predecessor manuscript (SHA-256 `078d2bc8cda0bf67d67672f1bdaaf3d64a9ba34ac4ccde4ddd7ed1e5b965bc96`). Its research object is the decomposition of the WebAssembly streaming input/output tax into data-path and guest-computation costs on one host (p. 1, Abstract and Section I; p. 2, first contribution; p. 9, Section VI-A). Its programmable graph appears in Section V-D with Fig. 3 and Algorithm 1 (pp. 9–10); host trust, pool authority, and the descriptor namespace appear in Fig. 2 and Sections V-A–V-B (pp. 7–8); its H3 invariant — in-flight device-page and guest-view stability — is defined in Section III-C (p. 4) and evaluated in Section VII-F and Table 9 (pp. 15–16).

S1 therefore establishes a single-host programmable stream graph and a page-identity invariant for in-flight buffers. It never places producer and consumer in different domains, never defines a substrate axiom set, never states a transport-erased contract, and never measures a placement axis. This paper's object — the domain-crossing stationary stream, its axioms, its progress structure, and its two-domain witness — does not exist in S1. The two studies share only the lineage claim that payloads can stay outside guest memory; everything above that claim is disjoint.

## 3. System Model

### 3.1 Coordination Domains and Substrate Axioms

A **coordination domain** is a set of actors with a private address space and kernel context. Domains are mutually isolated: no domain can name another domain's private memory. A **substrate** offers a shared extent $Q$ to a declared set of domains. The architecture consumes exactly four axioms:

- **Ext (shared extent).** Every participating domain maps the same extent $Q$, addressed by object-relative byte offsets. Offsets, not virtual addresses, identify payload and coordination words.
- **Vis (release visibility).** If domain $D_1$ performs plain stores to $Q$ and then a release-annotated store to a word $w \subset Q$, and domain $D_2$ performs an acquire-annotated load of $w$ that observes that store, then every earlier $D_1$ store to $Q$ is visible to every later $D_2$ load.
- **Atm (word atomicity).** Naturally aligned single-word loads, stores, and read-modify-write operations on $Q$ are single-copy atomic across domains.
- **Iso (domain closure).** Outside pre-execution setup, no channel other than $Q$ connects the domains, and no guest-reachable value denotes payload memory or graph structure.

Compute Express Link 3.0 shared fabric-attached memory publishes hardware-coherent multi-host access to one memory extent. All four axioms are obligations that an installation discharges: Ext, Vis, and Atm restate the interface that specification publishes, and Iso is enforced by the embedding; a fabric either discharges the axioms or the contract does not apply to it, and the paper claims nothing about any device. The evaluated substrate realizes the axioms with two isolated operating-system processes mapping one shared extent within a single cache-coherent host, at two declared placements: **adjacent** (producer and consumer domains on distinct cores of one socket) and **cross-socket** (producer and consumer domains on distinct sockets, so consumer observations of $Q$ traverse the inter-socket coherence interconnect). Every claim in the paper binds to the axioms and to these declared placements.

### 3.2 Authority and Exact Graph

Before guest execution, the trusted host of the consumer domain installs one available entry $G(c)=g=(q,J,W)$, where $q$ is the extent-resident object, $J=[b,b+R)$ a granted object-relative interval, and $W>0$ the maximum admitted retry horizon. The guest supplies $C=(c,A,T,\chi)$ without learning $q$, $b$, or any address. Resolution is $\operatorname{Resolve}(G,C)=(q,J\oplus A)$ with $J\oplus A=[b+a,b+a+L)$. Each captured selector appears in at most one take; each installed grant in at most one take and one resolution; the available-to-spent transition precedes the first fallible resolution step, so success and failure alike leave no second attempt.

While the single-threaded guest is suspended, the mediator captures the complete request once as immutable host plan $\widehat C$; admission and execution consume only $\widehat C$. Every admitted plan realizes exactly $H_{\widehat C}=(\{v_s,v_t\},\{(v_s,v_t)\},\tau_{\widehat C})$ with $\tau_{\widehat C}(v_s)=\mathsf{objectSource}(c,A)$ executing in the producer domain and $\tau_{\widehat C}(v_t)=\mathsf{drainingSink}(\chi)$ executing in the consumer domain. The source may access only $\operatorname{Resolve}(G,C)$ and publishes each matched slot generation at most once; the sink drains every publication in order; $\chi$ fixes the required total $N_\chi$ and the sole integrity function $F_\chi$, and success requires exactly that total and fold. Parallel, reverse, self, ambient, and nested graph elements are inadmissible.

The trusted computing base comprises decoder correctness for a given snapshot, grant-table and backing-object authenticity, and the shared-atomic semantics asserted by Vis and Atm. Immutable capture, exact admission, affine take, interval stability, guest-resource exclusion, and current-run completion are evaluated obligations, not assumptions.

### 3.3 Stationary Intervals and Integer Geometry

Let $C_r,C_p,S\in\mathbb N_{>0}$ be publication capacity, payload capacity, and maximum interval length, $K=2^{\lceil\log_2\max(C_r,C_p)\rceil}$, and for admitted geometry $\mathcal G=(q,u_0,K,S)$ define $\Lambda_{\mathcal G}(k,\ell)=(q,[u_0+kS,u_0+kS+\ell))$ over $k\in\{0,\ldots,K-1\}$, $\ell\in\{0,\ldots,S\}$; accepted descriptors require $\ell>0$. Admission proves representability and containment of $KS$; full-length images are injective and pairwise disjoint.

Publication transfers the producer domain's sole live reference together with the sealed interval; the consumer domain adopts the same reference without minting another and performs the unique live-to-zero release after its final read. Because descriptors carry object coordinates $(k,\ell,e)$ rather than addresses (Ext), the same descriptor denotes the same physical bytes in both domains. The stationarity theorem below turns this discipline into an invariant.

#### Table-II Assumptions

| Premise | Obligation | Enforcement |
|---|---|---|
| Object agreement | Producer and consumer domains refer to the object bound to $g$; no concurrent grant overlaps the live interval | Trusted pre-execution binding |
| Geometry injection | $\Lambda_{\mathcal G}$ is contained and pairwise disjoint | Checked admission over run-time geometry |
| Descriptor-coordinate fidelity | Adoption and every accepted read derive coordinates from the published $(k,\ell)$ in $d_e$ | Same-descriptor removal and point-of-use equality with $\Lambda_{\mathcal G}(k,\ell)$ |
| Ordered publication | Sealing and identity precede publication; adoption follows observation | Release publication and acquire observation (Vis) |
| Write sealing | Only the producer-domain source writes, and no write follows sealing | Actor premise and state transition |
| Affine live reference | Producer transfers its sole reference into one publication; one consumer releases it after its final read | Single-consumer descriptor removal and atomic live-to-zero release (Atm) |
| Generation identity | Published and adopted generations agree | Point-of-use revalidation |
| Nonrepeating generation | A recycled generation cannot recur as a current identity | Checked advance and rejection at reuse |
| Invocation identity | Every admission owns one atomic tag-reservation epoch; progress and completion retain that epoch | Atomic $\mathsf{Free}\rightarrow\mathsf{Reserved}$ (Atm); collision rejects; $\mathsf{Free}$ republished only after verified quiescence |

### 3.4 Observed Expiry, Tags, and Restart

Monotonic samples lie in $\mathbb T=\mathbb N_0$, durations in $\mathbb T_d=\mathbb N$; $\mathsf{Rep}_T(x)$ marks host-clock representability; each capture defines $D_u=t_s+T$. Retry admission follows same-pair reserve and acknowledgement, precedes every terminal for the pair, and has $t<D_u$; expiry has $t\geq D_u$ and status $\mathsf{expired}$; abort has status $\mathsf{aborted}$; each pair has at most one terminal, after which no retry admission or second terminal follows. No theorem requires physical completion before wall-clock $D_u$.

Each call identity $u$ uses a finite completion tag $\iota$ governed by the atomic registry $R_\iota\in\{\mathsf{Free},\mathsf{Reserved},\mathsf{Active},\mathsf{Terminal}\}$ resident in $Q$. Reservation is the sole read-modify-write in the protocol; a losing reservation emits $\mathsf{collision}$, leaves the registry unchanged, and excludes every later event of the loser except its optional aborted completion. Success is published only after clean producer exhaustion with $|B_u(\rho)|=N_\chi$, $n=N_\chi$, $h=F_\chi(B_u(\rho))$, and after every publication's drain. A finite tag is reused only after verified quiescence. Retained state, truncation, non-clean exit, or an unqualified restart of either domain therefore cannot complete the current invocation — the cross-domain current-completion signature.

## 4. Explicit Event Semantics

A trace is a finite word whose events carry a call identity $u\in\mathcal U$, distinct from the finite completion tag $\iota\in\mathcal I$. Let $\mathcal C$ be the bounded request domain, $\widehat{\mathcal C}$ its immutable decoded-plan domain, $\mathcal O$ the opaque-selector sort, $\mathcal H$ the finite typed graphs over the closed label domain, $\mathcal V$ the global typed vertex sort, $\mathcal G_r$ the installed grants, and $\mathcal A$ the representable half-open intervals. Let $\mathcal K$ be the finite slot sort and let $\mathcal D$ contain accepted descriptors $d_e=(k,\ell,e)$ with $k\in\mathcal K$, $\ell\in\mathbb N$, and $e\in\mathbb N_0$. Write $\mathbb B=\{0,\ldots,255\}$; publication carries the sealed $b_e\in\mathbb B^\ell$. Each closed control $\chi\in\mathcal X$ defines $N_\chi\in\mathbb N$ and a total $F_\chi:\mathbb B^*\rightarrow\mathcal H_\chi$; let $\mathcal H_{\mathrm{fold}}=\bigcup_\chi\mathcal H_\chi$. Terminal status lies in $\mathcal S_{\mathrm{term}}=\{\mathsf{success},\mathsf{expired},\mathsf{aborted}\}$, and $\mathcal Z=\mathcal S_{\mathrm{term}}\times\mathbb N_0\times\mathcal H_{\mathrm{fold}}$. Finally, $\mathcal R_G$ contains graph resources and $\mathcal R_P$ contains payload bytes, buffers, mappings, addresses, readable handles, or direct read, write, and dereference effects. The complete typed alphabets are

\[
\begin{aligned}
\Sigma_G={}&\{\mathsf{originate}_u(C),\mathsf{complete}_u(\iota,z),
\mathsf{guestGraph}_u(r_G),\mathsf{guestPayload}_u(r_P)\},\\
\Sigma_H={}&\{\mathsf{fetch}_u(C),\mathsf{capture}_u(C,\widehat C,t_s),
\mathsf{collision}_u(\iota,z),\mathsf{reserve}_u(\iota),\\
&\mathsf{admit}_u(\iota,H),\\
&\mathsf{take}_u(c,g),\mathsf{resolve}_u(v,g,A),
\mathsf{retryAdmit}_u(\iota,t),\mathsf{ack}_u(\iota),\\
&\mathsf{expire}_u(\iota,t,z),\mathsf{abort}_u(\iota,z),
\mathsf{exhaust}_u(\iota,n,h),\mathsf{success}_u(\iota,z),\\
&\mathsf{quiesce}_u(\iota),\mathsf{write}_u(d_e),\\
&\mathsf{seal}_u(d_e),\mathsf{publish}_u(d_e,b_e),
\mathsf{adopt}_u(d_e),\mathsf{read}_u(d_e),\\
&\mathsf{release}_u(d_e),\mathsf{recycle}_u(d_e,e+1)\}.
\end{aligned}
\]

No symbol names a domain, a placement, a transport, or an address; this is the syntactic ground of transport erasure. The observation map is independent of the predicates: call entry emits $\mathsf{originate}_u(C)$ and a census event for every reachable graph or direct payload resource, repeated after admission; one logical snapshot emits one $\mathsf{fetch}$; committing $\widehat C$ at $t_s$ emits $\mathsf{capture}$; host writes, seals, publications, adoptions, reads, releases, and recycles emit their named events with sealed bytes fixed at publication; every typed policy rejection after successful reservation emits $\mathsf{abort}$; a step is erased exactly when it performs no named action, changes no tracked state, and has no guest effect. Multi-effect operations split at named linearization points; call identity, parameters, intervals, generations, sealed bytes, and order are preserved.

For a word $\rho$, $B_u(\rho)$ concatenates the $b_e$ of every $\mathsf{publish}_u(d_e,b_e)$ in publication order. A publication is drained exactly when the same call later adopts $d_e$, performs at least one accepted read, and releases $d_e$. Descriptor $d_e$ matches $\mathsf{resolve}_u(v_s,g,A)$ exactly when $\Lambda_{\mathcal G}(k,\ell)$ lies in that resolution's object interval. $\mathsf{Eligible}(\widehat C,G,\mathcal G)$ requires an available grant, in-grant nonempty $A$, $0<T\leq W$ with $\mathsf{Rep}_T(t_s+T)$ (where $t_s$ is the plan's unique capture sample), syntactic completeness, installed labels, admitted budgets, and representable contained geometry.

The seven predicates over $\mathcal P=(\Sigma_G\cup\Sigma_H)^*$ are unchanged from the single-domain formulation:

1. **$P_1$, immutable capture.** Per call, the request projection is a prefix of $\mathsf{originate}\prec\mathsf{fetch}\prec\mathsf{capture}$ for one $C$, one $\widehat C$, one $t_s$; every other host event and every completion follows the triple; no request event follows capture.
2. **$P_2$, exact graph realization.** Every $\mathsf{admit}_u(\iota,H)$ follows capture, requires $\mathsf{Eligible}$, and has $H=H_{\widehat C}$ exactly.
3. **$P_3$, affine source resolution.** Each captured selector appears in at most one take; each grant in at most one take and one resolution; take and resolution follow admission, use captured values, and precede every terminal of their epoch; no call has a second resolution, and each resolution is authorized by its captured $c$ and installed $g$.
4. **$P_4$, observed-expiry terminality.** Retry admissions follow same-pair reservation and acknowledgement and have $t<D_u$; expiry has $t\geq D_u$ and $\mathsf{expired}$; at most one terminal per pair; afterwards no retry admission or second terminal follows, and later events of the call only adopt/read/release/recycle earlier publications, complete, or quiesce.
5. **$P_5$, accepted-interval stability.** Per $(u,k,e)$ at most one $d_e$ with projection a prefix of $\mathsf{write}^*\prec\mathsf{seal}\prec\mathsf{publish}\prec\mathsf{adopt}\prec\mathsf{read}^*\prec\mathsf{release}\prec\mathsf{recycle}$; every accepted read retains the same $\Lambda_{\mathcal G}(k,\ell)$ and live reference. Generations advance consecutively, and a recycled generation cannot recur.
6. **$P_6$, dedicated guest-resource exclusion.** No event that follows an admission is $\mathsf{guestGraph}$ or $\mathsf{guestPayload}$; completions remain in $\mathcal Z$.
7. **$P_7$, current-run completion.** The tag registry follows exactly the $\mathsf{Free}\rightarrow\mathsf{Reserved}\rightarrow\mathsf{Active}\rightarrow\mathsf{Terminal}\rightarrow\mathsf{Free}$ discipline with single-winner collision semantics. No publication of the call follows its exhaustion, and exhaustion carries $|B_u(\rho)|=N_\chi$ and $h=F_\chi(B_u(\rho))$. Success follows exhaustion and every drain, with every publication of the call drained before it, and carries exhaustion's byte count and fold. Completion reproduces the retained terminal, and quiescence ends the epoch.

\[
\mathcal L_{\mathrm{ctr}}=\{\rho\in\mathcal P:\textstyle\bigwedge_{j=1}^{7}P_j(\rho)\}.
\]

**Proposition 1 (relative irredundancy).** For every $j$ there is a word $\rho_j\in\mathcal P$ with $\neg P_j(\rho_j)$ and $\bigwedge_{k\ne j}P_k(\rho_j)$. The seven counterwords of the single-domain formulation transfer verbatim because the alphabet is unchanged.

## 5. Theorems

**Theorem 1 (transport erasure).** Under a fixed installation, membership of an observed word in $\mathcal L_{\mathrm{ctr}}$ is independent of the assignment of actors to coordination domains. The alphabet contains no domain, placement, or transport symbol; the observation map preserves only call identity, parameters, intervals, generations, sealed bytes, and order; and the installation's grants and geometry name no domain either; hence two realizations with identical observations under one installation — one placing source and sink in a single domain, one placing them in different domains — satisfy exactly the same contract. Under Ext, Vis, and Atm, the witness protocol's linearization points (atomic reservation, release publication, acquire adoption, live-to-zero release) remain well-defined single events across domains, so the two-domain realization observes into the same alphabet without new event kinds. The domain boundary is thereby erased from the correctness statement; it can reappear only in cost.

**Theorem 2 (cross-domain stationarity).** Under the Table-II premises together with Ext, Vis, and Atm, every accepted read performed in the consumer domain names the producer-sealed object interval $\Lambda_{\mathcal G}(k,\ell)$ and a live allocation, from adoption until final release; no event between seal and release changes the payload's object coordinates. This extends S1's in-flight page-identity invariant H3 from one host's device path to intervals whose producer and consumer occupy different domains.

**Theorem 3 (progress structure).** Every data-plane transition of the witness protocol — write, seal, publish, adopt, read, release, recycle — is a bounded sequence of plain, release, or acquire word operations on $Q$ and completes without waiting on any other actor's progress (per-operation wait-freedom under a live counterpart's credit discipline); the sole read-modify-write operation is control-plane tag reservation, which is lock-free with single-winner semantics; the protocol contains no blocking primitive, so its lock-transition set is empty. The blocking-transition census and the deliberately contended sensitivity control witness the empty set and the detector's power, respectively.

**Cross-domain witnessed non-entailment.** For admitted trace $\rho$, with $\mathcal V_G(\rho)$ the typed resources, mappings, byte intervals, and scalar operational meanings reachable through guest-visible values after admission: the evaluated two-domain witness satisfies $\mathsf{Auth}_\rho(C)\land\neg\mathsf{GraphCap}_\rho\land\neg\mathsf{PayloadCap}_\rho$. The returned byte count and fold are information-bearing but capability-inert under the closed vocabulary. The result refutes the necessity of guest graph or payload capability for a cross-domain stream within the stated interface; it makes no confidentiality or noninterference claim and does not characterize every embedding.

## 6. Experimental Design

The authored architecture, WebAssembly guest, campaigns, timing logic, and bounded state explorer are Rust; the actual guest executes on versioned Wasmtime platform software, named as environment and not claimed as a contribution. The sole timing authority is dynstat raw-monotonic integer nanoseconds; the common interval begins immediately before the first peer is created and ends after all declared peers complete, so every condition carries its own domain-activation, connection, transfer, and folding cost over prepared immutable inputs.

### 6.1 Placement-Axis Performance (primary)

Two placements instantiate the same two-domain witness on one cache-coherent host: **adjacent** pins the producer domain and consumer domain to distinct cores of one socket; **cross-socket** pins them to distinct sockets, so consumer observations of the extent traverse the inter-socket coherence interconnect — the most fabric-like distance the substrate offers. The comparison at each placement contains five conditions under identical inputs, chunking, credits, folds, and core budget: the stationary two-domain guest path, its host-plane control (identical data plane without WebAssembly activation), a bounded two-copy staging window, an operating-system pipe with application credits, and loopback TCP with application credits. Pipe and TCP are the channel-common-sense controls: they move every byte through kernel staging; the window decomposes the two-copy tax alone; the host control isolates guest activation.

The confirmatory design uses 1-GiB streams, 64-KiB chunks, a 16-MiB shared extent, 16 credits, 12 blocks of one warmup plus five repetitions, both folds (FNV and CRC32C), and two independently seeded campaigns per placement — four campaigns in total, prospectively declared with their seeds, placements, and output identities. The block-level decision rule requires every retained block ratio guest/pipe and guest/TCP to exceed one in every assigned cell of every campaign. Guest/host and guest/window are reported descriptively. A separate uncredited diagnostic accompanies every campaign (same placement, schedule, and seeds; channel credit discipline removed; integrity-only criterion): per-cell channel throughput changes by geometric means between -1.4% and +8.5% (single-block excursions -19.0% to +11.3%), and all 192 retained guest/uncredited-channel block ratios exceed one with minimum 1.0745 — the credit discipline explains no part of the measured direction. Under the sharp null that condition labels do not affect block outcomes, the per-block arm orders — drawn independently and uniformly over all orderings of the five conditions from the seeded stream — make each retained block's sign symmetric and independent, so a sign-complete cell has two-sided probability at most $2^{-11}$; no population inference is made. The adjacent/cross-socket contrast is reported per cell as the placement cost of each transport class.

### 6.2 Stream-Size Endpoints and Geometry Grid (auxiliary)

With chunking, credits, placement, folds, and transports fixed, stream sizes 1, 16, 64, 256, and 1,024 MiB locate the crossover of the stationary path against channel transports: the declared endpoint criteria require every block ratio below one at 1 MiB and above one at 1 GiB, so the fixed endpoints admit either outcome and the observed direction is informative. Slope criteria bound the drift of the paired guest-minus-host elapsed-time differences — the range of their per-size medians divided by the size span — to at most 0.05 ns/B, with the natural-log absolute ratio of the largest-stream guest/host geometric mean at most 0.02. A three-by-three grid over 16/64/256-KiB chunks and 4/16/64 credits runs at a declared 256-MiB stream over a 64-MiB extent at the adjacent placement; the 24 means of the 16-KiB and 64-KiB grid points must all exceed one, and the 256-KiB points are reported descriptively because a per-transfer tax can be amortized by enlarging the transfer. The auxiliary campaign is prospectively declared under schedule seed 2525 and input seed 9495, at the adjacent placement with 64-KiB chunks and 16 credits; the falsifiers share that geometry, with the blocking-transition census over a 256-MiB CRC32C stream.

### 6.3 Structural Falsifiers (auxiliary)

Four falsifiers close the structural attack surfaces. (1) **Surface census:** the complete guest-callable vocabulary, guest-reachable mapping set, and scalar operational meanings are printed and checked by exact set equality; any graph or payload capability would appear as a census event. (2) **Destructive mutation:** post-publication bytes in the extent are destructively mutated in a separate diagnostic run and the consumer fold must change, fixing functional dependence on the published contents. (3) **Memory residency:** across three declared sizes (1 MiB, 64 MiB, 1 GiB), for aggregate accounted-memory high-water marks and largest-member resident-set peaks alike, the peaks' conservative pairwise growth per added stream byte and the largest-stream peak ratio must each stay under a declared 0.1 bound — with positive allocation controls injecting a declared 32-MiB allocation (once single, once split into two) and recovering at least three quarters of it — a two-domain stream that secretly copied its payload into either domain would fail the bounds. (4) **Blocking-transition census:** whole-invocation counting over the declared atomic-transition set must record zero waits, zero successful waits, and zero wakes for the stationary path, with a deliberately contended control (two actors contending one mutual-exclusion word) proving the counter's sensitivity.

A separate diagnostic matrix perturbs the captured plan or installed authority in 13 single-premise ways after trusted decoding; every perturbation must reject before producer start or payload completion, and a failure-consumption control verifies that failure after authority take leaves no second attempt. The 13 cases exercise every clause of the printed eligibility predicate — grant/interval (4: unknown selector, interval beyond grant, zero length, offset overflow), horizon (1: wait beyond the granted bound), syntax/labels (4: malformed request, unsupported reference form, source label and element label outside the closed vocabulary), budgets (3: request bytes, parsed elements, queue entries), geometry (1: truncated backing object). These test post-decoding admission policy, not an adversarial decoder.

### 6.4 Bounded Operational Models

Four bounded models isolate publication ordering, generation adoption, two-publication reuse, and unique-reference lifetime under declared actor and state bounds; independent breadth-first and depth-first traversals must agree on every reachable-state set, exact ceilings must pass with each ceiling reduced by one failing closed, and every premise-weakened relation must expose its assigned shortest counterexample. The models justify per-slot lemmas; whole-stream completion is checked independently against the publication-ordered byte word required by $P_7$.

## 7. Results Used by the Manuscript

All four confirmatory campaigns (A0/A1 adjacent, F0/F1 cross-socket) completed every
scheduled launch without failure, retry admission, timeout, signal, or oracle
mismatch, and each emitted its eligibility record. In every campaign and every
assigned fold/pipe and fold/TCP cell, all 12 block ratios exceed one; the
weakest retained block ratio is 1.056816 (A1, FNV/pipe). In absolute terms,
the guest condition's geometric-mean block throughput spans 0.54-0.57 GiB/s
under FNV and 2.37-3.14 GiB/s under CRC32C across the four campaigns
(channel controls: 0.44-0.51 and 1.23-1.92 GiB/s). Geometric means with
block extrema:

| Fold/control | A0 (adjacent) | A1 (adjacent) | F0 (cross-socket) | F1 (cross-socket) |
|---|---:|---:|---:|---:|
| FNV/host | 0.998221 [0.996948, 0.999743] | 0.995138 [0.972670, 1.000649] | 0.998623 [0.987911, 1.011466] | 0.995678 [0.986771, 1.003867] |
| FNV/window | 1.006265 [1.002550, 1.031140] | 0.996525 [0.974499, 1.001567] | 1.064042 [1.010835, 1.509409] | 1.068874 [1.025683, 1.495640] |
| FNV/pipe | 1.117119 [1.114242, 1.120758] | 1.082342 [1.056816, 1.090148] | 1.160584 [1.146891, 1.165798] | 1.164949 [1.152960, 1.174115] |
| FNV/TCP | 1.146866 [1.145337, 1.147951] | 1.150619 [1.115105, 1.221216] | 1.224001 [1.209642, 1.236706] | 1.230215 [1.219051, 1.252324] |
| CRC32C/host | 0.988506 [0.981023, 1.003976] | 0.993909 [0.990598, 1.006729] | 1.002977 [0.943138, 1.056615] | 0.985231 [0.885489, 1.074961] |
| CRC32C/window | 1.021292 [1.011050, 1.031421] | 0.998410 [0.995417, 1.006363] | 1.214442 [1.045777, 2.528239] | 1.097111 [1.039111, 1.157182] |
| CRC32C/pipe | 1.647245 [1.603670, 1.668809] | 1.430977 [1.408789, 1.550074] | 1.690669 [1.618909, 1.729612] | 1.638056 [1.504627, 1.707560] |
| CRC32C/TCP | 1.811771 [1.798209, 1.829141] | 1.712748 [1.707175, 1.720934] | 1.976024 [1.893569, 2.062417] | 1.935179 [1.760594, 2.083714] |

Sixteen confirmatory cells are sign-complete; under the declared sharp null
each cell carries two-sided probability at most $2^{-11}$. The cross-socket placement widens the stationary margin
(CRC32C/TCP geometric means 1.81/1.71 adjacent versus 1.98/1.94 cross-socket).
Guest activation stays within 1.5 percent of the host-plane control in
geometric mean at both placements. At the adjacent placement the two-copy
staging window sits within about two percent of the guest path, so the
channel tax does not reduce to copy cost; at the cross-socket placement the same
copies become expensive (window geometric means 1.06--1.21 with block
excursions beyond 2.5), so distance amplifies the price of motion.

Auxiliary campaign (v15 contract, eligibility sealed): at 1 MiB every
assigned block ratio is below one (cell maxima at most 0.661); 16 MiB stays
below one; 64 MiB is mixed; at 256 MiB and 1 GiB every block ratio exceeds
one (cell minima 1.087 and 1.095). Host-activation absolute log ratios stay
within the 0.02 band (0.0043 FNV, 0.0190 CRC32C) with endpoint slopes
0.00043 and 0.00064 ns/B against the 0.05 bound. The geometry grid at its
declared 256-MiB stream passes all 24 direction-gated means (chunks at most
64 KiB), spanning [1.037, 2.249]; the 256-KiB cells expose the amortization
boundary (credit 4 all above one; credit 16 TCP 0.947-0.991 while pipe
stays above one; credit 64 all four below one, down to 0.494).
Capability campaign (final, integrity stable): the positive stream
completes with matching byte count and fold, and all 13 single-premise
perturbations reject with their expected typed errors before producer start
or payload completion; the failure-consumption control confirms affine
authority loss.
Blocking-transition census: 0/0/0 waits, successful waits, and wakes for
the actual guest plus producer over whole invocations, with zero
lock-transition matches and 22 distinct atomic transitions; the deliberately
contended control records 2/2/1.
Memory residency: conservative slopes 0.0069 (resident-set) and 0.00013
(accounted) bytes per stream byte with largest-stream ratios 0.0113 and
0.0050 against 0.1 bounds; allocation controls recover 99.99 percent and
103.09 percent of injected memory.

## 8. Supplementary Evidence

S1 is the ePipe predecessor manuscript identified above. S2 is the submission evidence archive; its top-level index SHA-256 is computed at freeze time and cited in the manuscript. S2 indexes immutable records for schedules, integer-nanosecond trials, block ratios, policy rejections, censuses, bounded-model definitions, environment records, and manifests; development and superseded observations are excluded from inference. Paper-facing documents cite S1 and S2 at the level of supplementary-file identity and academic evidence only.

## 9. Related-Work Positioning

The comparison is symmetric: each lineage is credited for the property it establishes and paired with the boundary an embedding must still supply.

| Lineage | Property established | Boundary left to an embedding |
|---|---|---|
| Scalar calls; typed WebAssembly resources | Payload-free endpoints and typed resource transfer | Exact graph admission, affine resolution, object-relative lifetime, terminal binding |
| RPC | Client-authored request and server-side execution | Application-specific graph, authority, interval lifetime, reachability, terminal binding |
| Distributed shared memory (Ivy, TreadMarks) | Location-transparent shared pages across machines | Request provenance, exact graph, affine authority, seal-to-release interval identity |
| RDMA data planes (FaRM) | Remote byte access without remote CPU involvement | Guest-facing scalar interface, admission contract, stationary-interval theorem |
| CXL memory systems (Pond, TPP, DirectCXL, CXL-SHM) | Pooled or tiered fabric memory and its management | A stream contract over the pool; guest-resource exclusion; transport-erased conformance |
| Gay–Vasconcelos linear/session types | Single-use endpoint discipline in a typed calculus | Dynamic host binding, guest reachability, shared-object lifetime |
| Abadi–Lamport refinement mappings | Parameter-preserving trace relation | Dynamically admitted graph, resource reachability, accepted-interval premises |
| Capability systems | Rights-limited delegation | Application graph and payload visibility decision |
| virtio and vhost-user | Descriptor protocols over guest-visible buffers | Host-resident payload exclusion and the cross-domain stationarity theorem |
| Single-producer/single-consumer publication (Lamport); hazard pointers; fbufs and IO-Lite | Lock-free publication, point-of-use identity, immutable cross-domain buffers | The composed request-to-release contract and its two-domain witness |
| ePipe predecessor (S1) | Programmable stream graph and H3 in-flight page identity | Coordination domains, substrate axioms, transport erasure, placement evidence |

RPC establishes the classic client-request/server-execution boundary; a sufficiently specialized procedure could realize all seven predicates, and the contribution is the observationally closed characterization plus the stationary two-domain witness, not mechanism exclusivity. Distributed shared memory establishes location transparency for pages but binds no request to a graph or interval lifetime. CXL memory research establishes pooling, tiering, and direct access; this paper consumes that interface class through four axioms and contributes the stream contract above it.

## 10. Claim Discipline

- Bind every claim to the axioms Ext, Vis, Atm, Iso and to the declared placements; make no claim about any physical fabric's latency, bandwidth, or availability.
- Do not present the adjacent/cross-socket placements as more than what they are: two declared realizations of the axioms at different coherence distances within one cache-coherent host.
- Do not call $D_u$ a hard real-time bound; do not infer liveness, termination, or fairness from the prefix-closed refinement.
- Do not call the seven predicates globally minimal; they are sufficient and relatively irredundant over the explicit vocabulary.
- Do not turn the information-bearing fold into a confidentiality claim.
- Do not claim that the memory falsifier proves no replica can exist; it bounds a material resident replica over the declared sizes.
- Do not pool the seeded campaigns; report each complete finite schedule separately, with randomization-null sign statements only.
- Keep code, function, file, package, command-line, concrete interface, log-format, and source-layout identifiers out of the manuscript and this proposal.
