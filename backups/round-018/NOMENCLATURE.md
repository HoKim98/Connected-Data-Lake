# NOMENCLATURE — ePipe over CXL (IEEE TPDS manuscript)

Scope column: **global** = permitted in every section once defined at first
use; **experiment** = permitted only in the experimental sections
(Sections 6–7: design, environment, results) and in float captions with
per-caption redefinition (M35); **author-block** = appears only inside the
immutable author/funding block. Well-known abbreviations (M22/U9) are listed
but not expanded in the body.

## Abbreviations

| Term | Expansion | Scope | First definition |
|---|---|---|---|
| Wasm | WebAssembly | global (keyword; body prefers the full word) | §1 |
| CXL | Compute Express Link | global | §1 |
| RPC | remote procedure call | global | §8 (Table lineage caption + text) |
| DSM | distributed shared memory | global | §8 (Table lineage caption) |
| RDMA | remote direct memory access | global | §8 (Table lineage caption) |
| TCP | Transmission Control Protocol | global; well-known, not expanded in body (expanded once in Table environment caption) | §6 |
| OS | operating system | experiment (environment table); well-known, not expanded in body | Table env caption |
| CPU | central processing unit | experiment (environment table); well-known, not expanded in body | Table env caption |
| FNV | Fowler–Noll–Vo fold (1a variant) | experiment | §6 / Table env caption |
| CRC32C | Castagnoli cyclic redundancy check | experiment | §6 / Table env caption |
| LTS | long-term support (Ubuntu release naming) | experiment (environment table row; vendor naming) | Table env |
| S1 | Supplementary File S1 (predecessor ePipe manuscript) | global | §1/§3 |
| A0, A1, F0, F1 | campaign labels: adjacent/cross-socket placement × seed pair | experiment | Table primary caption |
| dynstat | integer-nanosecond raw-monotonic timing instrument (named environment component) | experiment | §6 |
| IEEE | Institute of Electrical and Electronics Engineers | author-block/venue boilerplate | — |
| IITP, ITRC, ICT | funding-agency names inside the immutable acknowledgment | author-block | — |
| GiB, MiB, KiB, kB, GHz, ns/B, GiB/s | binary/SI units | global (units) | — |

## Coins and mathematical symbols (all global; defined at first use)

| Symbol | Meaning | First definition |
|---|---|---|
| coordination domain | actor set with private address space and kernel context | §4.1 Def. 1 |
| stationary stream | stream whose payload keeps constant object coordinates from seal to release | §1 |
| $Q$ | shared extent | §4.1 |
| Ext, Vis, Atm, Iso | the four substrate axioms | §4.1 |
| adjacent, cross-socket | the two declared placements | §4.1 |
| $D_P$, $D_C$ | producer/consumer coordination domains (figure shorthand) | Fig. 1 caption |
| $C=(c,A,T,\chi)$ | bounded guest request: selector, interval, horizon, control | §4.2 |
| $G(c)=g=(q,J,W)$ | installed grant: object, granted interval, max horizon | §4.2 |
| $J\oplus A$ | resolved object interval | §4.2 |
| $\widehat C$ | immutable captured plan | §4.2 |
| $H_{\widehat C}$, $v_s$, $v_t$ | exact admitted graph and its two vertices | §4.2 |
| $\mathsf{objectSource}(c,A)$, $\mathsf{drainingSink}(\chi)$ | the two closed executable labels | §4.2 |
| closed labels | the two executable vertex labels, drawn from a fixed installed vocabulary; no other label exists | §4.2 |
| $N_\chi$, $F_\chi$ | required byte total and sole integrity function of control $\chi$ | §4.2 |
| fold (noun) | the value of $F_\chi$ on the publication-ordered byte word | §4.2 |
| $C_r$, $C_p$, $S$, $K$ | publication/payload capacities, max interval length, slot count | §4.3 |
| $\mathcal G=(q,u_0,K,S)$ | admitted geometry | §4.3 |
| $\Lambda_{\mathcal G}(k,\ell)$ | object interval of slot $k$, length $\ell$ | §4.3 |
| $d_e=(k,\ell,e)$, $b_e$ | accepted descriptor of generation $e$; sealed byte word | §4.3 / §5.1 |
| $u$, $\iota$ | call identity; finite completion tag | §5.1 |
| $z=(s,n,h)$ | scalar completion: status, byte count, fold | §5.1 |
| $t_s$, $D_u$, $\mathsf{Rep}_T$ | capture sample, deadline, representability predicate | §4.4 |
| $\mathbb T$, $\mathbb T_d$ | monotonic samples; durations | §4.4 |
| $\Sigma_G$, $\Sigma_H$, $\mathcal P$ | guest/host alphabets; all typed words | §5.1 |
| $B_u(\rho)$ | publication-ordered sealed byte word of call $u$ | §5.1 |
| drained | adopted + read at least once + released | §5.1 |
| $P_1$–$P_7$ | the seven contract predicates | §5.2 |
| blocking-transition set | transitions that could suspend or wake an actor (empty by Theorem 4; measured §7.3) | §5.3 |
| application credit | bound $C_r$ on published-but-unreleased descriptors | §4.3 |
| live (allocation) | from publication transfer until live-to-zero release | §4.3 |
| coordination words | single words of $Q$ carrying registry/ring/credit state | §4.1 (Ext) |
| retained block | every scheduled block; no block-level exclusion exists | §6.2 |
| grid point | one chunk-size and credit combination of the geometry grid | §6.3 (experiment) |
| sign-complete (cell) | all retained block ratios on one side of one | §6.2 (experiment) |
| primary transfer class | the 64-KiB chunk with 16 credits | §6.2 (experiment) |
| uncredited diagnostic | same-seed channel runs with the credit discipline removed | §6.2 (experiment) |
| $\mathsf{Eligible}(\widehat C,G,\mathcal G)$ | printed admission-eligibility predicate | §5.1 |
| request events | $\mathsf{originate}$, $\mathsf{fetch}$, $\mathsf{capture}$ | §5.2 ($P_1$) |
| mediator | trusted host-side runtime of a domain | §4.2 |
| $\mathcal L_{\mathrm{ctr}}$ | the contract language | §5.2 |
| installation | the installed grant table and admitted geometry indexing the contract | §5.2 |
| sharp null | condition labels do not affect block outcomes (relabeling invariance) | §6.2 (experiment) |
| $\rho$ | an observed word/trace | §5.1 |
| $\mathcal V_G(\rho)$ | guest-reachable value vocabulary after admission | §5.3 |
| $\mathsf{Auth}_\rho$, $\mathsf{GraphCap}_\rho$, $\mathsf{PayloadCap}_\rho$ | non-entailment predicates | §5.3 |
| guest, host, window, pipe, TCP (conditions) | the five evaluated conditions | §6.2 (experiment) |

## Rules enforced

1. Terms marked **experiment** may not appear outside Sections 6–7 except
   inside float captions with redefinition.
2. Every float caption redefines each abbreviation and coin it uses (M35).
3. No other abbreviation or coin may appear in the manuscript; the audit
   greps the manuscript against this inventory every round.
