# Round 01 — PDF-only reviewer A

- PDF SHA-256 verified: `b8c70ce0d98ca768a6e38e377302a4093dfad1c8066b9e8f86c307026353ebce`
- All eight pages reread; no material other than the immutable PDF was used.

1. **Title — Minor Revision.** Location: p. 1, title. Premise: the title should name the domains actually related by the paper's evidence. Reproducible failure chain: the title directly pairs “Network Transfer Volume” and “Storage Placement”; pp. 4–5, Section IV-B says the measured values are per-connection application bytes, exclude protocol/link traffic, are non-additive with Connected's network-transfer total, and support no inference about it; pp. 6–7, Section VI says both copies remain fixed and no placement, provisioning, or migration occurs. The experiment therefore separates its application-byte accounting from each predecessor domain, rather than empirically separating network-transfer volume from storage placement.
2. **Abstract — Accept.**
3. **Core claim — Accept.**
4. **Contributions — Accept.**
5. **Experimental question — Accept.**
6. **Design — Accept.**
7. **Controls — Accept.**
8. **Decision rule — Accept.**
9. **Result evidence — Accept.**
10. **Related work — Accept.**
11. **Conclusion — Accept.**
12. **Figure 1 — Accept.**
13. **Table I — Accept.**
14. **Table II — Accept.**
15. **Table III — Accept.**
16. **Table IV — Accept.**
17. **Table V — Accept.**
18. **Format — Minor Revision.** Location: p. 1, funding footnote below the Abstract/Index Terms block. Premise: final front matter should be typographically complete. Reproducible counterexample: the rendered text contains `IITP(Institute` and `government(Ministry` without intervening spaces; both defects are visible directly on p. 1.
19. **Readability — Minor Revision.** Location: p. 1, Abstract and Section I; p. 2, Section I contribution lead-in; p. 5, Section V; p. 7, Sections VII–VIII. Premise: each section should add a distinct argumentative step rather than substantially repeat the same scope block. Reproducible failure chain: the 31,788,301,041/6,966,888-byte pattern, fixed-copy limitation, non-additivity disclaimer, and no-predecessor-inference boundary recur across these locations; following them in page order shows multiple near-equivalent restatements, which makes the unique contribution of Sections V and VII harder to isolate.
