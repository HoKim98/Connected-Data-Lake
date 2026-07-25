# Mechanical Pre-Freeze Gate

This record is completed before, never after, the active PDF freeze. A blank or
failed item prohibits freezing. It is not a review round and does not advance
the consecutive qualifying count.

## Identity

- Candidate source path: `<absolute path>`
- Candidate PDF path: `<absolute path>`
- Gate UTC start: `<YYYY-MM-DDTHH:MM:SSZ>`
- Gate UTC close: `<YYYY-MM-DDTHH:MM:SSZ>`
- Independent result checker: `<identifier>`
- Static auditor: `<identifier>`
- Visual auditor: `<identifier distinct from static auditor>`
- Predecessor-source auditor: `<identifier>`
- Independent charged-work-session auditor:
  `<identifier distinct from the result checker and all other auditors>`

## Charged Work-Session Closure

- Work-session register path:
  `paper-indis-2026/reports/pre-freeze-work-session-register.md`
- Work-session register SHA-256: `<SHA-256>`
- Independent all-session audit report path: `<absolute path>`
- Independent all-session audit report SHA-256: `<SHA-256>`
- [ ] The independent auditor verified every registered session against its
      governing ledger and corresponding numbered modification-history entries.
- [ ] The auditor verified every coding timer start and stop, every coding
      interval, every separately recorded exempt experiment runtime, and the
      absence of hidden coding, debugging, build, or deployment-repair time.
- [ ] Every closed round remained at or below its independent `3600 s` coding,
      modification, and debugging limit.
- [ ] Every implementation artifact is under `contrib/`.
- [ ] Every background handoff records its launching round, and no result was
      polled, collected, reported, interpreted, analyzed, or bound before the
      next round.
- [ ] Every session disposition is evidence-consistent; no discarded, failed,
      access-only, build-only, or analysis-tool session contributes a manuscript
      result.
- [ ] Every campaign round is closed, its final disposition is recorded, and
      the register contains no pending or unopened charged round.
- [ ] The independent all-session audit result is `Pass`.

## Experiment and Result Closure

- [ ] The source-locked pre-registration predates every charged performance
      action.
- [ ] Every Kubernetes access used only `/home/h/.kube/config` with the
      explicitly selected `mobilex` context.
- [ ] Every workload ran on a frozen exact-host A100, A10, storage, or admitted Control Plane node, and no desktop
      node was eligible or used.
- [ ] Every preparation, launch, collection, analysis, and cleanup round closed
      within its own `3600 s` coding, modification, and debugging limit;
      experiment runtime was recorded separately and remained exempt.
- [ ] No new agent action began at or after `3480 s`; the final `120 s` were
      reserved for a safe stop or recorded background handoff.
- [ ] Background execution, if used, continued without active polling in its
      launch round; collection and analysis began only in a later round.
- [ ] The final charged round ended only after raw evidence was collected, the
      30-record completeness check and registered analysis finished for the
      disjoint 12-record core and 18-record practical schedules, and
      isolated-namespace cleanup was requested.
- [ ] The raw matrix has exactly the registered cells in the registered order,
      with no failure, replacement, omission, duplication, or imbalance.
- [ ] The round record, indexed benchmark evidence, cleanup record, and time
      ledger are complete.
- [ ] An independent checker reproduced every statistic, decision, plot
      coordinate, table value, relative difference, and prose binding directly
      from the frozen raw matrix.
- [ ] Every use of “improvement” satisfies the pre-registered decision rule.
- [ ] No rejected, discarded, failed, or placeholder result is present.
- Measurement-matrix SHA-256: `<SHA-256>`
- Independent reproduced-summary SHA-256: `<SHA-256>`
- Result-binding file SHA-256: `<SHA-256>`

## Proposal and Manuscript Closure

- [ ] The experimental proposal and all governing evidence schemas are final.
- [ ] All manuscript result bindings are populated from the independently
      reproduced result and no unresolved macro remains.
- [ ] The exact title, author block, affiliation, correspondence, and funding
      text match their immutable baseline.
- [ ] The paper retains exactly eight major sections, one figure, and five
      tables.
- [ ] The abstract contains 250--300 words and follows problem, prior boundary,
      approach, core result, and contribution order.
- [ ] The introduction lists only demonstrated contributions and contains no
      distinction from prior work.
- [ ] The Background section provides the source-grounded Connectable and
      Connected roles and their independent but complementary relationship
      without positioning the present paper against them.
- [ ] Connectable and Connected terminology, claims, and future-work scope pass
      a final line-by-line audit against the two supplied predecessor PDFs.
- [ ] Related work is current, broad, primary-source grounded, and makes no
      duplicated novelty claim; its terminal network-and-storage taxonomy is
      the sole location for every distinction from prior work.
- [ ] The paper contains no code, file, crate, command-line interface, log
      format, digest, hash, endpoint ledger, source-layout, deployment,
      kubeconfig, PersistentVolumeClaim, or procedure-centered implementation
      detail.
- [ ] `NOMENCLATURE.md` covers every abbreviation, symbol, coin, scope, and
      bibliography-only abbreviation used by the rendered paper.
- [ ] Every nonstandard first use is expanded, and every figure and table
      caption independently defines all visible abbreviations and units.
- [ ] The environment table records the measured hardware, operating system,
      kernel, resources, package versions and licenses, and relevant TCP/HTTP
      and network-path parameters.
- [ ] The environment table records processor and memory resources,
      network-interface model and link rate, route, effective path maximum
      transmission unit, transport and TLS state, congestion control, exact
      package versions, and licenses; it excludes driver and firmware
      identifiers.
- [ ] All claims remain within the measured TPC-H scale-factor-100
      Query-6-derived operation, the frozen Iceberg snapshot and Parquet data,
      the common DataFusion--Iceberg planning boundary, and the disjoint
      two-path core and three-path practical network-measurement boundaries.

## Static PDF Closure

- [ ] The candidate builds without undefined citations, references, macros, or
      missing files.
- [ ] The candidate is exactly eight letter-size pages.
- [ ] It contains exactly one rendered figure and five rendered tables.
- [ ] It has no overfull box, clipped content, missing glyph, or substituted
      bitmap text.
- [ ] Fonts satisfy the venue requirements and every reference is rendered.
- [ ] Table widths fill their declared one- or two-column width.
- [ ] The main network-bandwidth plot is readable without prose and its caption
      defines every visible term, unit, interval, annotation, and decision
      marker.
- [ ] Every displayed statistic, annotation, claim, and conclusion is
      numerically consistent with the independently reproduced result.

## Top-to-Bottom Visual Closure

- [ ] The visual auditor inspected all eight pages in order at full rendered
      resolution.
- [ ] The visual auditor read every paragraph and sentence in order and found
      no difficult or needlessly long expression.
- [ ] The title, abstract, section flow, paragraph lengths, captions, tables,
      plot, references, and final-page balance are readable.
- [ ] No overlap, clipping, collision, orphaned heading, illegible type,
      excessive whitespace, or misleading visual encoding remains.
- [ ] A full-page contact sheet and full-resolution page evidence are retained.

## Freeze Authorization

- [ ] All 114 applicable milestones have a current pre-freeze disposition, with no known
      unresolved manuscript, experiment, static, or visual defect.
- [ ] The work-session register and all-session audit retain the SHA-256 values
      above, and every charged-work-session closure check passed.
- [ ] The active review-attempt protocol and canonical 114-milestone template
      are complete.
- [ ] The pre-freeze candidate backup contains the governing source,
      bibliography, nomenclature, result bindings, evidence records, and exact
      PDF.
- [ ] No work remains that would require changing a PDF byte.

- Authorized PDF SHA-256: `<64 lowercase hexadecimal characters>`
- Authorized PDF byte size: `<integer>`
- Authorized page count: `8`
- Freeze UTC: `<YYYY-MM-DDTHH:MM:SSZ>`
- Frozen evidence path: `<absolute path>`
- Pre-freeze backup path: `<absolute path>`

The freeze is valid only when every checkbox is checked and the PDF SHA-256
recorded above is recomputed after the final copy into its frozen location.
