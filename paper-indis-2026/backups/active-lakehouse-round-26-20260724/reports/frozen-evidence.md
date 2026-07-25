# Frozen evidence

## Freeze identity

- Freeze time: `2026-07-22T17:05:54Z`
- PDF: `main.pdf`
- PDF SHA-256: `b8c70ce0d98ca768a6e38e377302a4093dfad1c8066b9e8f86c307026353ebce`
- TeX SHA-256: `c521e678a3db5974063d0a2772f120c7d7e2f28f30ebcfb2928c43a46c45bf61`
- Bibliography SHA-256: `ad0baca59c6e8767e8a439b1b7e13bb6a0ec7750ba192929abdf1f2ac92e64b0`
- Nomenclature SHA-256: `a7b6ce6b1ec71dbd8ff19ad057238fcead01165b1cdcf151ccf4ba16c5d213d0`
- Guideline SHA-256: `4e6f728d2db48557d202c922418051c54226ccc632b35a011548ba685ed64647`

## Render and source checks

- Eight letter-size pages; one 291-word abstract paragraph; 24 rendered references.
- All fonts are embedded Type 1.
- No Overfull box, undefined reference, or LaTeX warning; underfull diagnostics were visually checked and cause no collision or clipping.
- All eight pages were rendered and read top-to-bottom; the dense environment/result page was also inspected at higher resolution.
- Author, affiliation, corresponding-author, and funding extract SHA-256: `3b814048cc1028bb0bc54c6a06744e537f8616d8d72071896b2b534b40261e44`, identical to the preserved extract.
- Connectable PDF SHA-256: `072e91896d389c05c3c9ef5fe68bbd6fb468e535e939dd28339ef058ab818dcd`.
- Connected PDF SHA-256: `e31f7001a49a0c321bd5de1a9044a4b573f9fd1b8ea7923bab05b49510b290fb`.
- Final exact-SHA source gate: Minor 0; Major 0; Reject 0.

## Core experiment

- Session: `indis26-core-oneblock-02`.
- Start: `2026-07-22T14:12:02Z`; campaign completion: `2026-07-22T14:53:15Z`; final validation: `2026-07-22T14:54:33Z`.
- Coding: `0 s`; combined charged preparation, experiment, collection, and validation: `2551 s`; limit: `3600 s`; margin: `1049 s`.
- Frozen executable SHA-256: `9aca3359c962a5bf71e3360e260c1558e8e0fa3b38de5f5898052321f0fb5311`.
- Schedule SHA-256: `9fb7af81b3043a4551cf1beca1912eb666598b80c2d7f7ced26b8af42a721a5f`.
- Physical-role manifest SHA-256: `168f20c585e7a645ec7a78104da5b98a33a2c5f94738fef8115195cd23a08994`.
- Input: `31,788,301,041 B`, SHA-256 `3e8659d6efdf048bca6d682d376c74cf742a43cac66cb2a514241a103284f289`.
- Result oracle: `6,966,888 B`, SHA-256 `256358e3c3faf140412d17fac0ec40981c97301a9a5c54c8a9bc4e238c114aac`; generated before the campaign by a C-locale literal evaluation independent of the frozen executable.
- Frozen order: separate/server; separate/client; local/client; local/server.
- Separate/server: storage--server open with input at both endpoints; server--client open with result at both endpoints.
- Separate/client: both connections open with input at both endpoints.
- Local/client: storage--server not opened with zero associated counters; server--client open with input at both endpoints.
- Local/server: storage--server not opened with zero associated counters; server--client open with result at both endpoints.
- Every opened connection reconciles sender and receiver counts and the applicable digest; no attempt failed, was excluded, or was repeated.

## Supplementary Artifact 1

- Archive SHA-256: `15f5d54ea62344c3e631778341369f4665b0bf139a2e9ddadd7e09aa5a45459e`.
- Clean extraction verified every per-condition `artifacts.sha256` entry.
- The extracted executable, schedule, and manifest reproduced the three frozen hashes above.

## Review threshold at freeze

- PDF-only freeze reviewer A: Major 0; Reject 0.
- PDF-only freeze reviewer B: Major 0; Reject 0.
- Separate predecessor source gate: Minor 0; Major 0; Reject 0.
- Formal consecutive same-SHA count begins at `0/8`; pre-freeze reviews do not count.
- No Git operation was used.
