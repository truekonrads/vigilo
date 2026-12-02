# Shared ASVS catalogue

`from src.asvs import get_catalogue` is independent of the web API, database,
grey-box runtime and white-box pipeline. It uses only Python's standard library
and bundled package resources; no startup configuration or network is required.

```python
catalogue = get_catalogue("5.0.0")
l2 = catalogue.select(2)  # 253 cumulative L1+L2 requirements, before applicability
requirement = catalogue.get("V3.4.1")
lead = catalogue.mappings_for(requirement.id)
```

`requirements` contains all 345 immutable records, in official source order.
`minimum_level` is the CSV's L column, **not** a simplification of the text:
L1 rows can impose additional conditions at L2/L3. `text` is the entire decoded
CSV field, without stripping, paraphrasing, or Markdown processing. Level 3
selects all rows. Levels must be integers 1–3 (not booleans or strings).
Identifiers must exactly match the CSV (`V3.4.1`, not `3.4.1` or a versioned
alias). Unknown IDs raise `UnknownRequirement`; unsupported versions raise
`UnsupportedVersion`. Corrupt data raises `CatalogueIntegrityError`.

Mappings are a deliberately small reviewed allowlist of existing method IDs.
They describe partial evidence only, with explicit scope and limitations.
They have no verdict field, no execution logic, and no route to infer a pass,
failure, applicability, or coverage from method availability or completion.
Every other requirement explicitly returns `unsupported` and an empty method
tuple; it must remain visible for manual verification/additional tooling.
No white-box stage or free-form agent has been treated as an ASVS verifier.
Before adding mappings, read the registered handler and compare **all** clauses.
Review basis for the current 35 associations: the header/cookie and six policy
registrations in `src/greybox_web/tools/__init__.py`, their handlers in that
directory and the corresponding secure/vulnerable fixture tests. All associations
remain partial. Federation associations explicitly refer to a local adapter,
not generic production protocol support.

The ASVS-06 response analyzers add requirement-labelled rows inside tool
observations, **not** accepted ASVS results. Invalid observed minima can be
labelled `fail`; otherwise rows remain `inconclusive` because other responses,
source trust and owner policy are not established. The complete snapshot/review
workflow is unchanged. See [policy interpretation](../../docs/assessment-options.md#header-and-cookie-policy-evidence).

Active ASVS-07–12 instruments require separately accepted, snapshot-bound owner
JSON policy. The supervisor resolves the inspected checksum before execution;
scope/activity/identity guards still apply. Completed observations are inspectable,
checksummed evidence, not automatic results. See the [operator workflow and limits](../../docs/assessment-options.md#reviewed-active-verification-policies)
and [API contract](api.md#active-policy-observations).

## Source, integrity and licensing

ASVS 5.0.0 (May 2025), Copyright © 2008–2025 The OWASP Foundation.
Requirements are reproduced **unchanged** from the official English CSV:

- Repository: <https://github.com/OWASP/ASVS>
- Actual release tag: [`v5.0.0_release`](https://github.com/OWASP/ASVS/tree/v5.0.0_release)
  (not the similarly named `v5.0.0` branch).
- Tag commit: `5cf9b032440be53ce345ab3c130fda46ba1ce7a2`.
- [Pinned CSV source](https://raw.githubusercontent.com/OWASP/ASVS/5cf9b032440be53ce345ab3c130fda46ba1ce7a2/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv).
- SHA-256 of unmodified bytes:
  `98c8fe911b9edb403af8ee05d3ce8201ecac2659e313b053890a62847cdcf680`.
- Licence: [Creative Commons Attribution-ShareAlike 4.0 International](https://creativecommons.org/licenses/by-sa/4.0/).
  Full upstream licence is bundled as `data/LICENSE-ASVS.md`.
- [Upstream copyright and attribution](https://github.com/OWASP/ASVS/blob/5cf9b032440be53ce345ab3c130fda46ba1ce7a2/5.0/en/0x01-Frontispiece.md).

The third-party requirement text remains under CC-BY-SA-4.0, separate from
Vigilo's code licence. Communicate these terms and attribution on redistribution.
Vigilo's advisory method associations are additional metadata, not changes to
the standard and not an OWASP certification or endorsement.
