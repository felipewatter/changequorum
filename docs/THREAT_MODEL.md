# Threat model

## Assets and trust boundaries

Trusted: operator-reviewed policy, baseline provenance, execution host, installed package and current inventory assumptions. Untrusted: candidate JSON and any imported evidence before validation. Reports are sensitive operational metadata. The engine is local and does not authenticate input authors.

| Threat | Control | Residual risk |
|---|---|---|
| Input tampering, extra fields, duplicate keys | strict schema, IDs and references | attacker controlling policy can still falsify evidence |
| Cycles / invalid references | DAG and reference validation | missing real-world dependencies cannot be inferred |
| Overlapping maintenance or correlated failures | event sweep, asset set, domain quorum, rollback reservation | domains and downtime estimates are operator-declared |
| Resource exhaustion | size, cardinality, relationship, finding, evidence and comparison budgets | bounded inputs still need CPU/memory; no hostile multi-tenant service |
| JSON path or terminal injection | IDs limited to ASCII, generic errors, no execution | operator controls filesystem path; final symlinks refused but no filesystem sandbox |
| Hidden regression via shifted schedules | time-interval subtraction and deficit comparison | changed causality at equal risk is not treated as new |
| Pipeline compromise | read-only CI, SHA-pinned actions, release job only after all matrix jobs, exact current main SHA | platform administrators and dependencies remain trusted |
| Data leakage | no network, no raw JSON/errors in reports | IDs may reveal architecture; sanitize output |

## Non-goals

No exploitation, scanning, live network access, automated change execution, credential storage, IAM authorization, cryptographic approval or consensus simulation. This is an advisory policy gate, not a safety certification. Validate failover in a test environment, review rollback plans, and consult service owners. Treat exit 2 as blocked/inconclusive. No independent audit has been performed.
