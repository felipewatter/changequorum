# ChangeQuorum

Offline operational change safety gate for IT operations, SRE and DevSecOps. [Detailed Portuguese README](README.md) · [Input schema](docs/SCHEMA.md) · [Threat model](docs/THREAT_MODEL.md)

[![CI](https://github.com/felipewatter/changequorum/actions/workflows/ci.yml/badge.svg)](https://github.com/felipewatter/changequorum/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/felipewatter/changequorum)](https://github.com/felipewatter/changequorum/releases)

**Experimental, not independently audited.** This tool evaluates a declared model, not real infrastructure. It never executes changes, contacts services, or validates human approval. It is not a distributed-consensus simulator or a guarantee of availability.

## Features

- Half-open UTC intervals and pessimistic rollback reservations.
- Independent minimum available-member and failure-domain thresholds; existing unavailable members are included.
- Mandatory service dependency DAG and transitive impact propagation.
- Maintenance window union, scoped freezes, shared-asset collisions, operator capacity and change prerequisites.
- Exact event sweep, deterministic findings, bounded strict JSON, SHA-256 fingerprints.
- Audit all findings or compare against a baseline using the same independent policy; new uncovered time or increased deficit is a regression.
- Text, JSON and SARIF 2.1.0; no external runtime dependencies.

## Quick start

Python 3.11+; install from source (PyPI publication is not assumed).

```bash
python -m pip install .
changequorum --version
changequorum audit --policy examples/policy.json --plan examples/baseline.json
changequorum compare --policy examples/policy.json --baseline examples/baseline.json --plan examples/candidate.json --format json
```

The healthy synthetic plan returns 0 and zero findings. The candidate returns 1 and nine findings spanning all eight rule types. Exit 2 means malformed input, incomplete analysis or operational error; never treat it as safe. `--fail-on none` is diagnostic, and compare does not block identical preexisting findings. Run audit when all risks must be removed.

| Rule | Severity | Meaning |
|---|---|---|
| CQ001 | Critical | Member quorum loss |
| CQ002 | Critical | Failure-domain quorum loss |
| CQ003 | Critical | Required service unavailable |
| CQ004 | High | Outside maintenance windows |
| CQ005 | Critical | Freeze intersection |
| CQ006 | High | Shared asset collision |
| CQ007 | High | Owner parallelism exceeded |
| CQ008 | High | Prerequisite reservation not finished |

## Tests and publishing

```bash
python -m compileall -q src tests scripts
python -m unittest discover -s tests -v
python -m pip wheel --no-deps . -w dist
```

CI is configured for three operating systems and Python 3.11–3.13. Release publication is gated by the exact tested main SHA and matching package version, using pinned actions, wheel/sdist and SHA-256 checksums. Check GitHub for actual CI and release status; no remote execution is inferred from local tests.

## Scope and security

Every affected member is considered down for its entire reservation; no live health checks, capacity or consensus model, no recurring local-time calendars, no CMDB integration. A false policy can produce a false answer. Protect policy and baseline separately. Report IDs can be sensitive. Do not publish production inventory. See [security](SECURITY.md), [contribution guidelines](CONTRIBUTING.md) and [license](LICENSE).
