# Contributing

Use a dedicated branch and PR. Explain scope, threat model changes, test evidence and backward compatibility. Keep inputs synthetic; never commit secrets, operational snapshots or generated build artifacts. Do not weaken validation or release gates to obtain a green CI. Add regression tests for bug fixes, maintain deterministic reports and document model limitations.

Run `python -m pip install .`, `python -m compileall -q src tests scripts`, `python -m unittest discover -s tests -v`. Update README (PT/EN), rules/schema and changelog where applicable. For releases synchronize manifest, package `__version__`, changelog and release notes; preserve all existing tags. Use responsible, respectful communication; report security problems privately.
