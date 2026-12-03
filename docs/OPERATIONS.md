# Operational runbook

1. Inventory services, all member assets and independent failure domains. Record outages already known for the horizon. Verify mandatory dependencies with owners. Export sanitized IDs only.
2. Define approved maintenance windows in UTC, freeze periods, minimum availability/domain counts and maximum parallel changes by owner. Protect policy in a reviewed repository or separately controlled location.
3. Establish a reviewed baseline plan, then obtain the candidate schedule and rollback estimates. Convert local calendar times to UTC outside the tool, accounting for timezone rules.
4. Run `audit` on both plans; use `compare` to identify added risks. Keep outputs in protected storage. Investigate CQ001/002/003/005 first. Correct schedules, reserve more resources or obtain an independently reviewed policy change; never treat diagnostics as approval.
5. Re-run against current inventory immediately before the maintenance meeting and again after material changes. The program does not monitor live state, revoke approvals or execute anything.
6. CI: exit 0 indicates no qualifying finding (not proof of safety); 1 indicates gate rejection; 2 indicates incomplete/invalid analysis and must block. Keep `--fail-on high` for ordinary gating. Use a separate audit for preexisting findings.
7. Publication: merge reviewed PR only after required checks; main CI builds and publishes a new SemVer version with checksums. Verify latest tag SHA and checksum after release. Do not move historic tags or publish to PyPI by implication.
