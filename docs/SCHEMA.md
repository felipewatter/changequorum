# Schema v1

Files are strict UTF-8 JSON, max 1 MiB per file. No duplicate keys, floats, NaN, infinity, unknown fields, missing fields or booleans masquerading as integers. Arrays of IDs are unique. IDs are ASCII `[A-Za-z0-9][A-Za-z0-9_.-]{0,63}`. Time uses exact `YYYY-MM-DDTHH:MM:SSZ`, no leap seconds, offsets or fractions. Intervals are half-open `[start,end)`, positive duration. Horizon is at most 31 days.

## Policy (trusted independently)

| Field | Type / constraint |
|---|---|
| schema_version | integer 1 |
| horizon | object `{start,end}` |
| assets | 1–256 objects: `id`, `domain` (ID), `initially_down` (boolean) |
| services | 1–128 objects, described below |
| owners | 1–256 objects: `id`, `max_parallel` (1–256) |
| freezes | 0–256 objects: `id`, `services` (nonempty IDs), `start`, `end` |

Each service: `id`, `members` (1–256 known assets), `requires` (0–128 known services), `min_available` (1..member count), `min_domains` (1..distinct domain count), `windows` (1–256 intervals within horizon). Every asset must belong to at least one service; sharing across services is allowed. Service IDs, asset IDs, owners and freezes are unique within their respective collections. All service dependencies are mandatory; cycles are invalid. The sum of member/dependency/window references across services is limited to 4,096. Freeze IDs and targets are explicit; no wildcard. If an operator wants no scheduled changes in a period, use freezes or windows not covering that period. Windows must be nonempty.

## Plan

`schema_version`: integer 1; `changes`: array of 0–256 objects. A change has `id`, `owner` (known), `assets` (nonempty unique known IDs), `start`, `end`, `rollback_minutes` (0–1440), `requires` (known change IDs in same plan). Reserve `[start,end+rollback_minutes)`, within horizon. Total asset/prerequisite relations <=4,096; prerequisite cycles invalid. A prerequisite must finish its full reservation before the dependent starts. There is no implicit predecessor in a previous plan.

## Output

JSON: `schema_version`, `mode`, `horizon`, `threshold`, `gate`, `finding_count`, `findings`; compare additionally has baseline/candidate counts. Each finding has `rule`, `severity`, `message`, `subject` (ordered ID tuple), `interval`, `deficit`, `evidence` (sorted identifiers), `fingerprint`. A finding's fingerprint is SHA-256 of compact JSON `[rule,subject]`, not a digital signature. One identity may have multiple intervals. `initial:ID` evidence marks preexisting downtime. CQ003 evidence is immediate failed dependency IDs. Reports can expose internal identifiers; protect them.

Limits: 12,000 raw findings and 100,000 evidence identifiers per audit/regression result, 2,000,000 candidate/baseline comparisons. Exceeding a budget raises exit 2, never a clean result. Inputs must be local regular files; final symlinks are refused. Do not expose the CLI as a service accepting arbitrary filesystem paths.
