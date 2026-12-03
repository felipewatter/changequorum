# Finding rules

All intervals are half-open UTC. Evidence is sorted, deduplicated. `deficit` is positive and rule-specific.

| Rule | Subject identity | Deficit | Evidence |
|---|---|---|---|
| CQ001 | service | minimum members minus available members | direct active changes plus `initial:asset` |
| CQ002 | service | minimum domains minus available distinct domains | same as CQ001 |
| CQ003 | service | count of unavailable immediate mandatory dependencies | dependency IDs |
| CQ004 | change, service | 1 | change ID, uncovered intervals |
| CQ005 | change, service, freeze | 1 | change ID |
| CQ006 | asset | active reservations minus one | active change IDs |
| CQ007 | owner | parallel reservations minus limit | active change IDs |
| CQ008 | change, prerequisite | 1 | both change IDs |

CQ001–003 and CQ005 are critical; CQ004 and CQ006–008 high. CQ004 checks union coverage; a gap of one second is a finding. CQ005 propagates freeze impact even when availability remains above quorum. CQ008 covers the portion of the dependent reservation before prerequisite completion, including a prerequisite scheduled later.

Compare is not a full safety check: matching baseline intervals with equal or greater deficit are excluded. A changed cause at unchanged risk may be excluded. Use audit to enforce an absolute policy. No automatic exception or bypass mechanism exists beyond the explicit diagnostic `--fail-on none`.
