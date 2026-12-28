# States and priority

Each database gets one state, one priority tier and a numeric score. The report is sorted by score, highest first. Ties are broken by identifier.

## Inputs

- **Support dates** for the database's engine and major version: the end of standard support and the start of Extended Support year three. Year three is taken as two years after Extended Support starts.
- **The Extended Support setting** on the instance or cluster (`EngineLifecycleSupport`). `open-source-rds-extended-support` means the database will be enrolled and charged when standard support ends. `open-source-rds-extended-support-disabled` means AWS will upgrade it to a newer major version instead. An empty value is treated as enabled.
- **Recent events.** RDS events from the last 14 days that describe a failed major upgrade.
- **A pending engine version**, if a major upgrade is queued for the maintenance window.

"Days until" figures are rounded up to whole days.

## States

| State | Meaning |
| --- | --- |
| `FAILED_AUTO_UPGRADE` | Past the end of standard support, enrolled in Extended Support, and a recent event says in its text that an automatic major upgrade failed. Being charged now. AWS's documented events do not currently say this, so expect the next state instead |
| `EXTENDED_SUPPORT_UPGRADE_FAILED` | Past the end of standard support, enrolled in Extended Support, and a recent event describes a failed major upgrade. Being charged now. This is the state a failed AWS forced upgrade produces in practice |
| `DISABLED_UPGRADE_PENDING` | Extended Support is disabled and standard support has ended or ends within 14 days. AWS's forced upgrade is due |
| `DISABLED_APPROACHING_EOL` | Extended Support is disabled and standard support ends within 180 days |
| `ENABLED_IN_EXTENDED_SUPPORT` | Past the end of standard support and enrolled. Being charged now |
| `ENABLED_APPROACHING_EOL` | Enrolled, and standard support ends within 180 days. Charges start on that date |
| `STANDARD_SUPPORT` | More than 180 days of standard support left |
| `LIFECYCLE_UNKNOWN` | No support dates could be found for this major version. Excluded from cost totals, which are then marked incomplete |

### How failed upgrades are recognised

An event counts as a failed major upgrade when its message mentions an upgrade, is not only about a minor version, and contains a failure phrase such as "failed", "rolled back", "cannot be upgraded" or a non-zero error count.

The matching is tested against the event messages AWS documents, and against one observed live in December 2026 from a PostgreSQL 13 upgrade blocked by a `regproc` column:

```
Database instance is in a state that cannot be upgraded: Postgres cluster is in a state where pg_upgrade can not be completed successfully.
```

### Who started the upgrade

AWS documents that when its forced upgrade fails, it rolls the database back, switches Extended Support on, and charges until you upgrade. It does not retry. But no documented RDS event says whether AWS or a user started an upgrade, so the scan cannot read that from the event.

`recent_upgrade_failure_origin` reports only what the event text states: `manual`, `automatic`, or `unknown`. For real events it is `unknown`.

When the origin is `unknown`, the scan makes one inference from timing. AWS says the forced upgrade happens on or shortly after the end of standard support. If the failure happened within 30 days after that date, the row gets `recent_upgrade_failure_origin_inferred: "likely_automatic"`, and the state summary says the origin was inferred. The state stays `EXTENDED_SUPPORT_UPGRADE_FAILED`.

The inference can be wrong. Your own failed attempt in those 30 days looks identical. Check CloudTrail for a `ModifyDBInstance` call if you need to be sure.

## Priority tiers

| Tier | States |
| --- | --- |
| `P0-CRITICAL` | `FAILED_AUTO_UPGRADE`, `EXTENDED_SUPPORT_UPGRADE_FAILED`, `DISABLED_UPGRADE_PENDING`, and `DISABLED_APPROACHING_EOL` with 90 days or fewer left |
| `P1-HIGH` | `ENABLED_IN_EXTENDED_SUPPORT`, and `ENABLED_APPROACHING_EOL` with 90 days or fewer left |
| `P2-MEDIUM` | `ENABLED_APPROACHING_EOL` and `DISABLED_APPROACHING_EOL` with more than 90 days left, and `LIFECYCLE_UNKNOWN` |
| `P3-LOW` | `STANDARD_SUPPORT` |

## Score

The score starts from the state and adds modifiers. Dollar amounts are monthly.

| State | Base score |
| --- | --- |
| `FAILED_AUTO_UPGRADE` | 10,000 + active cost |
| `EXTENDED_SUPPORT_UPGRADE_FAILED` | 9,500 + active cost |
| `DISABLED_UPGRADE_PENDING` | 9,000 |
| `DISABLED_APPROACHING_EOL` | 7,500 with 90 days or fewer left, otherwise 2,000 |
| `ENABLED_IN_EXTENDED_SUPPORT` | 5,000 + active cost. If year three starts within 90 days, add 800 + the increase |
| `ENABLED_APPROACHING_EOL` | 2,500 + projected cost + 15 for each day closer than 180 |
| `LIFECYCLE_UNKNOWN` | 2,200 + projected cost |
| `STANDARD_SUPPORT` | 100 minus a tenth of the days left, never below 0 |

| Modifier | Added |
| --- | --- |
| A major upgrade is queued (not applied to `DISABLED_UPGRADE_PENDING`) | 300 |
| A recent upgrade failed while still in standard support | 500 |
| A non-default parameter group is attached | 150 |
| The database has read replicas | 100 |

Every contribution is listed in `priority_reasons` in the JSON output, so a ranking can be explained row by row.

### Worked example

An enrolled PostgreSQL 12 instance costs $584.00 a month now. Year three starts in 76 days and adds $584.00. It has a custom parameter group.

5,000 + 584.00 + 800 + 584.00 + 150 = **7,118.00**, tier `P1-HIGH`.

## What the ranking is not

The score orders databases by cost and by how soon AWS acts. It knows nothing about how hard a given upgrade will be: schema, extensions, replication slots and application compatibility are outside what a read-only API scan can see.
