# Output reference

## Table

The table has a header, a summary, a ranked list, notes, and two optional blocks.

### Summary lines

| Line | Source |
| --- | --- |
| Active Extended Support burn | Sum of `active_monthly_usd`, and of `active_annual_usd`, across all rows |
| Additional burn starting <=90 days | Sum of `upcoming_90d_delta_monthly_usd`: new enrollments and year-three increases due within 90 days |
| Forced AWS auto-upgrade exposure | Count of rows in `DISABLED_UPGRADE_PENDING` or `DISABLED_APPROACHING_EOL` |
| Upgrade failures in Ext. Support | Count of rows in `EXTENDED_SUPPORT_UPGRADE_FAILED` or `FAILED_AUTO_UPGRADE`. In brackets: how many were likely the AWS forced upgrade (inferred from timing), how many RDS stated were automatic, and the count of all rows with a recent failed major upgrade. The first two appear only when non-zero |

`[INCOMPLETE: ...]` on a line means the figure may be understated. The reason follows the colon.

### Columns

| Column | Meaning |
| --- | --- |
| `RANK` | Position by priority score |
| `PRIORITY` | Tier, `P0-CRITICAL` to `P3-LOW` |
| `REGION` | AWS region |
| `IDENTIFIER` | DB instance or cluster identifier |
| `ENGINE` | Engine and exact version |
| `STATE` | See [States and priority](states-and-priority.md) |
| `ACTIVE/MO` | Estimated surcharge being incurred now, per month |
| `PROJ YR1-2/MO` | Monthly cost at the years 1–2 rate. A `*` means conditional: charged only if AWS's automatic upgrade fails |
| `RATE SRC` | `price-list`, `partial-fallback` or `us-fallback`. See [Cost estimates](cost-estimates.md) |
| `CUSTOM PG` | `yes` if any attached parameter group is not a `default.` group |
| `TARGETS` | Newest minor of each major version this exact version can upgrade to. `none` if AWS lists no major target, `unknown` if the lookup failed |

### Optional blocks

- **Degraded Metadata Coverage** appears when any region's events, lifecycles or engine versions lookup was not complete.
- **Warnings** lists every warning, wrapped to the terminal.

## JSON

### Top level

| Field | Type | Meaning |
| --- | --- | --- |
| `generated_at` | timestamp | When the scan ran, UTC |
| `regions_scanned` | string[] | Regions, deduplicated |
| `region_coverage` | object[] | Per-region lookup status, below |
| `total_targets` | int | Number of findings |
| `incomplete_totals` | bool | True if any finding is `LIFECYCLE_UNKNOWN` |
| `unknown_lifecycle_count` | int | How many |
| `active_monthly_burn_usd` | number | Sum of active monthly cost |
| `active_annual_burn_usd` | number | Sum of active annual cost |
| `upcoming_90d_monthly_usd` | number | Sum of upcoming monthly increases |
| `forced_upgrade_risk_count` | int | Rows with Extended Support disabled and 180 days or fewer left, or past the end of standard support |
| `failed_auto_upgrade_count` | int | Rows in `FAILED_AUTO_UPGRADE`. Zero unless an RDS event text says the upgrade was automatic |
| `recent_upgrade_failure_count` | int | Rows with any recent failed major upgrade |
| `extended_support_upgrade_failure_count` | int | Rows in `EXTENDED_SUPPORT_UPGRADE_FAILED` or `FAILED_AUTO_UPGRADE` |
| `inferred_auto_upgrade_failure_count` | int | Rows with `recent_upgrade_failure_origin_inferred` set |
| `findings` | object[] | One per database, ranked |
| `warnings` | string[] | Deduplicated. Omitted when empty |

### `region_coverage[]`

| Field | Values |
| --- | --- |
| `region` | Region name |
| `events` | `complete`, `partial`, `missing` |
| `lifecycles` | `complete`, `partial_fallback`, `fallback` |
| `engine_versions` | `complete`, `partial`, `missing` |

### `findings[]`

**Ranking**

| Field | Type | Meaning |
| --- | --- | --- |
| `priority_rank` | int | 1 is first |
| `priority_tier` | string | `P0-CRITICAL`, `P1-HIGH`, `P2-MEDIUM`, `P3-LOW` |
| `priority_score` | number | See [States and priority](states-and-priority.md) |
| `priority_reasons` | string[] | One entry per contribution to the score |

**Identity and shape**

| Field | Type | Meaning |
| --- | --- | --- |
| `region` | string | |
| `identifier` | string | Instance or cluster identifier |
| `resource_kind` | string | `rds-instance`, `aurora-cluster`, `rds-multiaz-cluster` |
| `engine` | string | `postgres` or `aurora-postgresql` |
| `engine_version` | string | Exact version |
| `major_version` | string | |
| `instance_class_summary` | string | The class, or `2xdb.r6g.large,1xdb.serverless` style for clusters |
| `multi_az` | bool | For clusters, true when there is more than one billed node |
| `billed_node_count` | int | Nodes counted for cost |
| `total_billed_vcpus` | int | Omitted when zero |
| `total_estimated_acus` | number | Serverless v2 only. Omitted when zero |
| `acu_source` | string | `cloudwatch_7d_instance_avg`, `cluster_min_acu_fallback`, `default_0.5_acu_fallback`. For a cluster this is the source used for its first serverless member |

**Lifecycle**

| Field | Type | Meaning |
| --- | --- | --- |
| `engine_lifecycle_support` | string | The setting on the resource. Empty is reported as `open-source-rds-extended-support` |
| `state` | string | |
| `state_summary` | string | One-sentence explanation |
| `standard_support_end` | timestamp | Omitted when unknown |
| `days_until_standard_eol` | int | Rounded up. Negative once past. 0 when the date is unknown |
| `year_3_support_start` | timestamp | Omitted when unknown |
| `days_until_year_3` | int | Rounded up. Omitted when zero |

**Cost**

| Field | Type | Meaning |
| --- | --- | --- |
| `active_monthly_usd` | number | Being incurred now |
| `active_annual_usd` | number | `active_monthly_usd` × 12 |
| `projected_yr1_2_monthly_usd` | number | Monthly cost at the years 1–2 rate |
| `projected_yr3_monthly_usd` | number | Monthly cost at the year 3 rate |
| `upcoming_90d_delta_monthly_usd` | number | Increase due within 90 days |
| `exposure_condition` | string | `active`, `projected_at_eol`, `conditional_if_auto_upgrade_fails`, `unknown_lifecycle` |
| `rate_source` | string | `aws_price_list_api`, `partial_price_list_api`, `baseline_fallback` |
| `rate_provenance` | object | Below |

**Upgrade context**

| Field | Type | Meaning |
| --- | --- | --- |
| `custom_parameter_group` | bool | |
| `parameter_group_names` | string[] | For a cluster, the cluster parameter group only |
| `read_replica_count` | int | |
| `pending_engine_version` | string | A queued version change, if any |
| `recent_failed_upgrade_event` | string | The RDS event message |
| `recent_failed_upgrade_at` | timestamp | When RDS recorded that event |
| `recent_upgrade_failure_origin` | string | `automatic`, `manual` or `unknown`, from the event text only. Real RDS events give `unknown` |
| `recent_upgrade_failure_origin_inferred` | string | `likely_automatic` when the origin is `unknown` and the failure was within 30 days after standard support ended. Omitted otherwise. See [States and priority](states-and-priority.md#who-started-the-upgrade) |
| `target_eligibility_known` | bool | False when the engine-version lookup did not cover this version |
| `valid_major_targets` | string[] | Newest minor of each reachable major version |
| `rehearsal_supported` | bool | True for `rds-instance`. Marks the planned scope of a later release and has no effect in v0.1 |

### `rate_provenance`

Four rates, each with three fields. `<rate>` is one of `year_1_2_vcpu`, `year_3_vcpu`, `year_1_2_acu`, `year_3_acu`.

| Field | Values |
| --- | --- |
| `<rate>_source` | `aws_price_list_api` or `baseline_fallback` |
| `<rate>_usagetype` | The AWS usage type matched. Omitted for baseline |
| `<rate>_match` | `exact_major`, `cross_major_proxy`, `baseline_fallback` |

## Stability

Field names and values may change before 1.0. If you parse the JSON, pin the version you install.
