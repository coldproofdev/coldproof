# Cost estimates

Every dollar figure in the report is an estimate of the Extended Support surcharge only. It is not the database's full bill and it is not read from your billing data.

## Formula

```
monthly = (billed vCPUs × rate per vCPU-hour + average ACUs × rate per ACU-hour) × 730
annual  = monthly × 12
```

A month is taken as 730 hours.

## What is counted

| Deployment | Counted as |
| --- | --- |
| RDS instance, Single-AZ | The instance's vCPUs |
| RDS instance, Multi-AZ | Twice the instance's vCPUs, because the standby is billed |
| RDS Multi-AZ DB cluster | The vCPUs of every member. If members are not listed, three times the cluster's instance class |
| Aurora provisioned | The vCPUs of every member instance |
| Aurora Serverless v2 | The average capacity (ACUs) of each serverless member |

vCPUs come from the instance class name: `large` and smaller are 2, `xlarge` is 4, and `Nxlarge` is N × 4. A few older single-vCPU classes are listed explicitly. An unrecognised class is counted as 2 vCPUs with a warning.

Serverless capacity is the mean of hourly `ServerlessDatabaseCapacity` averages over the last seven days, per instance. If CloudWatch returns nothing, the cluster's minimum capacity is used, and failing that 0.5 ACU. The JSON field `acu_source` says which: `cloudwatch_7d_instance_avg`, `cluster_min_acu_fallback` or `default_0.5_acu_fallback`.

## Which rate applies

| Situation | Active cost | Shown as upcoming (next 90 days) |
| --- | --- | --- |
| Enrolled, in years one and two | Years 1–2 rate | The increase to the year-three rate, if year three starts within 90 days |
| Enrolled, in year three | Year 3 rate | Nothing |
| Enrolled, standard support ends within 90 days | Zero | The full years 1–2 cost |
| Extended Support disabled | Zero | Nothing |
| Support dates unknown | Zero, and totals are marked incomplete | Nothing |

`PROJ YR1-2/MO` is what the database would cost per month at the years 1–2 rate, whether or not it is being charged today.

### Conditional exposure

A database with Extended Support disabled is not charged. AWS upgrades it instead. If that automatic upgrade fails, AWS can leave the database on the old version with Extended Support switched on, and charges begin. The report shows the projected figure for these rows with a `*` and leaves it out of every total. In JSON the row has `exposure_condition: "conditional_if_auto_upgrade_fails"`.

## Where rates come from

By default the scan queries the AWS Price List API for the scanned region and looks for Extended Support usage types for the engine. For each of four rates (vCPU and ACU, years 1–2 and year 3) it picks:

1. the usage type for the database's own major version, if AWS publishes one, labelled `exact_major`
2. otherwise the usage type for the highest major version published, labelled `cross_major_proxy`, with a warning naming it
3. otherwise the baseline rate below, labelled `baseline_fallback`

Baseline rates, used when the Price List API is unavailable or `--offline-rates` is set:

| | Years 1–2 | Year 3 |
| --- | --- | --- |
| Per vCPU-hour | $0.100 | $0.200 |
| Per ACU-hour | $0.085 | $0.170 |

These are US list prices. Other regions differ, so treat a fallback figure outside the US as approximate.

### Reading the labels

| Table `RATE SRC` | JSON `rate_source` | Meaning |
| --- | --- | --- |
| `price-list` | `aws_price_list_api` | Every rate this engine needs came from the Price List API |
| `partial-fallback` | `partial_price_list_api` | Some rates came from the API and the rest are baseline |
| `us-fallback` | `baseline_fallback` | All rates are baseline |

`rate_provenance` in JSON gives the source, the matched usage type and the match kind for each of the four rates. ACU rates only count towards the label for Aurora. An RDS row can read `price-list` while its unused ACU entries say `baseline_fallback`.

A `cross_major_proxy` match means the price shown was published for a different major version. Whether AWS charges the same for every major version in a region has not been verified. The warning names the usage type so you can check it against the AWS pricing page.

## Year three

The year-three multiplier in messages ("2x rate") is computed from the two rates in use, not assumed. If a region's year-three rate is not double, the text says so.
