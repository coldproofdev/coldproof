# Permissions

`coldproof scan` calls eight read-only AWS actions. It needs no write, snapshot or data-plane permission, and it never opens a connection to a database.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "rds:DescribeDBInstances",
        "rds:DescribeDBClusters",
        "rds:DescribeDBMajorEngineVersions",
        "rds:DescribeDBEngineVersions",
        "rds:DescribeEvents",
        "ec2:DescribeRegions",
        "pricing:GetProducts",
        "cloudwatch:GetMetricStatistics"
      ],
      "Resource": "*"
    }
  ]
}
```

Eight actions is not eight requests. Listing calls are paginated, most are made once per region, and the CloudWatch call is made once per Aurora Serverless v2 instance.

## What each action is for, and what happens without it

| Action | Used for | If it is denied |
| --- | --- | --- |
| `rds:DescribeDBInstances` | The inventory of instances | The scan stops with exit code 1 |
| `rds:DescribeDBClusters` | The inventory of Aurora and Multi-AZ DB clusters | The scan stops with exit code 1 |
| `rds:DescribeDBMajorEngineVersions` | Support end dates for each major version | The scan uses a built-in calendar for PostgreSQL 11 to 18. `lifecycles` coverage reads `fallback` or `partial_fallback`. A major version outside the calendar becomes `LIFECYCLE_UNKNOWN`, totals are marked incomplete, and the exit code is 2 |
| `rds:DescribeDBEngineVersions` | Valid major upgrade targets for each exact minor version | The `TARGETS` column reads `unknown`. `engine_versions` coverage reads `missing` or `partial`. Exit code 2 |
| `rds:DescribeEvents` | Failed major upgrades in the last 14 days | Failed upgrades cannot be detected, so a database that would be `EXTENDED_SUPPORT_UPGRADE_FAILED` is reported in a lower state. `events` coverage reads `missing` or `partial`, and the summary line is marked incomplete. Exit code 2 |
| `ec2:DescribeRegions` | `--all-regions` only | With `--all-regions`, the scan stops with exit code 1. Not called otherwise |
| `pricing:GetProducts` | Regional Extended Support rates | The scan uses US baseline rates and adds a warning. `RATE SRC` reads `us-fallback`. Pass `--offline-rates` to skip the call on purpose |
| `cloudwatch:GetMetricStatistics` | Seven-day average capacity of each Aurora Serverless v2 instance | The scan uses the cluster's minimum capacity instead, or 0.5 ACU if none is set. `acu_source` in JSON records which, and a warning names each instance affected |

The Price List API is always called in `us-east-1`, whichever regions you scan.

## A narrower policy

If you never use `--all-regions`, drop `ec2:DescribeRegions`. If you always pass `--offline-rates`, drop `pricing:GetProducts`. If you have no Aurora Serverless v2, `cloudwatch:GetMetricStatistics` is never called.
