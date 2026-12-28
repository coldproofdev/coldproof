# Usage

```bash
coldproof scan [flags]
```

## Flags

| Flag | Default | Meaning |
| --- | --- | --- |
| `--regions` | see below | Comma-separated regions to scan. Repeated names are scanned once |
| `--all-regions` | off | Scan every region enabled for the account. Needs `ec2:DescribeRegions` |
| `--profile` | none | AWS shared config profile. Without it, the standard credential chain applies |
| `--format` | `table` | `table` or `json` |
| `--out` | stdout | Write the report to this file |
| `--offline-rates` | off | Skip the AWS Price List API and use the built-in US baseline rates |
| `--allow-incomplete` | off | Exit 0 even when the report is incomplete |

Region selection, in order: `--regions` if given, otherwise `--all-regions` if set, otherwise the region in your AWS configuration, otherwise `us-east-1`.

## Examples

```bash
# Two regions, table to the terminal
coldproof scan --regions us-east-1,us-west-2

# Every enabled region, JSON to a file
coldproof scan --all-regions --format json --out scan-report.json

# No pricing permission
coldproof scan --regions eu-west-1 --offline-rates
```

The report lists database identifiers, engine versions and parameter group names. In CI, write it to a file with `--out` instead of printing it into job logs that others can read.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | A report was written and nothing is missing from it |
| 1 | No report. Credentials could not be loaded, a region's instance or cluster listing failed, region discovery failed, or the output could not be written |
| 2 | A report was written, but something is missing from it. The reason is printed to stderr |

The report is incomplete, and the exit code is 2, when any of these is true:

- failed-upgrade events could not be fully read in a region (`events` is `missing` or `partial`)
- upgrade targets could not be fully read in a region (`engine_versions` is `missing` or `partial`)
- a database runs a major version with no known support dates (`LIFECYCLE_UNKNOWN`)

The same gaps are flagged inside the report: in `region_coverage`, `warnings` and `incomplete_totals` in JSON, and in the "Degraded Metadata Coverage" and "Warnings" blocks and `[INCOMPLETE: ...]` markers in the table.

Pass `--allow-incomplete` to get exit code 0 in these cases, for example when you have chosen not to grant `rds:DescribeEvents`.

A fallback that still produces a figure does not change the exit code. Baseline rates, the built-in support calendar and minimum-capacity estimates for Serverless v2 each add a warning instead. See [Permissions](permissions.md) for what each one changes.

## What gets scanned

Every DB instance and DB cluster in the selected regions whose engine is `postgres` or `aurora-postgresql`. Other engines are skipped. Each of these is one row:

- a standalone RDS instance, including each read replica
- an Aurora cluster, with all of its member instances
- an RDS Multi-AZ DB cluster, with all of its member instances
