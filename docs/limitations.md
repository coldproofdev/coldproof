# Limitations

The scan reads AWS control-plane metadata. It does not connect to a database, read your bill, or change anything. That sets what it can and cannot tell you.

## What it does not see

- **Whether an upgrade will succeed.** Schema, extensions, data types, replication slots and application compatibility are invisible to it. The `TARGETS` column says which versions AWS allows, not which will work.
- **What you were actually charged.** Costs are list-price estimates. Discounts, credits and private pricing are not applied.
- **Failed upgrades older than 14 days.** RDS keeps events for 14 days, and the scan reads the last 13 days and 23 hours of them. A database whose upgrade failed a month ago looks the same as one that was simply enrolled.
- **Other engines.** MySQL, MariaDB and the rest are skipped.

## What it simplifies

- **Stopped databases are costed as if running.** The scan does not check instance status.
- **Serverless cost assumes last week repeats.** The estimate uses a seven-day average of capacity. A workload with monthly peaks will differ.
- **vCPUs come from the class name.** The size suffix is mapped to a vCPU count. An unrecognised class is counted as 2 vCPUs, with a warning.
- **Year three is taken as two years after Extended Support starts.**
- **Only the latest failed-upgrade event per database is kept.**
- **Failure detection is text matching** on AWS event messages. It is tested against the messages AWS documents and one observed live. An undocumented wording could be missed or misread.
- **Whether AWS or a user started a failed upgrade is not known.** RDS events do not say. A failure within 30 days after standard support ended is labelled likely automatic, and that label is an inference. `FAILED_AUTO_UPGRADE` needs the event text to say "automatic", which AWS's documented events do not.
- **A cluster's `acu_source` reflects its first serverless member** even if other members used a different source.

## When data is missing

A supporting lookup that fails does not stop the scan. The report is still written, the gap is flagged in `region_coverage`, `warnings` and `incomplete_totals`, and the exit code is 2. See [Usage](usage.md#exit-codes).

If AWS returns no support dates for a major version, the scan falls back to a built-in calendar covering PostgreSQL 11 to 18. That calendar was written from AWS's published release calendars and will go stale if AWS changes a date.

## What has been checked against live AWS

Stated plainly, because most of the logic is covered by unit tests with constructed inputs:

- Live: two Single-AZ RDS PostgreSQL 14 instances in `us-east-1`, one enrolled and one with Extended Support disabled, with live Price List rates.
- Live in December 2026 with v0.1.5: a PostgreSQL 13 instance in Extended Support and a PostgreSQL 14 instance, each with a real failed major upgrade. The first was reported as `EXTENDED_SUPPORT_UPGRADE_FAILED`. Both upgrades were started by a test harness, not by AWS.
- Not yet live: Aurora provisioned, Aurora Serverless v2, Multi-AZ instances, Multi-AZ DB clusters, PostgreSQL 11 and 12, regions outside `us-east-1`, and a failed upgrade that AWS itself started.

If a figure looks wrong for one of the untested shapes, please open an issue with the JSON row.
