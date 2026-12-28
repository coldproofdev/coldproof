# Coldproof documentation

`coldproof scan` is a read-only audit of Amazon RDS for PostgreSQL and Aurora PostgreSQL. It reports what Extended Support is costing now, what it will cost in the next 90 days, which databases AWS will upgrade on its own schedule, and which major versions each database can move to.

| Page | What it covers |
| --- | --- |
| [Usage](usage.md) | Flags, region selection, output formats, exit codes |
| [Permissions](permissions.md) | The eight IAM actions, what each is for, and what the report looks like when one is denied |
| [States and priority](states-and-priority.md) | How each database is classified and how the ranking is computed |
| [Cost estimates](cost-estimates.md) | The formula, where rates come from, and what each rate label means |
| [Output reference](output-reference.md) | Every table column and JSON field |
| [Limitations](limitations.md) | What the scan does not see or does not model |

These pages describe v0.1.6. The scan makes no write calls and does not connect to any database.
