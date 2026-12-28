# Coldproof (`coldproof.dev`)

Open-source Go CLI (`Apache-2.0`) for **AWS RDS PostgreSQL and Aurora PostgreSQL** that answers your major-version upgrade exposure and priority questions in one read-only scan:

1. **How much is delaying our upgrade costing (or about to cost)?**
   Calculates active and upcoming 90-day Extended Support exposure across provisioned Single-AZ/Multi-AZ instances (counting billed Multi-AZ standbys), Multi-AZ DB clusters, and per-instance Aurora Serverless v2 ACU usage via the AWS Price List API — including Year-3 (`2x`) rate step-ups and conditional exposure (`*`) on opted-out instances.
2. **Which databases need attention first?**
   Deterministically ranks your fleet across post-EOL failed automatic upgrade rollbacks, recent post-EOL upgrade failures, imminent forced AWS auto-upgrades (`EngineLifecycleSupport=open-source-rds-extended-support-disabled`), custom parameter groups, and read-replica fanout.
3. **What exact target versions are eligible?**
   Queries `DescribeDBMajorEngineVersions` and exact per-minor `DescribeDBEngineVersions` metadata so minor-version upgrade eligibility is preserved without cross-minor guessing.

## Quick Start (`coldproof scan`)

Prebuilt `darwin`, `linux`, and `windows` (`amd64` / `arm64`) binaries with SHA-256 checksums are published on [GitHub Releases](https://github.com/coldproofdev/coldproof/releases), and multi-arch Chainguard (`cgr.dev/chainguard/static`) container images are published to `ghcr.io/coldproofdev/coldproof`.

```bash
# Run via zero-shell Chainguard container image (linux/amd64 & linux/arm64)
docker run --rm \
  -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY -e AWS_SESSION_TOKEN \
  ghcr.io/coldproofdev/coldproof:0.1.5 scan --regions us-east-1,us-west-2

# Download, verify SHA-256 checksum, and extract release binary (macOS or Linux)
OS=$(uname -s | tr '[:upper:]' '[:lower:]') ARCH=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
curl -fsSLO "https://github.com/coldproofdev/coldproof/releases/download/v0.1.5/coldproof_0.1.5_${OS}_${ARCH}.tar.gz" \
  && curl -fsSLO https://github.com/coldproofdev/coldproof/releases/download/v0.1.5/coldproof_0.1.5_checksums.txt \
  && (sha256sum --ignore-missing -c coldproof_0.1.5_checksums.txt 2>/dev/null || shasum -a 256 --ignore-missing -c coldproof_0.1.5_checksums.txt) \
  && tar -xzf "coldproof_0.1.5_${OS}_${ARCH}.tar.gz" coldproof

# Install via Go toolchain (Go 1.25+)
go install github.com/coldproofdev/coldproof/cmd/coldproof@v0.1.5
# or in a local checkout:
go build -o bin/coldproof ./cmd/coldproof

# Audit RDS & Aurora PostgreSQL in specific regions (100% read-only)
coldproof scan --regions us-east-1,us-west-2

# Discover and scan all enabled AWS regions, exporting structured JSON
coldproof scan --all-regions --format json --out scan-report.json
```

## Minimal Read-Only IAM Policy (`coldproof scan`)

`coldproof scan` requires zero data-plane, snapshot, or mutation permissions:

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

*(If `pricing:GetProducts` is omitted, pass `--offline-rates` to use documented baseline US Extended Support rates with explicit `baseline_fallback` rate provenance.)*

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Report written, nothing missing |
| `1` | No report (credentials, inventory listing, or output failure) |
| `2` | Report written but incomplete: failed-upgrade events or upgrade targets could not be fully read, or a database has unknown lifecycle dates. Pass `--allow-incomplete` to exit `0` instead |

## Documentation

See [`docs/`](./docs/README.md) for usage, permissions, how states and priority are computed, cost estimates, the full output reference, and known limitations.

## License

Apache License 2.0 — see [LICENSE](./LICENSE).
