# CrossFinOps — Cloud-SQL, BigQuery, Snowflake & LLM Cost PR Gate

**Publisher:** Gilman Apps (`https://www.gilmanapps.com` · `support@gilmanapps.com`)

CrossFinOps for GitHub is a **zero-source-egress pre-merge FinOps PR blocker** that stops expensive BigQuery/Snowflake full-table scans, oversized Terraform warehouses, and runaway LLM token spend **before code reaches production** — executing 100% locally inside your GitHub Actions runner with zero external npm dependencies.

## Zero-Source-Egress Guarantee
- **GitHub Action (`action.yml`):** Statically inspects `*.sql`, dbt `models/**/*.sql`, Terraform `*.tf`, and LLM code/config files (`*.js`, `*.ts`, `*.py`, `*.json`, `*.yaml`) strictly inside your runner (`0` external npm packages, `0` outbound network calls, `0` cloud credentials required).
- **Companion GitHub App (`github-app-manifest.json`):** Requests strictly `checks: write`, `statuses: write`, `pull_requests: read`, and `metadata: read`. It never requests `contents` permission and never reads or stores your SQL, Terraform, or application code.

## Anti-Patterns Detected Before Merge
1. **BigQuery, Snowflake & dbt SQL (`*.sql`, `models/**/*.sql`):**
   - `FIN-SQL-001`: `SELECT *` full-table columnar scans.
   - `FIN-SQL-002`: Missing partition/date `WHERE` filters on `SELECT ... FROM` queries.
   - `FIN-SQL-003`: Cartesian / `CROSS JOIN` quadratic compute blowups.
   - `FIN-SQL-004`: Unclustered/unpartitioned huge `CREATE TABLE` DDL or dbt `materialized='table'` models.
   - `FIN-SQL-005`: Non-sargable `WHERE` predicates (`DATE(ts) =`, `DATE_TRUNC(...)`, `EXTRACT(...)`) defeating partition pruning.
   - `FIN-SQL-006`: Snowflake SQL `WAREHOUSE` oversizing (`XLARGE`–`6XLARGE`) and missing/disabled `AUTO_SUSPEND`.
   - `FIN-SQL-007`: Unbounded unaggregated `SELECT` missing `LIMIT`.
2. **Terraform Cloud Data Infrastructure (`*.tf`):**
   - `FIN-TF-001`: `snowflake_warehouse` oversized `warehouse_size` (`XLARGE`–`6XLARGE`).
   - `FIN-TF-002`: `snowflake_warehouse` missing or excessive `auto_suspend`.
   - `FIN-TF-003`: `google_bigquery_table` missing `time_partitioning`/`clustering` or `require_partition_filter = true`.
   - `FIN-TF-004`: Oversized AWS Redshift / BigQuery Reservations / RDS clusters without autoscaling caps.
3. **LLM & AI Spend Leaks (`*.js`, `*.ts`, `*.py`, `*.json`, `*.yaml`):**
   - `FIN-LLM-001`: Unbudgeted frontier-model calls (`gpt-4o`, `claude-opus`, `o1`, `o3`, `gemini-2.5-pro`) missing `max_tokens` / `maxOutputTokens` / `max_completion_tokens`.
   - `FIN-LLM-002`: Missing prompt-caching headers/directives (`cache_control`, `cachePoint`, `cachedContent`, `prompt_caching`).
   - `FIN-LLM-003`: Unbounded retry loops (`while (true)`, `while True:`, `retries: Infinity`) around LLM API calls.
   - `FIN-LLM-004`: Frontier models wired to batch/classification/extraction workloads without economical model fallbacks (`haiku`, `mini`, `flash`).
4. **Inline PR Annotations & Audit Exports:** Emits **SARIF 2.1.0** (`crossfinops.sarif`) with exact file/line annotations, deterministic **SHA-256 FinOps report JSON**, formula-safe **RFC-4180 CSV**, and a rich **GitHub Step Summary** with pre-merge monthly cost impact (`LOW`/`MEDIUM`/`HIGH`/`CRITICAL`).

## Quickstart Workflow
```yaml
name: CrossFinOps PR Cost Gate
on:
  pull_request:
    types: [opened, synchronize, reopened]

jobs:
  crossfinops:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - name: Run CrossFinOps Pre-Merge Cost Gate
        uses: Gilman-Apps/crossfinops-action@v1
        with:
          scan-dir: '.'
          max-monthly-cost-impact-usd: '500'
          fail-on-severity: 'HIGH'
          max-snowflake-warehouse-size: 'LARGE'
          max-auto-suspend-seconds: '300'
          repository: ${{ github.repository }}
          pr-number: ${{ github.event.pull_request.number }}
          head-sha: ${{ github.event.pull_request.head.sha }}
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: crossfinops-reports/crossfinops.sarif
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: crossfinops-cost-evidence
          path: crossfinops-reports/
```

## Pricing (GitHub Marketplace Native Billing)
- **Free:** Free forever for public repositories + full open-runner Cloud-SQL, Terraform & LLM FinOps Action.
- **Team (`$199/mo`):** Up to 25 private repositories, pre-merge SQL/dbt/Terraform/LLM cost gate, SHA-256 JSON & safe CSV reports.
- **Business (`$499/mo`):** Up to 150 private repositories, SARIF inline PR annotations, customizable warehouse & AI budget thresholds.
- **Enterprise (`$799/mo`):** Unlimited private repositories, org-wide FinOps branch protection, GitHub Enterprise Consolidated Invoice billing (or optional `$15/seat/mo`).
