# GitHub Marketplace Listing — CrossFinOps for GitHub

## Listing Metadata
- **App Name:** `CrossFinOps — Cloud-SQL, BigQuery, Snowflake & LLM Cost PR Gate`
- **Short Description (≤100 chars):** `Zero-egress FinOps PR gate stopping BigQuery/Snowflake scans, Terraform oversizing & LLM cost leaks.`
- **Primary Category:** `Code quality`
- **Secondary Category:** `Monitoring`
- **Publisher:** `Gilman Apps` (`https://www.gilmanapps.com`)
- **Support URL:** `https://www.gilmanapps.com/support`
- **Support Email:** `support@gilmanapps.com`
- **Privacy Policy URL:** `https://www.gilmanapps.com/privacy`
- **Terms of Service URL:** `https://www.gilmanapps.com/terms`
- **Documentation URL:** `https://www.gilmanapps.com/docs/crossfinops-github`

## Detailed Marketplace Overview
One unpartitioned BigQuery query, one `6XLARGE` Snowflake warehouse without `AUTO_SUSPEND`, or one unbounded `gpt-4o` / `claude-opus` retry loop can burn tens of thousands of dollars over a single weekend.

**CrossFinOps for GitHub** catches Cloud-SQL, dbt, Terraform, and LLM spend leaks directly inside pull requests — **before merge** — running 100% locally inside your GitHub Actions runner with **zero source-code egress** and **zero cloud credentials required**.

### What CrossFinOps Blocks Before Merge
- **BigQuery, Snowflake & dbt SQL Guardrails:** Detects `SELECT *` scans, missing `WHERE` partition filters, `CROSS JOIN` explosions, unclustered/unpartitioned `CREATE TABLE` DDL, non-sargable `DATE(ts)` predicates, oversized Snowflake warehouses (`XLARGE`–`6XLARGE`), and missing `AUTO_SUSPEND`.
- **Terraform Data-Infra Guardrails:** Audits `snowflake_warehouse`, `google_bigquery_table`, `google_bigquery_reservation`, and AWS Redshift/RDS blocks directly in PR diffs.
- **LLM & AI Spend Protection:** Flags unbudgeted `gpt-4o`, `claude-opus`, `o1`, `o3`, and `gemini-2.5-pro` calls missing `max_tokens`, missing prompt-caching directives, and unbounded retry loops — with pre-merge monthly cost impact estimates (`LOW`/`MEDIUM`/`HIGH`/`CRITICAL`).
- **Inline SARIF 2.1.0 PR Annotations:** Points engineers straight to the exact file and line number in GitHub Code Scanning plus SHA-256 JSON and formula-safe CSV audit exports.

## Pricing Plans (14-Day Free Trial · Native GitHub Enterprise Billing)

| Plan | Monthly Price | Billing Model | Included Scope |
| :--- | :---: | :--- | :--- |
| **Free** | `$0 / month` | Free | Free forever for public repositories + full open-runner Cloud-SQL, Terraform & LLM FinOps Action |
| **Team** | `$199 / month` | Flat-rate Org | Up to 25 private repositories, pre-merge SQL/dbt/Terraform/LLM cost gate, SHA-256 JSON & safe CSV reports |
| **Business** | `$499 / month` | Flat-rate Org | Up to 150 private repositories, SARIF inline PR annotations, configurable budget & warehouse caps |
| **Enterprise** | `$799 / month` | Flat-rate Org | Unlimited private repositories, org-wide FinOps branch protection, GitHub Enterprise Consolidated Invoice |
| **Per-Seat Enterprise (Optional)** | `$15 / seat / month` | Per-unit | Alternative committer-based pricing for organizations preferring seat-aligned procurement |

## 5% Flat Commission Unit Economics
- **Team (`$199/mo`):** `$9.95` GitHub fee -> **`$189.05/mo` net Gilman Apps take-home (`95%`)**
- **Business (`$499/mo`):** `$24.95` GitHub fee -> **`$474.05/mo` net Gilman Apps take-home (`95%`)**
- **Enterprise (`$799/mo`):** `$39.95` GitHub fee -> **`$759.05/mo` net Gilman Apps take-home (`95%`)**
- **Per-Seat (`$15/seat/mo`):** `$0.75` GitHub fee -> **`$14.25/seat/mo` net Gilman Apps take-home (`95%`)**
