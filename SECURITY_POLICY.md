# Security & Privacy Policy — CrossFinOps for GitHub

**Publisher:** Gilman Apps  
**Website:** https://www.gilmanapps.com  
**Security & Support Contact:** support@gilmanapps.com  
**Privacy Policy:** https://www.gilmanapps.com/privacy  
**Terms of Service:** https://www.gilmanapps.com/terms

## 1. Zero-Source-Code-Egress Execution
- `apps/crossfinops-github/src/runner.mjs` statically analyzes SQL, dbt models, Terraform HCL, and LLM client/config files exclusively inside your GitHub Actions runner.
- Zero external runtime npm dependencies; zero outbound HTTP requests; zero cloud warehouse or LLM API credentials required.
- The companion GitHub App (`github-app-manifest.json`) intentionally omits `contents` permission so GitHub blocks repository file access by the App.

## 2. Zero-PII Marketplace Billing & Webhooks
- All incoming webhook deliveries are authenticated using fail-closed **HMAC-SHA256 (`X-Hub-Signature-256`)** with `crypto.timingSafeEqual`.
- The entitlement store retains only a one-way SHA-256 hash of numeric GitHub `account.id`, plan ID, unit count, trial state, and effective date — never emails, logins, queries, infrastructure configs, or source code.

## 3. Hardened Artifacts
- All CSV exports (`crossfinops-findings.csv`) neutralize spreadsheet formula-injection prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`, and leading-whitespace bypasses) with RFC-4180 quoting.
- FinOps reports (`crossfinops-report.json`) include a deterministic SHA-256 digest (`reportSha256`) over canonical JSON, and SARIF 2.1.0 files stay strictly inside your GitHub repository workflow.

## 4. Vulnerability Disclosure
Report security findings directly to `support@gilmanapps.com`. Gilman Apps responds within 24 hours.
