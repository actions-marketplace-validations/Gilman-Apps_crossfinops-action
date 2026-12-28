#!/usr/bin/env node
/**
 * CrossFinOps for GitHub — Zero-Source-Egress Cloud-SQL, BigQuery, Snowflake, Terraform & LLM Cost PR Gate
 * Publisher: Gilman Apps (https://www.gilmanapps.com | support@gilmanapps.com)
 *
 * Executes 100% locally inside the customer's GitHub Actions runner with zero
 * external npm dependencies and zero outbound network calls.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const VENDOR_BRAND = Object.freeze({
  name: 'Gilman Apps',
  website: 'https://www.gilmanapps.com',
  supportEmail: 'support@gilmanapps.com'
});

const IGNORED_DIRS = new Set([
  '.git',
  '.hg',
  '.svn',
  'node_modules',
  '.venv',
  'venv',
  '__pycache__',
  'dist',
  'build',
  '.next',
  '.nuxt',
  'coverage',
  'crossfinops-reports',
  'crossreq-reports',
  'crosssbom-reports',
  'crosssign-audit'
]);

const SKIP_FILES = new Set([
  'package-lock.json',
  'pnpm-lock.yaml',
  'yarn.lock',
  'sbom.cdx.json',
  'composer.lock',
  'cargo.lock'
]);

const LLM_EXTENSIONS = new Set([
  '.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx', '.py', '.json', '.yaml', '.yml'
]);

const SEVERITY_RANK = Object.freeze({
  LOW: 1,
  MEDIUM: 2,
  HIGH: 3,
  CRITICAL: 4
});

const WAREHOUSE_SIZE_RANK = Object.freeze({
  XSMALL: 1,
  'X-SMALL': 1,
  SMALL: 2,
  MEDIUM: 3,
  LARGE: 4,
  XLARGE: 5,
  'X-LARGE': 5,
  '2XLARGE': 6,
  '2X-LARGE': 6,
  '3XLARGE': 7,
  '3X-LARGE': 7,
  '4XLARGE': 8,
  '4X-LARGE': 8,
  '5XLARGE': 9,
  '5X-LARGE': 9,
  '6XLARGE': 10,
  '6X-LARGE': 10
});

const WAREHOUSE_MONTHLY_WASTE_BY_RANK = Object.freeze({
  5: 1800,
  6: 3200,
  7: 5400,
  8: 8200,
  9: 11000,
  10: 14500
});

const FRONTIER_MODEL_RE =
  /\b(claude-(?:3-)?opus(?:-[a-z0-9.\-]+)?|claude-opus(?:-[a-z0-9.\-]+)?|anthropic\.claude-(?:3-)?opus[a-z0-9.\-:]*|gpt-4o(?!-mini)\b|gpt-4\.5(?:-[a-z0-9.\-]+)?|gpt-4-turbo\b|o1(?:-preview|-pro)?\b|o3(?:-pro)?\b|gemini-(?:1\.5|2\.0|2\.5)-pro(?:-[a-z0-9.\-]+)?)\b/gi;

const ECONOMICAL_MODEL_RE =
  /\b(haiku|gpt-4o-mini|gpt-4\.1-mini|o4-mini|mini|flash|nano|nova-lite|nova-micro|llama-3(?:\.\d)?-8b|mistral-small)\b/i;

const HIGH_VOLUME_TASK_RE =
  /\b(classif(?:y|ication)|extract(?:ion)?|tagg?(?:ing|er)|rout(?:e|ing|er)|summari(?:ze|zation)|batch|bulk|etl|enrichment|triage|moderati(?:on|ng)|embed|parse|label|cron|worker|queue)\b/i;

const LLM_SIGNAL_RE =
  /\b(openai|anthropic|bedrock|vertexai|@google\/genai|google\.genai|generativeai|completions\.create|messages\.create|generateContent|chat\.completions|snowflake\.cortex|claude-|gpt-4|gemini-2\.5|model_id|modelId|system_prompt|systemPrompt|max_tokens|maxOutputTokens)\b/i;

const PROMPT_CACHING_RE =
  /\b(cache_control|cachePoint|cache_point|cachedContent|cached_content|prompt_caching|promptCaching|prompt-caching|ephemeral)\b/i;

const SYSTEM_PROMPT_RE =
  /\b(systemPrompt|system_prompt|systemInstruction|system_instruction|role["']?\s*[:=]\s*["']system["']|["']system["']\s*[:=])\b/i;

const MAX_TOKENS_RE =
  /\b(max_tokens|maxTokens|maxOutputTokens|max_output_tokens|max_completion_tokens|maxCompletionTokens)\b/i;

const UNBOUNDED_RETRY_RE =
  /(?:while\s*\(\s*true\s*\)|while\s+True\s*:|for\s*\(\s*;\s*;\s*\)|(?:retries|max_retries|maxRetries)\s*[:=]\s*(?:Infinity|Number\.POSITIVE_INFINITY|float\(\s*['"]inf['"]\s*\)|None|-1|(?:[2-9]\d|\d{3,})\b))/g;

/**
 * Neutralizes CSV formula injection (`=`, `+`, `-`, `@`, `\t`, `\r`) including
 * leading-whitespace bypasses, and applies strict RFC-4180 escaping.
 */
export function neutralizeCsvCell(value) {
  if (value === null || value === undefined) {
    return '';
  }
  let text = String(value);
  if (/^[\t\r=+\-@]/.test(text) || /^\s+[=+\-@]/.test(text)) {
    text = `'${text}`;
  }
  if (/[",\r\n]/.test(text)) {
    return `"${text.replace(/"/g, '""')}"`;
  }
  return text;
}

export function toSafeCsv(headers, rows) {
  const safeHeaderLine = headers.map((h) => neutralizeCsvCell(h)).join(',');
  const safeRows = (rows ?? []).map((row) => {
    const cells = Array.isArray(row) ? row : headers.map((h) => row?.[h]);
    return cells.map((cell) => neutralizeCsvCell(cell)).join(',');
  });
  return [safeHeaderLine, ...safeRows].join('\r\n');
}

/**
 * Canonical JSON serializer with recursively sorted keys for deterministic SHA-256 hashing.
 */
export function canonicalJson(value) {
  if (value === null || value === undefined) {
    return 'null';
  }
  if (typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

export function sha256Hex(input) {
  return crypto.createHash('sha256').update(String(input), 'utf8').digest('hex');
}

function offsetToLine(text, offset) {
  const safeOffset = Math.max(0, Math.min(text.length, Number(offset) || 0));
  let line = 1;
  for (let i = 0; i < safeOffset; i += 1) {
    if (text.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

/**
 * Strips SQL comments while preserving exact line breaks so line numbers stay accurate.
 */
function stripSqlCommentsPreserveLines(sql) {
  return String(sql ?? '')
    .replace(/\/\*[\s\S]*?\*\//g, (match) => match.replace(/[^\n]/g, ' '))
    .replace(/--[^\r\n]*/g, (match) => ' '.repeat(match.length));
}

function normalizeWarehouseSize(raw) {
  return String(raw ?? '')
    .trim()
    .replace(/['"]/g, '')
    .toUpperCase()
    .replace(/\s+/g, '');
}

function getWarehouseRank(sizeStr) {
  const norm = normalizeWarehouseSize(sizeStr);
  return WAREHOUSE_SIZE_RANK[norm] ?? 0;
}

/**
 * Analyzes Cloud-SQL and dbt SQL files (`*.sql`, `models/**\/*.sql`) for BigQuery
 * and Snowflake cost anti-patterns with exact 1-based line numbers.
 */
export function analyzeSqlContent(rawSql, relFile = 'query.sql', options = {}) {
  const maxWarehouseSize = options.maxSnowflakeWarehouseSize ?? 'LARGE';
  const maxWarehouseRank = getWarehouseRank(maxWarehouseSize) || 4;
  const maxAutoSuspend = Number(options.maxAutoSuspendSeconds ?? 300) || 300;
  const isDbtModel = /(?:^|\/)models\//i.test(relFile) || /\{\{\s*(?:ref|source|config)\s*\(/i.test(rawSql);

  const findings = [];
  const cleaned = stripSqlCommentsPreserveLines(rawSql);

  // Check dbt config(materialized='table') missing partition_by / cluster_by
  if (isDbtModel) {
    const dbtConfigMatch = /\{\{\s*config\s*\(([\s\S]*?)\)\s*\}\}/i.exec(rawSql);
    if (dbtConfigMatch) {
      const cfgBody = dbtConfigMatch[1];
      const isTableMat = /materialized\s*=\s*['"](?:table|incremental)['"]/i.test(cfgBody);
      const hasPartitionOrCluster = /\b(?:partition_by|cluster_by)\s*=/i.test(cfgBody);
      if (isTableMat && !hasPartitionOrCluster) {
        findings.push({
          ruleId: 'FIN-SQL-004',
          code: 'DBT_TABLE_UNPARTITIONED_UNCLUSTERED',
          severity: 'HIGH',
          domain: 'CLOUD_SQL',
          file: relFile,
          line: offsetToLine(rawSql, dbtConfigMatch.index),
          estimatedMonthlyImpactUsd: 500,
          message: `dbt model "${relFile}" materializes a table without partition_by or cluster_by configuration.`,
          remediation: 'Add partition_by and/or cluster_by to the dbt config() block to bound BigQuery/Snowflake scan costs.'
        });
      }
    }
  }

  // Split statements while preserving exact start offsets
  const statements = [];
  let cursor = 0;
  for (let i = 0; i <= cleaned.length; i += 1) {
    if (i === cleaned.length || cleaned[i] === ';') {
      const slice = cleaned.slice(cursor, i);
      const leadingWs = slice.length - slice.trimStart().length;
      const stmtText = slice.trim();
      if (stmtText) {
        statements.push({ text: stmtText, offset: cursor + leadingWs });
      }
      cursor = i + 1;
    }
  }

  for (const stmtObj of statements) {
    const stmt = stmtObj.text;
    const baseOffset = stmtObj.offset;
    const stmtLine = offsetToLine(rawSql, baseOffset);

    // 1. Snowflake CREATE / ALTER WAREHOUSE checks
    const whMatch = /\b(?:CREATE(?:\s+OR\s+REPLACE)?|ALTER)\s+WAREHOUSE\b[\s\S]*/i.exec(stmt);
    if (whMatch) {
      const sizeMatch = /\bWAREHOUSE_SIZE\s*=\s*['"]?([A-Za-z0-9_-]+)['"]?/i.exec(stmt);
      if (sizeMatch) {
        const rank = getWarehouseRank(sizeMatch[1]);
        if (rank > maxWarehouseRank) {
          const monthly = WAREHOUSE_MONTHLY_WASTE_BY_RANK[rank] ?? 2400;
          findings.push({
            ruleId: 'FIN-SQL-006',
            code: 'SNOWFLAKE_OVERSIZED_WAREHOUSE_SQL',
            severity: 'CRITICAL',
            domain: 'CLOUD_SQL',
            file: relFile,
            line: offsetToLine(rawSql, baseOffset + sizeMatch.index),
            estimatedMonthlyImpactUsd: monthly,
            message: `Oversized Snowflake warehouse (${sizeMatch[1].toUpperCase()}) exceeds policy limit (${maxWarehouseSize.toUpperCase()}).`,
            remediation: `Downsize WAREHOUSE_SIZE to ${maxWarehouseSize.toUpperCase()} or smaller and enable multi-cluster auto-scaling only when needed.`
          });
        }
      }

      const isCreateWh = /\bCREATE(?:\s+OR\s+REPLACE)?\s+WAREHOUSE\b/i.test(stmt);
      const autoSuspendMatch = /\bAUTO_SUSPEND\s*=\s*(NULL|\d+)/i.exec(stmt);
      if (autoSuspendMatch) {
        const valRaw = autoSuspendMatch[1].toUpperCase();
        const seconds = valRaw === 'NULL' ? 0 : Number(valRaw);
        if (valRaw === 'NULL' || seconds === 0 || seconds > maxAutoSuspend) {
          findings.push({
            ruleId: 'FIN-SQL-006',
            code: 'SNOWFLAKE_UNSAFE_AUTO_SUSPEND_SQL',
            severity: 'HIGH',
            domain: 'CLOUD_SQL',
            file: relFile,
            line: offsetToLine(rawSql, baseOffset + autoSuspendMatch.index),
            estimatedMonthlyImpactUsd: 800,
            message: `Snowflake warehouse AUTO_SUSPEND=${valRaw} disables or delays idle suspension (policy max: ${maxAutoSuspend}s).`,
            remediation: `Set AUTO_SUSPEND = 60 (or <= ${maxAutoSuspend}) and AUTO_RESUME = TRUE to prevent idle credit burn.`
          });
        }
      } else if (isCreateWh) {
        findings.push({
          ruleId: 'FIN-SQL-006',
          code: 'SNOWFLAKE_MISSING_AUTO_SUSPEND_SQL',
          severity: 'HIGH',
          domain: 'CLOUD_SQL',
          file: relFile,
          line: stmtLine,
          estimatedMonthlyImpactUsd: 800,
          message: `CREATE WAREHOUSE omits explicit AUTO_SUSPEND (defaults to 600s idle burn or manual suspension).`,
          remediation: `Add AUTO_SUSPEND = 60 and AUTO_RESUME = TRUE to the CREATE WAREHOUSE statement.`
        });
      }
      continue;
    }

    // 2. SELECT * full-table columnar scan (ignore COUNT(*))
    const maskedCountStar = stmt.replace(/\bCOUNT\s*\(\s*\*\s*\)/gi, (m) => ' '.repeat(m.length));
    const selectStarMatch = /\bSELECT\s+(?:DISTINCT\s+)?(?:[A-Za-z0-9_`"]+\.)?\*/i.exec(maskedCountStar);
    if (selectStarMatch) {
      findings.push({
        ruleId: 'FIN-SQL-001',
        code: 'SQL_SELECT_STAR_FULL_SCAN',
        severity: 'HIGH',
        domain: 'CLOUD_SQL',
        file: relFile,
        line: offsetToLine(rawSql, baseOffset + selectStarMatch.index),
        estimatedMonthlyImpactUsd: 450,
        message: 'Columnar SELECT * scan detected; scans every column on BigQuery/Snowflake.',
        remediation: 'Project explicit required columns instead of SELECT * to minimize bytes billed.'
      });
    }

    const isSelectFrom = /\bSELECT\b[\s\S]+\bFROM\b/i.test(stmt);
    const hasWhere = /\bWHERE\b/i.test(stmt);
    const hasLimit = /\bLIMIT\s+\d+/i.test(stmt) || /\bTOP\s+\d+/i.test(stmt);
    const isAggregated = /\b(?:GROUP\s+BY|COUNT\s*\(|SUM\s*\(|AVG\s*\(|MIN\s*\(|MAX\s*\()/i.test(stmt);
    const isCreateTable = /\bCREATE\s+(?:OR\s+REPLACE\s+)?(?:TEMP(?:ORARY)?\s+)?TABLE\b/i.test(stmt);
    const isCreateView = /\bCREATE\s+(?:OR\s+REPLACE\s+)?(?:MATERIALIZED\s+)?VIEW\b/i.test(stmt);
    const isInsert = /\bINSERT\s+INTO\b/i.test(stmt);

    // 3. Missing WHERE partition/date filter
    if (isSelectFrom && !hasWhere && !isCreateTable) {
      const fromMatch = /\bFROM\b/i.exec(stmt);
      findings.push({
        ruleId: 'FIN-SQL-002',
        code: 'SQL_MISSING_PARTITION_WHERE_FILTER',
        severity: 'HIGH',
        domain: 'CLOUD_SQL',
        file: relFile,
        line: offsetToLine(rawSql, baseOffset + (fromMatch?.index ?? 0)),
        estimatedMonthlyImpactUsd: 600,
        message: 'Unfiltered SELECT ... FROM query lacks a WHERE partition or date filter.',
        remediation: 'Add a sargable partition/date predicate (e.g. WHERE event_date >= CURRENT_DATE() - 7) to enable partition pruning.'
      });
    }

    // 4. Cartesian / CROSS JOIN detection (explicit CROSS JOIN or implicit comma join without ON/USING)
    const crossJoinMatch = /\bCROSS\s+JOIN\b/i.exec(stmt);
    if (crossJoinMatch) {
      findings.push({
        ruleId: 'FIN-SQL-003',
        code: 'SQL_CARTESIAN_CROSS_JOIN',
        severity: 'HIGH',
        domain: 'CLOUD_SQL',
        file: relFile,
        line: offsetToLine(rawSql, baseOffset + crossJoinMatch.index),
        estimatedMonthlyImpactUsd: 700,
        message: 'Explicit CROSS JOIN creates an N×M Cartesian compute explosion.',
        remediation: 'Replace CROSS JOIN with an explicit INNER/LEFT JOIN on indexed or clustered join keys.'
      });
    } else if (isSelectFrom) {
      const commaJoinMatch = /\bFROM\s+[A-Za-z0-9_.`"${}]+\s*(?:AS\s+[A-Za-z0-9_]+\s*)?,\s*[A-Za-z0-9_.`"${}]+/i.exec(stmt);
      if (commaJoinMatch && !/\bUNNEST\s*\(/i.test(stmt)) {
        findings.push({
          ruleId: 'FIN-SQL-003',
          code: 'SQL_IMPLICIT_CARTESIAN_JOIN',
          severity: 'HIGH',
          domain: 'CLOUD_SQL',
          file: relFile,
          line: offsetToLine(rawSql, baseOffset + commaJoinMatch.index),
          estimatedMonthlyImpactUsd: 700,
          message: 'Implicit comma-separated FROM table list risks a Cartesian product scan.',
          remediation: 'Use explicit JOIN ... ON syntax with selective join predicates.'
        });
      }
    }

    // 5. Unclustered / unpartitioned CREATE TABLE DDL
    if (isCreateTable && !/\bPARTITION\s+BY\b/i.test(stmt) && !/\bCLUSTER\s+BY\b/i.test(stmt)) {
      findings.push({
        ruleId: 'FIN-SQL-004',
        code: 'SQL_UNPARTITIONED_UNCLUSTERED_TABLE',
        severity: 'HIGH',
        domain: 'CLOUD_SQL',
        file: relFile,
        line: stmtLine,
        estimatedMonthlyImpactUsd: 500,
        message: 'CREATE TABLE DDL lacks PARTITION BY or CLUSTER BY clauses.',
        remediation: 'Add PARTITION BY <date_col> and/or CLUSTER BY <high_cardinality_col> for BigQuery/Snowflake pruning.'
      });
    }

    // 6. Non-sargable WHERE predicates defeating partition pruning
    if (hasWhere) {
      const nonSargableRe =
        /\bWHERE\b[\s\S]*?(\b(?:DATE|TIMESTAMP_TRUNC|DATE_TRUNC|EXTRACT|YEAR|MONTH|CAST)\s*\([^)]+\)\s*(?:=|>=|<=|>|<|BETWEEN))/i;
      const nonSargMatch = nonSargableRe.exec(stmt);
      if (nonSargMatch) {
        const innerOffset = stmt.indexOf(nonSargMatch[1], nonSargMatch.index);
        findings.push({
          ruleId: 'FIN-SQL-005',
          code: 'SQL_NON_SARGABLE_WHERE_PREDICATE',
          severity: 'HIGH',
          domain: 'CLOUD_SQL',
          file: relFile,
          line: offsetToLine(rawSql, baseOffset + (innerOffset >= 0 ? innerOffset : nonSargMatch.index)),
          estimatedMonthlyImpactUsd: 350,
          message: `Non-sargable predicate "${nonSargMatch[1].trim()}" in WHERE defeats partition pruning.`,
          remediation: 'Rewrite as a raw range predicate on the partition column (e.g. ts >= "2026-01-01" AND ts < "2026-02-01").'
        });
      }
    }

    // 7. Missing LIMIT on unbounded unaggregated ad-hoc SELECT
    if (isSelectFrom && !hasLimit && !isAggregated && !isCreateTable && !isCreateView && !isInsert && !isDbtModel) {
      findings.push({
        ruleId: 'FIN-SQL-007',
        code: 'SQL_UNBOUNDED_SELECT_NO_LIMIT',
        severity: 'MEDIUM',
        domain: 'CLOUD_SQL',
        file: relFile,
        line: stmtLine,
        estimatedMonthlyImpactUsd: 150,
        message: 'Unaggregated SELECT query has no LIMIT clause.',
        remediation: 'Add an explicit LIMIT clause to bound result transfer and warehouse slot duration.'
      });
    }
  }

  return findings;
}

/**
 * Extracts top-level Terraform `resource "<type>" "<name>" { ... }` blocks with exact offsets.
 */
function extractTerraformResources(tfContent) {
  const resources = [];
  const headerRe = /\bresource\s+"([^"]+)"\s+"([^"]+)"\s*\{/g;
  let m;
  while ((m = headerRe.exec(tfContent)) !== null) {
    const startOffset = m.index;
    let braceIdx = tfContent.indexOf('{', m.index);
    let depth = 0;
    let endOffset = tfContent.length;
    for (let i = braceIdx; i < tfContent.length; i += 1) {
      const ch = tfContent[i];
      if (ch === '{') depth += 1;
      else if (ch === '}') {
        depth -= 1;
        if (depth === 0) {
          endOffset = i + 1;
          break;
        }
      }
    }
    resources.push({
      type: m[1],
      name: m[2],
      startOffset,
      bodyOffset: braceIdx + 1,
      body: tfContent.slice(braceIdx + 1, endOffset - 1)
    });
  }
  return resources;
}

/**
 * Analyzes Terraform (`*.tf`) Snowflake, BigQuery, AWS, and GCP data resources.
 */
export function analyzeTerraformContent(rawTf, relFile = 'main.tf', options = {}) {
  const maxWarehouseSize = options.maxSnowflakeWarehouseSize ?? 'LARGE';
  const maxWarehouseRank = getWarehouseRank(maxWarehouseSize) || 4;
  const maxAutoSuspend = Number(options.maxAutoSuspendSeconds ?? 300) || 300;
  const findings = [];

  // Strip HCL single-line comments while preserving line count
  const cleanTf = String(rawTf ?? '')
    .replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, ' '))
    .replace(/(?:#|\/\/)[^\r\n]*/g, (m) => ' '.repeat(m.length));

  const resources = extractTerraformResources(cleanTf);

  for (const res of resources) {
    const resLine = offsetToLine(rawTf, res.startOffset);

    if (res.type === 'snowflake_warehouse') {
      const sizeMatch = /\bwarehouse_size\s*=\s*"([^"]+)"/i.exec(res.body);
      if (sizeMatch) {
        const rank = getWarehouseRank(sizeMatch[1]);
        if (rank > maxWarehouseRank) {
          const monthly = WAREHOUSE_MONTHLY_WASTE_BY_RANK[rank] ?? 2800;
          findings.push({
            ruleId: 'FIN-TF-001',
            code: 'TERRAFORM_SNOWFLAKE_OVERSIZED_WAREHOUSE',
            severity: 'CRITICAL',
            domain: 'TERRAFORM',
            file: relFile,
            line: offsetToLine(rawTf, res.bodyOffset + sizeMatch.index),
            estimatedMonthlyImpactUsd: monthly,
            message: `Terraform snowflake_warehouse.${res.name} provisions oversized warehouse_size="${sizeMatch[1]}" (max allowed: ${maxWarehouseSize.toUpperCase()}).`,
            remediation: `Reduce warehouse_size to "${maxWarehouseSize.toUpperCase()}" or smaller and pair with auto_suspend = 60.`
          });
        }
      }

      const suspendMatch = /\bauto_suspend\s*=\s*(null|\d+)/i.exec(res.body);
      if (!suspendMatch) {
        findings.push({
          ruleId: 'FIN-TF-002',
          code: 'TERRAFORM_SNOWFLAKE_MISSING_AUTO_SUSPEND',
          severity: 'HIGH',
          domain: 'TERRAFORM',
          file: relFile,
          line: resLine,
          estimatedMonthlyImpactUsd: 950,
          message: `Terraform snowflake_warehouse.${res.name} omits auto_suspend, risking continuous idle credit consumption.`,
          remediation: `Set auto_suspend = 60 (<= ${maxAutoSuspend}) and auto_resume = true.`
        });
      } else {
        const rawVal = suspendMatch[1].toLowerCase();
        const seconds = rawVal === 'null' ? 0 : Number(rawVal);
        if (rawVal === 'null' || seconds === 0 || seconds > maxAutoSuspend) {
          findings.push({
            ruleId: 'FIN-TF-002',
            code: 'TERRAFORM_SNOWFLAKE_UNSAFE_AUTO_SUSPEND',
            severity: 'HIGH',
            domain: 'TERRAFORM',
            file: relFile,
            line: offsetToLine(rawTf, res.bodyOffset + suspendMatch.index),
            estimatedMonthlyImpactUsd: 950,
            message: `Terraform snowflake_warehouse.${res.name} sets auto_suspend = ${rawVal} (policy max: ${maxAutoSuspend}s).`,
            remediation: `Set auto_suspend = 60 and auto_resume = true.`
          });
        }
      }
    } else if (res.type === 'google_bigquery_table') {
      const hasPartitioning = /\b(?:time_partitioning|range_partitioning)\s*\{/i.test(res.body);
      const hasClustering = /\bclustering\s*=\s*\[/i.test(res.body);
      if (!hasPartitioning && !hasClustering) {
        findings.push({
          ruleId: 'FIN-TF-003',
          code: 'TERRAFORM_BIGQUERY_UNPARTITIONED_TABLE',
          severity: 'HIGH',
          domain: 'TERRAFORM',
          file: relFile,
          line: resLine,
          estimatedMonthlyImpactUsd: 550,
          message: `Terraform google_bigquery_table.${res.name} defines neither time_partitioning/range_partitioning nor clustering.`,
          remediation: 'Add a time_partitioning block with require_partition_filter = true and clustering keys.'
        });
      } else if (hasPartitioning && !/\brequire_partition_filter\s*=\s*true\b/i.test(res.body)) {
        findings.push({
          ruleId: 'FIN-TF-003',
          code: 'TERRAFORM_BIGQUERY_PARTITION_FILTER_NOT_REQUIRED',
          severity: 'MEDIUM',
          domain: 'TERRAFORM',
          file: relFile,
          line: resLine,
          estimatedMonthlyImpactUsd: 350,
          message: `Terraform google_bigquery_table.${res.name} is partitioned but omits require_partition_filter = true.`,
          remediation: 'Set require_partition_filter = true to block accidental full-table BigQuery scans.'
        });
      }
    } else if (res.type === 'google_bigquery_reservation') {
      const slotsMatch = /\bslot_capacity\s*=\s*(\d+)/i.exec(res.body);
      const hasAutoscale = /\bautoscale\s*\{/i.test(res.body);
      if (slotsMatch && Number(slotsMatch[1]) >= 500 && !hasAutoscale) {
        findings.push({
          ruleId: 'FIN-TF-004',
          code: 'TERRAFORM_BIGQUERY_STATIC_SLOT_RESERVATION',
          severity: 'HIGH',
          domain: 'TERRAFORM',
          file: relFile,
          line: offsetToLine(rawTf, res.bodyOffset + slotsMatch.index),
          estimatedMonthlyImpactUsd: 1400,
          message: `Terraform google_bigquery_reservation.${res.name} commits ${slotsMatch[1]} static slots without autoscale {}.`,
          remediation: 'Lower baseline slot_capacity and configure an autoscale { max_slots = ... } block.'
        });
      }
    } else if (res.type === 'aws_redshift_cluster') {
      const nodesMatch = /\bnumber_of_nodes\s*=\s*(\d+)/i.exec(res.body);
      const typeMatch = /\bnode_type\s*=\s*"([^"]+)"/i.exec(res.body);
      const oversizedType = typeMatch && /16xlarge/i.test(typeMatch[1]);
      const tooManyNodes = nodesMatch && Number(nodesMatch[1]) >= 8;
      if (oversizedType || tooManyNodes) {
        findings.push({
          ruleId: 'FIN-TF-004',
          code: 'TERRAFORM_REDSHIFT_OVERSIZED_CLUSTER',
          severity: 'HIGH',
          domain: 'TERRAFORM',
          file: relFile,
          line: offsetToLine(rawTf, res.bodyOffset + (typeMatch?.index ?? nodesMatch?.index ?? 0)),
          estimatedMonthlyImpactUsd: 2200,
          message: `Terraform aws_redshift_cluster.${res.name} provisions oversized compute (${typeMatch?.[1] || 'default'} × ${nodesMatch?.[1] || 1} nodes).`,
          remediation: 'Right-size Redshift node_type/number_of_nodes or adopt Redshift Serverless with base_capacity caps.'
        });
      }
    }
  }

  return findings;
}

/**
 * Analyzes LLM code & config files (`*.js`, `*.ts`, `*.py`, `*.json`, `*.yaml`) for
 * unbudgeted frontier-model calls, missing prompt caching, and unbounded retry loops.
 */
export function analyzeLlmContent(rawText, relFile = 'ai-client.js') {
  const text = String(rawText ?? '');
  if (!LLM_SIGNAL_RE.test(text)) {
    return { inspected: false, findings: [] };
  }

  const findings = [];
  const frontierModels = [];
  const seenModels = new Set();
  FRONTIER_MODEL_RE.lastIndex = 0;
  let m;
  while ((m = FRONTIER_MODEL_RE.exec(text)) !== null) {
    const modelName = m[1];
    const key = modelName.toLowerCase();
    if (!seenModels.has(key)) {
      seenModels.add(key);
      frontierModels.push({ model: modelName, line: offsetToLine(text, m.index) });
    }
  }

  const hasEconomicalFallback = ECONOMICAL_MODEL_RE.test(text);
  const hasHighVolumeTask = HIGH_VOLUME_TASK_RE.test(text);
  const hasSystemPrompt = SYSTEM_PROMPT_RE.test(text);
  const hasPromptCaching = PROMPT_CACHING_RE.test(text);
  const hasMaxTokens = MAX_TOKENS_RE.test(text);

  // 1. Unbudgeted frontier model without max_tokens cap
  if (frontierModels.length > 0 && !hasMaxTokens) {
    const first = frontierModels[0];
    const names = frontierModels.map((x) => x.model).join(', ');
    findings.push({
      ruleId: 'FIN-LLM-001',
      code: 'LLM_FRONTIER_MISSING_MAX_TOKENS',
      severity: hasHighVolumeTask ? 'CRITICAL' : 'HIGH',
      domain: 'LLM_FINOPS',
      file: relFile,
      line: first.line,
      estimatedMonthlyImpactUsd: hasHighVolumeTask ? 1600 : 850,
      message: `Unbudgeted frontier LLM (${names}) invoked without max_tokens / maxOutputTokens / max_completion_tokens cap.`,
      remediation: 'Set an explicit max_tokens / max_completion_tokens ceiling on every frontier model call.'
    });
  }

  // 2. Missing prompt-caching headers/directives on system prompt or frontier usage
  if (hasSystemPrompt && !hasPromptCaching) {
    const sysMatch = SYSTEM_PROMPT_RE.exec(text);
    findings.push({
      ruleId: 'FIN-LLM-002',
      code: 'LLM_MISSING_PROMPT_CACHING',
      severity: 'HIGH',
      domain: 'LLM_FINOPS',
      file: relFile,
      line: offsetToLine(text, sysMatch?.index ?? 0),
      estimatedMonthlyImpactUsd: 550,
      message: 'System prompt configured without prompt-caching directive (cache_control, cachePoint, cachedContent, or prompt_caching).',
      remediation: 'Enable ephemeral prompt caching on repeated system instructions to cut input token spend up to 90%.'
    });
  }

  // 3. Unbounded retry loops around LLM calls
  UNBOUNDED_RETRY_RE.lastIndex = 0;
  let retryMatch;
  const retryLinesSeen = new Set();
  while ((retryMatch = UNBOUNDED_RETRY_RE.exec(text)) !== null) {
    const lineNum = offsetToLine(text, retryMatch.index);
    if (retryLinesSeen.has(lineNum)) continue;
    retryLinesSeen.add(lineNum);
    findings.push({
      ruleId: 'FIN-LLM-003',
      code: 'LLM_UNBOUNDED_RETRY_LOOP',
      severity: 'CRITICAL',
      domain: 'LLM_FINOPS',
      file: relFile,
      line: lineNum,
      estimatedMonthlyImpactUsd: 1500,
      message: `Unbounded retry loop ("${retryMatch[0].trim()}") detected inside LLM invocation module.`,
      remediation: 'Bound retries to <= 3 attempts with exponential backoff and a hard spend/circuit-breaker guard.'
    });
  }

  // 4. Frontier model routed to high-volume batch/classification workload without economical fallback
  if (frontierModels.length > 0 && hasHighVolumeTask && !hasEconomicalFallback) {
    const first = frontierModels[0];
    const names = frontierModels.map((x) => x.model).join(', ');
    findings.push({
      ruleId: 'FIN-LLM-004',
      code: 'LLM_FRONTIER_ON_HIGH_VOLUME_WORKLOAD',
      severity: 'HIGH',
      domain: 'LLM_FINOPS',
      file: relFile,
      line: first.line,
      estimatedMonthlyImpactUsd: 900,
      message: `Frontier model (${names}) used on high-volume batch/classification/extraction workload without economical model fallback.`,
      remediation: 'Route classification, extraction, and batch workloads to haiku, gpt-4o-mini, or gemini-flash.'
    });
  }

  return { inspected: true, findings };
}

function discoverFinOpsFiles(scanDir, changedFiles = []) {
  const root = path.resolve(scanDir);
  const out = { sqlFiles: [], tfFiles: [], llmCandidateFiles: [] };

  const classify = (absPath) => {
    const rel = path.relative(root, absPath).replace(/\\/g, '/');
    const lower = path.basename(rel).toLowerCase();
    if (SKIP_FILES.has(lower)) return;
    if (/\.(?:test|spec)\.[a-z0-9]+$/i.test(lower)) return;
    const ext = path.extname(lower);
    if (ext === '.sql') out.sqlFiles.push({ abs: absPath, rel });
    else if (ext === '.tf') out.tfFiles.push({ abs: absPath, rel });
    else if (LLM_EXTENSIONS.has(ext)) out.llmCandidateFiles.push({ abs: absPath, rel });
  };

  if (Array.isArray(changedFiles) && changedFiles.length > 0) {
    for (const rawFile of changedFiles) {
      const clean = String(rawFile ?? '').trim();
      if (!clean) continue;
      const abs = path.isAbsolute(clean) ? clean : path.resolve(root, clean);
      if (fs.existsSync(abs) && fs.statSync(abs).isFile()) {
        classify(abs);
      }
    }
  } else {
    const walk = (dir, depth) => {
      if (depth > 8 || !fs.existsSync(dir)) return;
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        if (IGNORED_DIRS.has(entry.name)) continue;
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) walk(full, depth + 1);
        else if (entry.isFile()) classify(full);
      }
    };
    walk(root, 0);
  }

  out.sqlFiles.sort((a, b) => a.rel.localeCompare(b.rel));
  out.tfFiles.sort((a, b) => a.rel.localeCompare(b.rel));
  out.llmCandidateFiles.sort((a, b) => a.rel.localeCompare(b.rel));
  return out;
}

export function classifyCostRiskTier({ counts, estimatedMonthlyImpactUsd }) {
  if (counts.CRITICAL > 0 || estimatedMonthlyImpactUsd >= 2500) return 'CRITICAL';
  if (counts.HIGH > 0 || estimatedMonthlyImpactUsd >= 1000) return 'HIGH';
  if (counts.MEDIUM > 0 || estimatedMonthlyImpactUsd >= 300) return 'MEDIUM';
  return 'LOW';
}

/**
 * Generates SARIF 2.1.0 output with exact inline file/line PR annotations.
 */
export function buildCrossFinOpsSarif({ findings, repository = 'unknown/repo' }) {
  const sarifLevel = (sev) => {
    if (sev === 'CRITICAL' || sev === 'HIGH') return 'error';
    if (sev === 'MEDIUM') return 'warning';
    return 'note';
  };

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'CrossFinOps for GitHub',
            organization: VENDOR_BRAND.name,
            informationUri: 'https://www.gilmanapps.com/docs/crossfinops-github',
            version: '1.0.0',
            rules: [
              { id: 'FIN-SQL-001', name: 'SqlSelectStarScan', shortDescription: { text: 'Columnar SELECT * full-table scan detected' }, defaultConfiguration: { level: 'error' } },
              { id: 'FIN-SQL-002', name: 'SqlMissingWhereFilter', shortDescription: { text: 'Missing partition/date WHERE filter on SELECT' }, defaultConfiguration: { level: 'error' } },
              { id: 'FIN-SQL-003', name: 'SqlCartesianCrossJoin', shortDescription: { text: 'Cartesian or CROSS JOIN explosion risk' }, defaultConfiguration: { level: 'error' } },
              { id: 'FIN-SQL-004', name: 'SqlUnclusteredTable', shortDescription: { text: 'CREATE TABLE or dbt model missing PARTITION BY / CLUSTER BY' }, defaultConfiguration: { level: 'error' } },
              { id: 'FIN-SQL-005', name: 'SqlNonSargableWhere', shortDescription: { text: 'Non-sargable WHERE function defeats partition pruning' }, defaultConfiguration: { level: 'error' } },
              { id: 'FIN-SQL-006', name: 'SnowflakeWarehouseSqlGuard', shortDescription: { text: 'Oversized Snowflake warehouse or unsafe AUTO_SUSPEND in SQL' }, defaultConfiguration: { level: 'error' } },
              { id: 'FIN-SQL-007', name: 'SqlUnboundedSelect', shortDescription: { text: 'Unaggregated SELECT without LIMIT clause' }, defaultConfiguration: { level: 'warning' } },
              { id: 'FIN-TF-001', name: 'TerraformSnowflakeOversizedWarehouse', shortDescription: { text: 'Terraform snowflake_warehouse exceeds size guardrail' }, defaultConfiguration: { level: 'error' } },
              { id: 'FIN-TF-002', name: 'TerraformSnowflakeAutoSuspend', shortDescription: { text: 'Terraform snowflake_warehouse missing or unsafe auto_suspend' }, defaultConfiguration: { level: 'error' } },
              { id: 'FIN-TF-003', name: 'TerraformBigQueryPartitioning', shortDescription: { text: 'Terraform google_bigquery_table missing partitioning/clustering or filter enforcement' }, defaultConfiguration: { level: 'error' } },
              { id: 'FIN-TF-004', name: 'TerraformCloudWarehouseOversizing', shortDescription: { text: 'Oversized BigQuery reservation or Redshift cluster in Terraform' }, defaultConfiguration: { level: 'error' } },
              { id: 'FIN-LLM-001', name: 'LlmFrontierMissingMaxTokens', shortDescription: { text: 'Unbudgeted frontier LLM call without max_tokens guardrail' }, defaultConfiguration: { level: 'error' } },
              { id: 'FIN-LLM-002', name: 'LlmMissingPromptCaching', shortDescription: { text: 'System prompt configured without prompt caching directive' }, defaultConfiguration: { level: 'error' } },
              { id: 'FIN-LLM-003', name: 'LlmUnboundedRetryLoop', shortDescription: { text: 'Unbounded retry loop around LLM API invocation' }, defaultConfiguration: { level: 'error' } },
              { id: 'FIN-LLM-004', name: 'LlmFrontierHighVolumeWorkload', shortDescription: { text: 'Frontier LLM used on batch/classification workload without economical fallback' }, defaultConfiguration: { level: 'error' } }
            ]
          }
        },
        results: (findings ?? []).map((f) => ({
          ruleId: f.ruleId,
          level: sarifLevel(f.severity),
          message: { text: `${f.message} Est. impact: $${f.estimatedMonthlyImpactUsd}/mo. ${f.remediation}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: { startLine: Math.max(1, Number(f.line) || 1) }
              }
            }
          ],
          properties: {
            code: f.code,
            severity: f.severity,
            domain: f.domain,
            estimatedMonthlyImpactUsd: f.estimatedMonthlyImpactUsd,
            repository
          }
        }))
      }
    ]
  };
}

export function buildFinOpsCsv(findings) {
  const headers = [
    'rule_id',
    'code',
    'severity',
    'domain',
    'file',
    'line',
    'est_monthly_impact_usd',
    'message',
    'remediation'
  ];
  const rows = (findings ?? []).map((f) => [
    f.ruleId,
    f.code,
    f.severity,
    f.domain,
    f.file,
    String(f.line),
    String(f.estimatedMonthlyImpactUsd),
    f.message,
    f.remediation
  ]);
  return toSafeCsv(headers, rows);
}

export function renderStepSummary({ report, reportSha256 }) {
  const s = report.summary;
  const lines = [
    `## CrossFinOps — Cloud-SQL, Terraform & LLM Cost PR Gate (${report.verdict})`,
    '',
    `- **Vendor:** ${VENDOR_BRAND.name} (Zero-Source-Egress Runner Execution)`,
    `- **Repository:** \`${report.repository}\`${report.prNumber ? ` · PR #${report.prNumber}` : ''}${report.headSha ? ` · \`${report.headSha.slice(0, 12)}\`` : ''}`,
    `- **Pre-Merge Cost Risk Tier:** **\`${s.costRiskTier}\`**`,
    `- **Estimated Avoidable Spend:** **$${s.estimatedMonthlyImpactUsd.toLocaleString('en-US')}/mo** ($${s.estimatedAnnualizedImpactUsd.toLocaleString('en-US')}/yr) · PR Budget Cap: $${report.policy.maxMonthlyCostImpactUsd.toLocaleString('en-US')}/mo`,
    `- **Files Scanned:** \`${s.sqlFilesCount}\` SQL/dbt · \`${s.terraformFilesCount}\` Terraform · \`${s.llmFilesCount}\` LLM modules`,
    `- **Findings:** CRITICAL: \`${s.counts.CRITICAL}\` · HIGH: \`${s.counts.HIGH}\` · MEDIUM: \`${s.counts.MEDIUM}\` · LOW: \`${s.counts.LOW}\``,
    `- **Report SHA-256:** \`${reportSha256}\``,
    ''
  ];

  if (report.findings.length === 0) {
    lines.push('No BigQuery/Snowflake scan traps, Terraform warehouse oversizing, or LLM token-spend leaks detected.');
  } else {
    lines.push(
      '### Pre-Merge FinOps Findings',
      '',
      '| Severity | Rule | Domain | File:Line | Est. Monthly Impact | Finding |',
      '| :---: | :--- | :---: | :--- | ---: | :--- |',
      ...report.findings.map(
        (f) =>
          `| **${f.severity}** | \`${f.ruleId}\` | ${f.domain} | \`${f.file}:${f.line}\` | $${f.estimatedMonthlyImpactUsd}/mo | ${f.message.replace(/\|/g, '/')} |`
      ),
      ''
    );
  }

  return lines.join('\n');
}

/**
 * Core deterministic evaluator for CrossFinOps for GitHub.
 */
export function evaluateCrossFinOpsGate(options = {}) {
  const {
    scanDir = '.',
    changedFiles = [],
    maxMonthlyCostImpactUsd = 500,
    failOnSeverity = 'HIGH',
    maxSnowflakeWarehouseSize = 'LARGE',
    maxAutoSuspendSeconds = 300,
    repository = 'unknown/repo',
    prNumber = '',
    headSha = '',
    evaluatedAt = new Date().toISOString(),
    // Programmatic overrides for unit testing
    files: providedFiles = null
  } = options;

  const findings = [];
  const scannedSqlFiles = [];
  const scannedTerraformFiles = [];
  const scannedLlmFiles = [];
  const analyzerOpts = { maxSnowflakeWarehouseSize, maxAutoSuspendSeconds };

  if (Array.isArray(providedFiles)) {
    for (const item of providedFiles) {
      const rel = String(item.file ?? item.path ?? 'unnamed');
      const content = String(item.content ?? '');
      const ext = path.extname(rel).toLowerCase();
      if (ext === '.sql') {
        scannedSqlFiles.push(rel);
        findings.push(...analyzeSqlContent(content, rel, analyzerOpts));
      } else if (ext === '.tf') {
        scannedTerraformFiles.push(rel);
        findings.push(...analyzeTerraformContent(content, rel, analyzerOpts));
      } else if (LLM_EXTENSIONS.has(ext)) {
        const res = analyzeLlmContent(content, rel);
        if (res.inspected) {
          scannedLlmFiles.push(rel);
          findings.push(...res.findings);
        }
      }
    }
  } else {
    const discovered = discoverFinOpsFiles(scanDir, changedFiles);
    for (const f of discovered.sqlFiles) {
      scannedSqlFiles.push(f.rel);
      findings.push(...analyzeSqlContent(fs.readFileSync(f.abs, 'utf8'), f.rel, analyzerOpts));
    }
    for (const f of discovered.tfFiles) {
      scannedTerraformFiles.push(f.rel);
      findings.push(...analyzeTerraformContent(fs.readFileSync(f.abs, 'utf8'), f.rel, analyzerOpts));
    }
    for (const f of discovered.llmCandidateFiles) {
      let stat;
      try {
        stat = fs.statSync(f.abs);
      } catch {
        continue;
      }
      if (stat.size > 512 * 1024) continue;
      const res = analyzeLlmContent(fs.readFileSync(f.abs, 'utf8'), f.rel);
      if (res.inspected) {
        scannedLlmFiles.push(f.rel);
        findings.push(...res.findings);
      }
    }
  }

  findings.sort(
    (a, b) =>
      (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0) ||
      a.file.localeCompare(b.file) ||
      a.line - b.line ||
      a.ruleId.localeCompare(b.ruleId)
  );

  const counts = {
    CRITICAL: findings.filter((f) => f.severity === 'CRITICAL').length,
    HIGH: findings.filter((f) => f.severity === 'HIGH').length,
    MEDIUM: findings.filter((f) => f.severity === 'MEDIUM').length,
    LOW: findings.filter((f) => f.severity === 'LOW').length
  };

  const estimatedMonthlyImpactUsd = findings.reduce(
    (sum, f) => sum + (Number(f.estimatedMonthlyImpactUsd) || 0),
    0
  );
  const estimatedAnnualizedImpactUsd = estimatedMonthlyImpactUsd * 12;
  const costRiskTier = classifyCostRiskTier({ counts, estimatedMonthlyImpactUsd });

  const normalizedThreshold = String(failOnSeverity ?? 'HIGH').trim().toUpperCase();
  const minFailRank = SEVERITY_RANK[normalizedThreshold] ?? 0;
  const hasSeverityViolation =
    normalizedThreshold !== 'NONE' &&
    findings.some((f) => (SEVERITY_RANK[f.severity] ?? 0) >= minFailRank);
  const budgetCap = Number(maxMonthlyCostImpactUsd);
  const exceedsBudgetCap =
    normalizedThreshold !== 'NONE' &&
    Number.isFinite(budgetCap) &&
    estimatedMonthlyImpactUsd > budgetCap;

  const passed = !hasSeverityViolation && !exceedsBudgetCap;

  const corePayload = {
    schemaVersion: 'gilman.crossfinops.github.v1',
    vendor: VENDOR_BRAND,
    zeroSourceEgress: true,
    verdict: passed ? 'PASS' : 'FAIL',
    repository,
    prNumber: String(prNumber ?? ''),
    headSha: String(headSha ?? ''),
    evaluatedAt,
    policy: {
      maxMonthlyCostImpactUsd: Number.isFinite(budgetCap) ? budgetCap : 500,
      failOnSeverity: normalizedThreshold,
      maxSnowflakeWarehouseSize: normalizeWarehouseSize(maxSnowflakeWarehouseSize) || 'LARGE',
      maxAutoSuspendSeconds: Number(maxAutoSuspendSeconds) || 300
    },
    summary: {
      sqlFilesCount: scannedSqlFiles.length,
      terraformFilesCount: scannedTerraformFiles.length,
      llmFilesCount: scannedLlmFiles.length,
      totalFindings: findings.length,
      counts,
      estimatedMonthlyImpactUsd,
      estimatedAnnualizedImpactUsd,
      costRiskTier,
      exceedsBudgetCap
    },
    scannedFiles: {
      sql: scannedSqlFiles.sort(),
      terraform: scannedTerraformFiles.sort(),
      llm: scannedLlmFiles.sort()
    },
    findings
  };

  const reportSha256 = sha256Hex(canonicalJson(corePayload));
  const report = {
    ...corePayload,
    reportSha256
  };

  const sarif = buildCrossFinOpsSarif({ findings, repository });
  const csv = buildFinOpsCsv(findings);
  const summaryMarkdown = renderStepSummary({ report, reportSha256 });

  return {
    passed,
    reportSha256,
    report,
    sarif,
    csv,
    summaryMarkdown
  };
}

function parseBooleanInput(raw, fallback) {
  if (raw === undefined || raw === null || raw === '') return fallback;
  return String(raw).trim().toLowerCase() === 'true';
}

function loadJsonInput(raw, fallback) {
  if (!raw || !String(raw).trim()) return fallback;
  const trimmed = String(raw).trim();
  if (trimmed.startsWith('[') || trimmed.startsWith('{')) {
    return JSON.parse(trimmed);
  }
  if (fs.existsSync(trimmed)) {
    return JSON.parse(fs.readFileSync(trimmed, 'utf8'));
  }
  return fallback;
}

function appendGitHubOutput(outputFile, outputs) {
  if (!outputFile) return;
  const lines = Object.entries(outputs).map(([k, v]) => `${k}=${String(v ?? '')}`);
  fs.appendFileSync(outputFile, `${lines.join('\n')}\n`, 'utf8');
}

export function runAction(env = process.env) {
  const getInput = (name, fallback = '') => {
    const key = `INPUT_${name.toUpperCase().replace(/ /g, '_')}`;
    const altKey = `INPUT_${name.toUpperCase().replace(/-/g, '_')}`;
    return env[key] ?? env[altKey] ?? fallback;
  };

  const scanDir = getInput('scan-dir', '.');
  const changedFiles = loadJsonInput(getInput('changed-files-json', '[]'), []);
  const repository = getInput('repository') || env.GITHUB_REPOSITORY || 'unknown/repo';
  const prNumber = getInput('pr-number') || '';
  const headSha = getInput('head-sha') || env.GITHUB_SHA || '';

  const result = evaluateCrossFinOpsGate({
    scanDir,
    changedFiles: Array.isArray(changedFiles) ? changedFiles : [],
    maxMonthlyCostImpactUsd: Number(getInput('max-monthly-cost-impact-usd', '500')),
    failOnSeverity: getInput('fail-on-severity', 'HIGH'),
    maxSnowflakeWarehouseSize: getInput('max-snowflake-warehouse-size', 'LARGE'),
    maxAutoSuspendSeconds: Number(getInput('max-auto-suspend-seconds', '300')),
    repository,
    prNumber,
    headSha
  });

  const outputDir = path.resolve(getInput('output-dir', 'crossfinops-reports'));
  fs.mkdirSync(outputDir, { recursive: true });
  const reportPath = path.join(outputDir, 'crossfinops-report.json');
  const sarifPath = path.join(outputDir, 'crossfinops.sarif');
  const csvPath = path.join(outputDir, 'crossfinops-findings.csv');

  fs.writeFileSync(reportPath, `${JSON.stringify(result.report, null, 2)}\n`, 'utf8');
  fs.writeFileSync(sarifPath, `${JSON.stringify(result.sarif, null, 2)}\n`, 'utf8');
  fs.writeFileSync(csvPath, `${result.csv}\r\n`, 'utf8');

  if (env.GITHUB_STEP_SUMMARY) {
    fs.appendFileSync(env.GITHUB_STEP_SUMMARY, `${result.summaryMarkdown}\n`, 'utf8');
  }

  const s = result.report.summary;
  appendGitHubOutput(env.GITHUB_OUTPUT, {
    passed: String(result.passed),
    'finding-count': String(s.totalFindings),
    'critical-count': String(s.counts.CRITICAL),
    'high-count': String(s.counts.HIGH),
    'medium-count': String(s.counts.MEDIUM),
    'low-count': String(s.counts.LOW),
    'estimated-monthly-impact-usd': String(s.estimatedMonthlyImpactUsd),
    'cost-risk-tier': s.costRiskTier,
    'report-sha256': result.reportSha256,
    'report-path': reportPath,
    'sarif-path': sarifPath,
    'csv-path': csvPath
  });

  const failOnViolation = parseBooleanInput(getInput('fail-on-violation'), true);
  return {
    ...result,
    reportPath,
    sarifPath,
    csvPath,
    exitCode: !result.passed && failOnViolation ? 1 : 0
  };
}

const isMain =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMain) {
  const outcome = runAction(process.env);
  const s = outcome.report.summary;
  console.log(
    `[CrossFinOps for GitHub] verdict=${outcome.report.verdict} findings=${s.totalFindings} risk=${s.costRiskTier} estMonthlyUsd=$${s.estimatedMonthlyImpactUsd}`
  );
  process.exit(outcome.exitCode);
}
