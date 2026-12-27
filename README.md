# Sentinel MCP

[![CI](https://github.com/yanhotan/sentinel-mcp/actions/workflows/check.yml/badge.svg)](https://github.com/yanhotan/sentinel-mcp/actions/workflows/check.yml) [![MIT license](https://img.shields.io/badge/license-MIT-238636)](LICENSE) [![Version](https://img.shields.io/badge/version-0.2.0-2563eb)](package.json)

Review committed code with Semgrep and Gitleaks from an MCP client. Sentinel checks each reported location, groups duplicate findings, and adds JavaScript function context for review.

## Quick Start

With Git and Node.js 22.15+ installed, run the policy demo locally. No API key or Docker required.

```sh
git clone https://github.com/yanhotan/sentinel-mcp.git
cd sentinel-mcp
npm ci --ignore-scripts
node demo.js
```

The demo finds two policy settings and previews one fix. The source file stays unchanged.

![MCP policy scan with two findings and an approval diff](examples/session.gif)

Condensed replay of a PowerShell MCP session. [Exported report](examples/report.json) · [Session transcript](examples/session.json) · [Raw timings](examples/benchmark.json)

## Connect your client

Run this command inside the checkout. Paste the generated JSON into your client's MCP configuration, merging the `mcpServers` entries if needed.

```sh
node examples/config.js
```

The configuration uses absolute paths to Node and this checkout. Set `SENTINEL_ROOT` to the trusted Git repository you want to review. For a global CLI, run `npm install -g .` followed by `sentinel-mcp --demo`.

**Tested** with Windows PowerShell 5.1, Node.js 22.15.0 and MCP 2025-06-18 over stdio. The bundled client discovered 12 tools. Claude Code and Cursor remain unverified.

## Measured locally

| Workload | Runs | Median | p95 |
| --- | ---: | ---: | ---: |
| Policy scan, report and patch preview | 50 | 3.56 ms | 5.45 ms |

This measures the built-in policy flow. Docker startup and repository scanning are excluded. [Method and reproduction steps](examples/README.md)

## Review a repository

Start Docker and download the scanner images once.

```sh
docker pull semgrep/semgrep:1.125.0
docker pull zricethezav/gitleaks:v8.24.2
```

Try this request in your MCP client.

> Register this workspace, scan the latest commit in diff mode and poll for completion. List incomplete checks first, then explain the evidence behind each finding.

Use [Semgrep](https://github.com/semgrep/semgrep) directly for custom static rules or [Gitleaks](https://github.com/gitleaks/gitleaks) for a dedicated secrets scan. Sentinel brings both reports into one MCP review with source locations and history.

```mermaid
flowchart LR
  A[MCP client] --> B[Git snapshot]
  B --> C[Semgrep and Gitleaks]
  C --> D[Validated locations]
  D --> E[AST context and guidance]
  E --> F[SQLite and SARIF]
```

| Tools | Purpose |
| --- | --- |
| `register_workspace`, `start_repository_scan` | Pass the returned repo_id and mode `full` or `diff` |
| `get_scan_status`, `cancel_scan` | Monitor or stop work |
| `list_findings`, `explain_finding` | Review evidence by scan and finding ID |
| `search_guidance` | Search six curated entries by keyword or exact CWE |
| `scan_history`, `export_report` | Retrieve recent repository reports as JSON or SARIF |
| `start_scan`, `propose_patch`, `verify_patch` | Check and verify edits to the separate [agent policy](agent.policy) |

## Coverage

Full mode reads supported files at HEAD. Diff mode reviews entire changed files against the first parent. Dirty files, deleted paths, submodules and symlinks are excluded. The snapshot accepts common JS, TS, Python, JSON, YAML, TOML, policy, text and lock files with simple paths. Limits are 250 files, 256 KiB per file, 8 MiB total and 100 returned findings. Check skipped counts and errors before interpreting results.

The bundled Semgrep rules flag JavaScript and Python logging for review. A log call alone does not establish disclosure. Gitleaks runs on the snapshot. Optional `SENTINEL_TRIVY` points to a trusted Trivy JSON report with an added top-level `revision` matching HEAD. Dependency results use the manifest start when no line is available. There is no live dependency database or general data-flow analysis.

Acorn extracts enclosing function ranges for supported JavaScript. The client supplies any language-model reasoning. No source snippets or scanner messages enter the guidance index. Reports persist in `~/.sentinel-mcp/history.db`. A failed engine yields a partial report. A failed snapshot yields a failed job.

## Policy verification

Set `SENTINEL_WORKTREE=1` for a clean committed agent.policy. Review the proposed diff and restart with `SENTINEL_APPROVAL` equal to its patch ID. Repeat the proposal on the same revision and pass the ID as both patch_id and approval_id within five minutes. Clear the environment variable after use. Restarting with unchanged approval permits reuse.

The detached worktree contains only the policy file. Verification reruns the policy checks and removes the worktree. The default demo uses memory. Application source fixes require manual review and project testing.

## Reproduce

- `npm test` checks 32 policy combinations, report normalization, path rejection, partial scans and persistence.
- `npm run integration` requires the images and two commits. It checks both Git modes and worktree cleanup, printing raw and deduplicated counts. Four labelled files exercise log review with two positive and two negative examples.

The synthetic normalization test reduces four records to three unique findings. This measures deduplication only. Detection precision and recall remain unmeasured. See the [threat model](SECURITY.md).
