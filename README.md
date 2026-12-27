# Sentinel MCP

Review committed code with Semgrep and Gitleaks from an MCP client. Sentinel checks each reported location, groups duplicate findings, and adds JavaScript function context for review.

## Quick Start

Use Node.js 22.15+ and Git. From the checkout, run the offline policy demo.

```sh
npm ci --ignore-scripts
node demo.js
```

Install the CLI locally with `npm install -g .`. Run `sentinel-mcp --demo` to preview an approval policy fix. This demo exercises the built-in policy checker only.

## Review a repository

Start Docker and prepare the two worker images.

```sh
docker pull semgrep/semgrep:1.125.0
docker pull zricethezav/gitleaks:v8.24.2
```

Point the server at a trusted Git root. Replace the example path in your MCP client configuration.

```json
{
  "mcpServers": {
    "sentinel": {
      "command": "sentinel-mcp",
      "env": { "SENTINEL_ROOT": "/absolute/path/to/repo" }
    }
  }
}
```

> Register this workspace, start a repository scan in diff mode and poll its status. List incomplete checks first. For each finding, explain the evidence and uncertainty before suggesting a change.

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
