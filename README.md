# Sentinel MCP

Review AI agent policies before deployment. Sentinel flags risky settings, links each finding to the exact line, and verifies proposed changes in memory.

## Quick Start

From the cloned repository, run the demo with Node.js 22.15 or later.

```sh
node demo.js
```

The demo finds two policy issues. It previews a change to require approval, verifies the change, and leaves the document trust finding open. The original file stays unchanged.

Install the CLI from this checkout with npm.

```sh
npm install -g .
sentinel-mcp --demo
```

No API key or external service is required. Run `sentinel-mcp` without flags to start the MCP server over stdio.

## Connect an MCP client

```json
{
  "mcpServers": {
    "sentinel": {
      "command": "sentinel-mcp"
    }
  }
}
```

The server defaults to the bundled example. Set `SENTINEL_ROOT` in the server environment to a trusted local directory containing [agent.policy](agent.policy). Use the same five keys and one setting per line.

## Review workflow

| Tools | Purpose |
| --- | --- |
| `register_workspace`, `start_scan` | Identify the configured directory and snapshot its policy |
| `get_scan_status`, `cancel_scan` | Poll or cancel queued work |
| `list_findings`, `explain_finding` | Inspect line evidence, CWE references and remediation |
| `propose_patch`, `verify_patch` | Preview a one-line diff and validate its effect |
| `export_report` | Return JSON or SARIF 2.1.0 |

The parser accepts a closed set of values. It rejects missing keys, duplicates and free-form text. The MCP client receives structured evidence for its own reasoning. The server makes every policy decision deterministically.

| Setting | Accepted values, preferred first |
| --- | --- |
| requireApproval | true, false |
| isolateTenants | true, false |
| trustDocuments | false, true |
| credentialSource | environment, inline |
| dependencySource | locked, floating |

Verification defaults to disabled. Review the diff, then restart with `SENTINEL_APPROVAL` set to its patch ID. Repeat the scan and proposal and supply that ID as both `patch_id` and `approval_id` within five minutes. The ID covers the directory, policy digest and diff. Clear the environment variable after use. Restarting with the same approval allows reuse.

## Evaluation and limits

Run `npm test` to check all 32 policy combinations, invalid inputs, scope and approval handling. These tests measure agreement with the policy table. They provide no estimate of real-world vulnerability detection.

The server reads one policy file in a trusted directory. It does not inspect application code, credentials, dependency graphs or Git history. Verification rescans a copy in memory. Runtime enforcement and application tests remain separate. Restart after 100 scans to clear session state.
