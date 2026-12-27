# Security and threat model

Use the stdio server with a trusted client under one local account. Anyone with access to that account can change configuration, read local reports and modify approvals. Do not expose stdio over a public transport.

The operator selects a trusted Git root and Docker daemon. The repository may contain hostile text. Git configuration, hooks, host binaries and image provenance are part of the trust boundary. Review those before connecting. Never open an untrusted Git directory as the operator.

Only regular, supported blobs enter a temporary snapshot. Symlinks and submodules are skipped. Workers mount that snapshot read-only, without network access or production credentials. Git and AST parsing still run on the host. The worktree check writes temporary Git metadata and runs no project scripts.

Scanner findings are untrusted signals. Paths and line numbers are checked against the snapshot. Original messages, matches and secret values are discarded. File names and repository metadata may still be sensitive. Keep SQLite reports private. Treat partial or failed scans as incomplete.

Image tags can change. Verify the images and pin reviewed digests before relying on them in a controlled deployment. Protect the database directory with user-only permissions and remove old reports according to your retention policy.

## Reporting

Use GitHub private vulnerability reporting if enabled. Otherwise open a minimal issue requesting a private contact. Omit credentials, private source, personal data and reproduction details from public issues.
