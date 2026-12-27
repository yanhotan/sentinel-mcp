# Reproduce the MCP session

From the checkout after running `npm ci --ignore-scripts`, run the included client in Windows PowerShell 5.1.

```powershell
.\examples\replay.ps1
```

The client starts the actual server over stdio, sends initialize and notifications/initialized, and discovers the tool list. It captures one example, warms up with five scenarios and measures 50 more in the same process. Each iteration checks the results. Failures stop the run.

Each sample registers the bundled workspace, starts a policy scan, polls for completion, exports JSON and requests a patch preview. It checks for two findings and the proposed approval change. No patch is applied.

Elapsed times include client JSON handling, stdio round trips, polling and assertions. The stopwatch excludes process startup, handshake, discovery, warmups and writing artifacts. Median averages ranks 25 and 26. The nearest-rank 95th percentile uses rank 48.

The published run used Windows on an Intel Core i7-11600H with Node.js 22.15.0. [All 50 durations](benchmark.json) are in milliseconds. Repeating a fixed workload measures latency variation. It provides no estimate of vulnerability detection accuracy.

## Refresh the artifacts

These commands overwrite the example files. The GIF renders selected calls and response fields at a fixed playback speed. It omits intermediate polls and session IDs.

```powershell
.\examples\replay.ps1 -Save
.\examples\render.ps1
```

[JSON report](report.json) · [Transcript](session.json) · [Replay](session.gif)
