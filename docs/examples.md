---
type: ExampleIndex
title: Examples
description: Runnable examples index.
tags: [observability, alerts]
timestamp: 2026-08-20T00:00:00Z
---

# Examples

See [`examples/webhook/`](../examples/webhook/) for a sample HyperDX notification payload.

See [`examples/alerts/`](../examples/alerts/) for example `Alert` CRs (the chart seeds none by default; the platform's defaults ship in krateo-observability), and the rules for writing your own (SQL `where`, platform scoping).

See [`examples/maintenance/`](../examples/maintenance/) for a `MaintenanceWindow` declared before a downtime, one declared afterwards, and an `Alert` that opts out of windows.
