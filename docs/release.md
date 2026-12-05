---
type: Runbook
title: Release
description: How this repo is built and released.
tags: [observability, alerts]
timestamp: 2026-08-20T00:00:00Z
---

# Release

Tag a **bare semver** (`X.Y.Z`). `release-image.yaml` builds and pushes `ghcr.io/krateo-platformops/alert-provider:<tag>` (owner-derived) with a `/healthz` gate; `release-tag.yaml` stamps `CHART_VERSION` and publishes `oci://ghcr.io/krateo-platformops/charts/alert-provider:<tag>`. Chart and image move together by construction.

## Retracted versions

`retracted-versions.yaml` lists published versions that must not be pinned (installer's CI refuses a pin on one). `hack/retracted-versions.py` guards the format and runs in `make check`: bare `version:` only, `charts` names exactly the charts published here (`alert-provider`, `alert-provider-crds`), and `version` and `use` both exist in the registry.

## Uninstalling the CRD chart

Both CRDs in `alert-provider-crds` (`alerts.observability.krateo.io` and `metrics.observability.krateo.io`) carry `helm.sh/resource-policy: keep`, so uninstalling or replacing the release leaves them in place, and with them every live Alert. Removing a CRD is therefore an explicit step: `kubectl delete crd alerts.observability.krateo.io` deletes every Alert of the cluster, so list them first. `TestTheCRDsAreKeptOnUninstall` renders the chart and asserts the annotation on every CRD.
