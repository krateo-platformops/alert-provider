---
type: Runbook
title: Release
description: How this repo is built and released.
tags: [observability, alerts]
timestamp: 2026-08-20T00:00:00Z
---

# Release

Tag a **bare semver** (`X.Y.Z`). `release-tag.yaml` builds and pushes the multi-arch image `ghcr.io/krateo-platformops/alert-provider:<tag>` (owner-derived); `release-oci.yaml` stamps `CHART_VERSION` and publishes **both** charts, `oci://ghcr.io/krateo-platformops/charts/alert-provider:<tag>` and `oci://ghcr.io/krateo-platformops/charts/alert-provider-crds:<tag>`. Both call shared reusables in `krateo-platformops/.github`, pinned by commit.

Chart and image move together by construction, and so do the two charts: one tag stamps the same version into both, which is why `retracted-versions.yaml` lists them under a single entry and why an app pinned past its `-crds` pin is never a shape this repo can produce.

**There is no version literal in the repository to bump.** Both `helm/*/Chart.yaml` carry `version: CHART_VERSION`, substituted at release time from the tag (or from the `chart_version` dispatch input). A release is cut by tagging, never by editing a chart.

`release-image.yaml` no longer exists — it was folded into `release-tag.yaml` when that adopted the shared `component-image-build.yaml`, and its post-build `/healthz` smoke went with it. The reusable build and the `security` workflow are the gates now.

## Rehearsing a release (manual dispatch)

Both release workflows are dispatchable and **neither publishes on a dispatch**: `release-tag.yaml` builds both platforms and pushes nothing (`hack/check-release-tag.sh` fails `make check` if that ever changes), and `release-oci.yaml` rehearses unless `dry_run` is unticked.

A rehearsal still has to be told **which version it is pretending to release**, and `chart_version` is the one input that must be filled in by hand. Both of the values that come to mind are refused:

- **left empty**, it resolves to `github.ref_name`, which on a dispatch is the branch name, not a version. The run is refused as non-semver before anything is packaged (the reusable checks the version in two places, so read the error rather than predicting its wording);
- **set to the latest tag**, it is refused by the chart-version guard. That version is already published, a published chart version is immutable, and the working tree has moved on since the tag, so the run would be repackaging different contents under a published number. The guard fires in a dry run deliberately: a rehearsal that passed it would be a false reassurance about the release that follows.

So pass the **next unpublished** `X.Y.Z`, and confirm it is free first. Check the `-crds` chart as well as the app chart — they share one version line, and a version is free only if it is free in both:

```console
$ NEXT=X.Y.Z   # the version you are about to release or rehearse
$ helm show chart oci://ghcr.io/krateo-platformops/charts/alert-provider-crds --version "$NEXT"
Error: failed to perform "FetchReference" on source: ...alert-provider-crds:X.Y.Z: not found
$ echo $?
1
```

A non-zero exit with `not found` means the version is free. Always pair it with a version you know *is* published (the latest tag will do; `0.2.92` here), so that a registry fault answering "not found" to everything cannot read as free:

```console
$ helm show chart oci://ghcr.io/krateo-platformops/charts/alert-provider-crds --version 0.2.92 >/dev/null
$ echo $?
0
```

If that control does not exit 0, the probe is broken and says nothing about the version you asked about.

Run 48084138490 (2026-12-08) is the worked example of getting this wrong: a rehearsal dispatched with `chart_version: 0.2.93` — the version being *replaced*, not the next one — refused with `pushed nothing. Refused: alert-provider-crds-0.2.93.tgz (published with different contents)`. The refusal was correct; nothing in the repository was wrong, and nothing in it needed changing to make the next dispatch pass.

## Retracted versions

`retracted-versions.yaml` lists published versions that must not be pinned (installer's CI refuses a pin on one). `hack/retracted-versions.py` guards the format and runs in `make check`: bare `version:` only, `charts` names exactly the charts published here (`alert-provider`, `alert-provider-crds`), and `version` and `use` both exist in the registry.

## Uninstalling the CRD chart

All three CRDs in `alert-provider-crds` (`alerts.observability.krateo.io`, `metrics.observability.krateo.io` and `maintenancewindows.observability.krateo.io`) carry `helm.sh/resource-policy: keep`, so uninstalling or replacing the release leaves them in place, and with them every live Alert and every declared window. Removing a CRD is therefore an explicit step: `kubectl delete crd alerts.observability.krateo.io` deletes every Alert of the cluster, so list them first. `TestTheCRDsAreKeptOnUninstall` renders the chart and asserts the annotation on every CRD.
