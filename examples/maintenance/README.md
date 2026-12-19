# Planned maintenance

[`maintenance-window.yaml`](maintenance-window.yaml) holds a window declared before a downtime and
closed after it, a past window declared afterwards, and an Alert that opts out of windows. How it
works, and what it costs, is in [usage](../../docs/usage.md#planned-maintenance).

Closing the open window when the cluster is ready again:

```sh
kubectl patch maintenancewindow nightly-scale-down --type merge \
  -p "{\"spec\":{\"end\":\"$(date -u +%Y-%m-%dT%H:%M:%SZ)\"}}"
```

The end is written once. Nothing else of a window changes after it is created except its end, and
its settle until the end is set.
