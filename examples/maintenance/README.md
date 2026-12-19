# Planned maintenance

[`maintenance-window.yaml`](maintenance-window.yaml) holds a window declared before a downtime and
closed after it, a past window declared afterwards, and an Alert that opts out of windows. How it
works, and what it costs, is in [usage](../../docs/usage.md#planned-maintenance).

Closing the open window when the cluster is ready again:

```sh
kubectl patch maintenancewindow nightly-scale-down --type merge \
  -p "{\"spec\":{\"end\":\"$(date -u +%Y-%m-%dT%H:%M:%SZ)\"}}"
```

Once set, the end can only move earlier. Nothing else of a window changes after it is created
except its settle, until the end is set.

What a window costs, and what to say wherever one is shown:

- A real fault that begins inside a window is seen `settle` plus the Alert's `interval` after the
  window ends, at the earliest.
- An Alert with a long interval is suppressed for that long after each window: with a window every
  night, a `1d` Alert never opens an incident. Give an Alert that must still be heard
  `maintenancePolicy: Ignore`, or a shorter interval.
- The end can only move earlier once set, never later and never removed. If it was mistyped, patch
  the right, earlier time; the window's effect ends at once. Only a wrong start or reason is
  corrected by deleting the window and declaring it again.
