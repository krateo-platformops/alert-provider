# hyperdx-proof

Metric and ratio Alerts against a **real HyperDX 2.35.0** (ClickStack 3.2.0, the chart
krateo-observability wraps) on a disposable kind cluster. alert-provider runs from this source tree
as a test binary; its own `bootstrap` provisions HyperDX's admin and keys, as the installer's Job does.

```sh
hack/hyperdx-proof/proof.sh            # KEEP=1 keeps the cluster, WORK=dir keeps the run's files
```

Data: OTLP DELTA sums of `traces.span.metrics.calls` through the real OTel ClickHouse exporter,
97 good and 3 failing every 20s, so every window's failing share is exactly 3%. It checks that a
ratio fires at 2.9% and not at 3.1% (sum and increase), that `between [2%, 4%]` fires and
`[4%, 5%]` does not, that an idle 'above' ratio stays OK while a ratio that would fire at 0 is
refused, that HyperDX's totals equal ClickHouse's K and N, the tile's shape, and the CRD's CEL
rules at the real apiserver. Last run: 18 of 18.

Two facts it established about HyperDX 2.35.0: its external `charts/series` API ignores
`seriesReturnType` (the ratio is proven by alert state instead), and a window with no rows is
evaluated as 0.

Metric `below` rules, in the two shapes of krateo-observability's default alerts (the disk headroom,
and the grouped container-not-ready): HyperDX reads a window with no rows as 0, so a plain `below`
fires on it. alert-provider reads HyperDX's version from `/health` and, from 2.39, pushes the rule as
its shortfall (`FORMULAS=1`: the empty window stays OK, a real value under the threshold, 0 included,
fires, and a control in the old form pushed straight to HyperDX reaches ALERT on the same empty
window). Before 2.39 (`FORMULAS=0`) it pushes the rule as written, the status says the empty window may
fire it, and a real value above the threshold stays OK. An OK counts only with HyperDX's own log
showing at least four completed evaluations of that alert (and, for the empty windows, four empty
windows) and no ALERT state at any poll.

HyperDX's external API (`/api/v2`) allows 100 requests a minute per access key (a 60 second window;
a refusal is a 429 with `Retry-After: 60` and `RateLimit-*` headers). The proof's alert-provider and
its own calls share one key, so the harness calls HyperDX through curl `--retry` (which waits
Retry-After) and `old-form.py` waits and retries up to five times and then fails loudly; the alerts
list is read once per poll.
