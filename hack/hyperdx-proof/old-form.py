#!/usr/bin/env python3
"""Create a HyperDX alert in the OLD form, straight through HyperDX's API: a plain `below` on the
metric, as alert-provider pushed it before it turned the rule into its shortfall. The proof uses it
as a control: on an empty window it must reach ALERT, which shows the window really was empty and
evaluated, and that the shortfall form's OK is the fix, not a quiet series.

usage: HDX_KEY=... old-form.py API_URL NAME disk|container [grouped]"""
import json
import os
import sys
import time
import urllib.error
import urllib.request

base, name, shape = sys.argv[1], sys.argv[2], sys.argv[3]
key = os.environ["HDX_KEY"]


# HyperDX's external API (/api/v2) allows 100 requests a minute per access key, and the proof's
# alert-provider uses the same key, so a call here can be refused with a 429. It then carries
# Retry-After (the whole window, 60s) and RateLimit-Reset. Wait that long, at most MAX_WAIT, and
# give up loudly after RETRIES refusals rather than let a later check fail on a missing alert.
RETRIES = 5
MAX_WAIT = 90


def wait_for(headers, attempt):
    for h in ("Retry-After", "RateLimit-Reset"):
        try:
            return min(max(float(headers.get(h)), 0), MAX_WAIT)
        except (TypeError, ValueError):
            pass
    return min(2 ** attempt, MAX_WAIT)


def call(method, path, body=None):
    for attempt in range(RETRIES + 1):
        r = urllib.request.Request(base + path, method=method,
                                   data=None if body is None else json.dumps(body).encode(),
                                   headers={"Authorization": "Bearer " + key, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(r, timeout=60) as f:
                d = json.load(f)
            return d.get("data", d) if isinstance(d, dict) else d
        except urllib.error.HTTPError as e:
            if e.code != 429:
                raise
            if attempt == RETRIES:
                sys.exit(f"old-form: {method} {path} still answered 429 after {RETRIES} retries")
            wait = wait_for(e.headers, attempt)
            print(f"old-form: {method} {path} answered 429, retrying in {wait:g}s ({attempt + 1}/{RETRIES})", file=sys.stderr)
            time.sleep(wait)


src = next(s["id"] for s in call("GET", "/api/v2/sources") if s.get("kind") == "metric")
hook = call("GET", "/api/v2/webhooks")[0]["id"]


def absent(k, v):
    return f"(Attributes['{k}'] = '{v}' OR ResourceAttributes['{k}'] = '{v}')"


if shape == "disk":
    select = {"aggFn": "max", "where": absent("disk", "ghost"), "whereLanguage": "sql", "metricName": "proof.disk.available",
              "metricType": "gauge", "valueExpression": "Value"}
    config, threshold = {}, 3221225472
else:
    select = {"aggFn": "max", "where": absent("k8s.namespace.name", "ghost-ns"), "whereLanguage": "sql",
              "metricName": "proof.container.ready", "metricType": "gauge", "valueExpression": "Value"}
    config, threshold = {"groupBy": "ServiceName"}, 1
tile = {"id": "ctl", "x": 0, "y": 0, "w": 6, "h": 3, "name": name,
        "config": {"displayType": "line", "sourceId": src, "asRatio": False, "fillNulls": True, "select": [select], **config}}
d = call("POST", "/api/v2/dashboards", {"name": name, "tiles": [tile], "tags": []})
tile_id = d["tiles"][0]["id"]
a = call("POST", "/api/v2/alerts", {"name": name, "source": "tile", "dashboardId": d["id"], "tileId": tile_id, "interval": "1m",
                                    "threshold": threshold, "thresholdType": "below",
                                    "channel": {"type": "webhook", "webhookId": hook}, "message": "old-form control"})
print(a["id"])
