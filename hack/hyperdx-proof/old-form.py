#!/usr/bin/env python3
"""Create a HyperDX alert in the OLD form, straight through HyperDX's API: a plain `below` on the
metric, as alert-provider pushed it before it turned the rule into its shortfall. The proof uses it
as a control: on an empty window it must reach ALERT, which shows the window really was empty and
evaluated, and that the shortfall form's OK is the fix, not a quiet series.

usage: HDX_KEY=... old-form.py API_URL NAME disk|container [grouped]"""
import json
import os
import sys
import urllib.request

base, name, shape = sys.argv[1], sys.argv[2], sys.argv[3]
key = os.environ["HDX_KEY"]


def call(method, path, body=None):
    r = urllib.request.Request(base + path, method=method,
                               data=None if body is None else json.dumps(body).encode(),
                               headers={"Authorization": "Bearer " + key, "Content-Type": "application/json"})
    with urllib.request.urlopen(r, timeout=60) as f:
        d = json.load(f)
    return d.get("data", d) if isinstance(d, dict) else d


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
