#!/usr/bin/env python3
"""Self-test for hack/preflight-refs.py: a registry that does not ANSWER is not a missing reference.

No network: urlopen and sleep are replaced. Run: python3 hack/preflight-refs-selftest.py
"""
import email.message
import importlib.util
import io
import pathlib
import sys
import urllib.error

SCRIPT = pathlib.Path(__file__).resolve().parent / "preflight-refs.py"
spec = importlib.util.spec_from_file_location("preflight_refs", SCRIPT)
pf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pf)

failures = []


def check(name, cond, detail=""):
    print("%-4s %s %s" % ("ok" if cond else "FAIL", name, detail))
    if not cond:
        failures.append(name)


class Resp:
    def __init__(self, status=200, body=b"{}"):
        self.status = status
        self._b = io.BytesIO(body)

    def read(self, *a):
        return self._b.read(*a)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def http_error(code, **headers):
    h = email.message.Message()
    for k, v in headers.items():
        h[k.replace("_", "-")] = v
    return urllib.error.HTTPError("https://r/v2/x", code, "x", h, io.BytesIO(b""))


def run(script):
    """registry_get against a registry that answers script[i] on call i (Resp, an exception, or a callable)."""
    calls, sleeps = [], []
    def fake(req, timeout=None):
        i = len(calls)
        calls.append(getattr(req, "full_url", req))
        step = script[min(i, len(script) - 1)]
        if isinstance(step, BaseException):
            raise step
        return step
    pf.urllib.request.urlopen = fake
    pf.time.sleep = sleeps.append
    code = pf.registry_get("registry.example.org", "org/img", "1.0.0")
    return code, calls, sleeps


# 1. 429 then 200: retried, and the answer is the real one.
code, calls, sleeps = run([http_error(429), Resp(200)])
check("429 then 200 resolves", code == 200 and len(calls) == 2, "%r %r" % (code, calls))

# 2. Retry-After is honoured (seconds), and capped.
code, calls, sleeps = run([http_error(429, Retry_After="7"), Resp(200)])
check("Retry-After 7 waits 7", sleeps == [7], repr(sleeps))
code, calls, sleeps = run([http_error(429, Retry_After="3600"), Resp(200)])
check("Retry-After is capped", sleeps == [pf.MAX_WAIT], repr(sleeps))

# 3. Always 429: a limited number of attempts, and the code that comes back is "did not answer".
code, calls, sleeps = run([http_error(429)])
check("always 429: ATTEMPTS tries then 429", code == 429 and len(calls) == pf.ATTEMPTS, "%r %d" % (code, len(calls)))
check("429 is reported as not answering", pf.unanswered(code))

# 4. 5xx and a timeout are the same.
code, calls, sleeps = run([http_error(503), OSError("timed out")])
check("5xx then timeout, forever: not answering", pf.unanswered(code) and len(calls) == pf.ATTEMPTS, repr(code))

# 5. 404 and 401 (with no usable challenge) are answers: one call, no retry, not "unanswered".
for want in (404, 401):
    code, calls, sleeps = run([http_error(want)])
    check("%d is final on the first try" % want, code == want and len(calls) == 1 and not pf.unanswered(code), repr(code))

# 6. The Bearer challenge's token service answering 429 is not a missing reference either.
chal = 'Bearer realm="https://auth.example.org/token",service="r"'
code, calls, sleeps = run([http_error(401, WWW_Authenticate=chal), http_error(429)])
check("429 from the token service is not a 401", pf.unanswered(code), repr(code))

# 7. The report: a reference that was not checked is not listed as unresolvable, and exits 2.
out = io.StringIO()
real_out, real_get = sys.stdout, pf.registry_get
sys.stdout = out
try:
    charts = [("registry.example.org", "org/chart", "1.0.0", "a.yaml", 3)]
    images = [("registry.example.org", "org/img", "1.0.0", "b.yaml", 4)]
    bad, unchecked = pf.check_all(charts, images, get=lambda h, p, v: 429 if p == "org/img" else 404)
finally:
    sys.stdout = real_out
text = out.getvalue()
check("404 is bad, 429 is unchecked", len(bad) == 1 and len(unchecked) == 1 and bad[0][0] == "chart" and unchecked[0][0] == "image")
check("the listing marks the unchecked one SKIP", "SKIP " in text and "FAIL" in text, text)

if failures:
    print("\nFAILED: " + ", ".join(failures))
    sys.exit(1)
print("\nall passed")
