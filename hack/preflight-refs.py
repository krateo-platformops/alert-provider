#!/usr/bin/env python3
"""Resolve every chart and image reference in a repository. Fail if any does not exist.

Four separate outages in this platform were the same defect: a pinned chart or image that
resolved to nothing. Each surfaced 30-45 minutes into a live cluster rebuild, as an opaque
ImagePullBackOff or a composition that reported Ready=True while deploying nothing. Each
would have taken seconds to catch here.

Deliberately regex-driven, not YAML-parsed: most of these files are Helm templates, so they
are not valid YAML, and the references live in printf blocks and doc comments as often as in
values. Matching text finds them all.

Exit 1 if any reference is unresolvable. Exit 2 if none is, but some could not be checked because the
registry did not answer (HTTP 429, 5xx, timeout) after the retries: that says nothing about the reference.
"""
import base64, email.utils, json, os, re, sys, time, urllib.error, urllib.parse, urllib.request

TIMEOUT = 25
# A registry that answers 429 or 5xx, or does not answer, is retried this many times in all, waiting
# Retry-After (at most MAX_WAIT seconds) or else the BACKOFF steps. Not a fact about the reference.
ATTEMPTS = 4
BACKOFF = (3, 8, 15)
MAX_WAIT = 60

# oci://host/path/chart  — the chart's version is looked for nearby (see pair_version)
OCI = re.compile(r'oci://([a-z0-9.-]+)/([a-zA-Z0-9._/-]+)')
# host/path:tag — an image. Requires a dot in the host so `foo/bar:baz` in prose is skipped.
IMG = re.compile(r'\b([a-z0-9-]+(?:\.[a-z0-9-]+)+)/([a-zA-Z0-9._/-]+):([a-zA-Z0-9._-]+)\b')
VERSION_NEAR = re.compile(r'version:\s*"?([0-9]+\.[0-9]+\.[0-9]+[^"\s]*)"?')

# Anything templated, placeholder, or obviously not a literal.
#   \.\.\.  -- `ghcr.io/.../name:1.2.3` is the usual way docs and comments elide an org.
#             It parses as a perfectly good reference and is never a real one.
SKIP = re.compile(r'\{\{|\$\{|%[sqvd]|CHART_VERSION|VERSION|<[a-zA-Z]|x\.y\.z|\.\.\.|latest$')


class NoAnswer(Exception):
    """The registry (or the path to it) did not ANSWER: HTTP 429, a 5xx, a reset, a timeout, DNS.

    That says nothing about whether the reference exists. 404 and 401 are answers about the
    reference; this is not, and it must never be reported as "unresolvable".
    """

    def __init__(self, code, retry_after=None):
        Exception.__init__(self, "HTTP %s" % code if code else "no HTTP response")
        self.code = code
        self.retry_after = retry_after


def unanswered(code):
    """True for a status that means the registry did not answer (0 = no HTTP response at all)."""
    return code == 0 or code == 429 or code >= 500


def retry_after_seconds(headers):
    """A Retry-After header (seconds, or an HTTP date) as a number of seconds, or None."""
    v = headers.get("Retry-After") if headers is not None else None
    if not v:
        return None
    try:
        return max(0, int(v))
    except ValueError:
        pass
    try:
        when = email.utils.parsedate_to_datetime(v)
        return max(0, int(when.timestamp() - time.time()))
    except Exception:
        return None


def open_or_no_answer(req):
    """urlopen that turns "the registry did not answer" into NoAnswer; other HTTP errors pass."""
    try:
        return urllib.request.urlopen(req, timeout=TIMEOUT)
    except urllib.error.HTTPError as e:
        if unanswered(e.code):
            raise NoAnswer(e.code, retry_after_seconds(e.headers))
        raise
    except Exception:
        raise NoAnswer(0)


def ghcr_token(repo):
    url = "https://%s/token?scope=repository:%s:pull" % ("ghcr.io", repo)
    try:
        with open_or_no_answer(url) as r:
            return json.load(r).get("token", "")
    except urllib.error.HTTPError:
        return ""


def registry_get(host, repo, ref):
    """registry_get_once, retried while the registry does not ANSWER.

    429, 5xx and "no response" are the registry or the runner's path to it having a bad
    moment, not a fact about the reference: retried up to ATTEMPTS times, waiting what
    Retry-After says (capped at MAX_WAIT) or else BACKOFF. If it stays that way the last
    code is returned and main() reports the reference as NOT CHECKED. 401 and 404 are answers
    about the reference and are never retried, so a missing or private package fails at once.
    """
    last = 0
    for attempt in range(ATTEMPTS):
        try:
            return registry_get_once(host, repo, ref)
        except NoAnswer as e:
            last = e.code
            if attempt == ATTEMPTS - 1:
                break
            wait = e.retry_after if e.retry_after is not None else BACKOFF[min(attempt, len(BACKOFF) - 1)]
            time.sleep(min(wait, MAX_WAIT))
    return last


def registry_get_once(host, repo, ref):
    """HEAD-ish GET of a manifest, ANONYMOUSLY. Returns HTTP status; raises NoAnswer.

    401 counts as a failure and that is deliberate: the child's kubelet and core-provider
    pull without credentials, so "exists but needs auth" is indistinguishable from "gone"
    at the point where it matters. A private package fails provisioning exactly like a
    missing one.
    """
    if host == "ghcr.io":
        tok = ghcr_token(repo)
        auth = {"Authorization": "Bearer " + tok} if tok else {}
        base = "https://ghcr.io/v2"
    elif host in ("docker.io", "registry-1.docker.io"):
        # Docker Hub official images ("rabbitmq", "nginx") live under library/. Querying
        # the bare name returns 401, which would flag every official image as broken —
        # the exact cry-wolf failure that gets a check disabled.
        if "/" not in repo:
            repo = "library/" + repo
        u = "https://auth.docker.io/token?service=registry.docker.io&scope=repository:%s:pull" % repo
        try:
            with open_or_no_answer(u) as r:
                tok = json.load(r)["token"]
        except urllib.error.HTTPError:
            tok = ""
        auth = {"Authorization": "Bearer " + tok} if tok else {}
        base = "https://registry-1.docker.io/v2"
    else:  # quay.io and other anonymous-friendly registries
        auth = {}
        base = "https://%s/v2" % host

    hdrs = dict(auth)
    hdrs["Accept"] = ",".join([
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
    ])
    url = "%s/%s/manifests/%s" % (base, repo, ref)
    try:
        with open_or_no_answer(urllib.request.Request(url, headers=hdrs)) as r:
            return r.status
    except urllib.error.HTTPError as e:
        # A registry fronting another one (docker.hyperdx.io -> Docker Hub) answers 401 with the
        # standard Bearer challenge. Follow it ANONYMOUSLY, once: still no credentials, so a
        # private image keeps failing exactly as before, and a public one stops crying wolf.
        tok = anonymous_token(e.headers.get("WWW-Authenticate", "")) if e.code == 401 else ""
        if not tok:
            return e.code
        hdrs["Authorization"] = "Bearer " + tok
        try:
            with open_or_no_answer(urllib.request.Request(url, headers=hdrs)) as r:
                return r.status
        except urllib.error.HTTPError as e2:
            return e2.code


CHALLENGE = re.compile(r'(\w+)="([^"]*)"')


def anonymous_token(www_authenticate):
    """An anonymous pull token from a registry's Bearer challenge, or "" if there is none.

    Raises NoAnswer when the token service itself does not answer (429 included): a missing
    token then says nothing about the reference.
    """
    if not www_authenticate.lower().startswith("bearer "):
        return ""
    p = dict(CHALLENGE.findall(www_authenticate))
    realm = p.get("realm", "")
    if not realm.startswith("https://"):
        return ""
    q = urllib.parse.urlencode({k: p[k] for k in ("service", "scope") if k in p})
    try:
        with open_or_no_answer(realm + ("?" + q if q else "")) as r:
            d = json.load(r)
            return d.get("token") or d.get("access_token") or ""
    except urllib.error.HTTPError:
        return ""


NAME_NEAR = re.compile(r'^\s*(?:chart|name):\s*"?([a-z0-9][a-z0-9._-]*)"?\s*$')


def pair_name(lines, idx):
    """Find the chart NAME declared near an oci:// line.

    Several repos pin `repo: oci://host/org/charts` with the chart name in a separate
    `chart:` or `name:` key. Querying the repo root instead of the chart is meaningless —
    it fails for every pin, correct or not, which would make this check pure noise.
    """
    for off in (0, 1, 2, -1, -2, 3, -3):
        j = idx + off
        if 0 <= j < len(lines):
            m = NAME_NEAR.match(lines[j])
            if m:
                return m.group(1)
    return None


def pair_version(lines, idx):
    """Find the chart version declared near an oci:// line.

    Charts are pinned in several shapes across these repos — {url, version},
    {repo, chart, version}, and printf blocks where the two are lines apart — so look in a
    small window both ways rather than assuming one layout.
    """
    for off in (0, 1, 2, -1, -2, 3, -3):
        j = idx + off
        if 0 <= j < len(lines):
            m = VERSION_NEAR.search(lines[j])
            if m and not SKIP.search(m.group(1)):
                return m.group(1)
    return None


REPO_LINE = re.compile(r'^\s*repository:\s*["\']?([a-zA-Z0-9][a-zA-Z0-9._/-]*)["\']?\s*(?:#.*)?$')
TAG_LINE = re.compile(r'^\s*tag:\s*["\']?([a-zA-Z0-9][a-zA-Z0-9._-]*)["\']?\s*(?:#.*)?$')
REG_LINE = re.compile(r'^\s*registry:\s*["\']?([a-zA-Z0-9._-]*)["\']?\s*(?:#.*)?$')


def split_image(lines, idx):
    """Pair a `repository:` line with its neighbouring `tag:` (and optional `registry:`).

    This is the DOMINANT way Helm charts declare images:

        image:
          repository: ghcr.io/org/name
          tag: "1.2.3"

    The single-line matcher never sees these, which is not a corner case — it is most
    charts. It cost a real miss: nutanix-v4-proxy referenced
    ghcr.io/krateo-blueprints/nutanix-v4-proxy, an image that does not exist, and the
    check reported "all references resolve" because it found nothing to check.
    """
    m = REPO_LINE.match(lines[idx])
    if not m:
        return None
    repo = m.group(1)
    if repo.startswith("oci://") or SKIP.search(lines[idx]):
        return None            # chart dependency, handled by the OCI matcher
    tag = registry = None
    for off in (1, 2, 3, -1, -2, -3, 4, -4):
        j = idx + off
        if not (0 <= j < len(lines)):
            continue
        if tag is None:
            t = TAG_LINE.match(lines[j])
            if t and not SKIP.search(t.group(1)):
                tag = t.group(1)
        if registry is None:
            r = REG_LINE.match(lines[j])
            if r is not None:
                registry = r.group(1)
    if not tag:
        return None                     # no resolvable tag -> cannot check, skip
    if registry:
        host, path = registry, repo
    elif "/" in repo and "." in repo.split("/")[0]:
        host, path = repo.split("/", 1)  # repository already carries the host
    else:
        host, path = "docker.io", repo   # bare name -> Docker Hub (library/ added later)
    return host, path, tag


def scan(root):
    charts, images = set(), set()
    for dirpath, dirnames, filenames in os.walk(root):
        # testdata/ holds recorded fixtures, which nothing deploys.
        dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules", "charts", "tests", "testdata")]
        for fn in filenames:
            if not fn.endswith((".yaml", ".yml", ".tpl", ".json")):
                continue
            p = os.path.join(dirpath, fn)
            try:
                lines = open(p, encoding="utf-8", errors="replace").read().split("\n")
            except Exception:
                continue
            rel = os.path.relpath(p, root)
            for i, line in enumerate(lines):
                for m in OCI.finditer(line):
                    host, path = m.group(1), m.group(2).rstrip('"\'/,')
                    if SKIP.search(m.group(0)):
                        continue
                    ver = pair_version(lines, i)
                    # `oci://host/org/charts` is a repo root, not a chart. Append the
                    # chart name from a neighbouring key when the path clearly lacks one.
                    if path.rsplit("/", 1)[-1] in ("charts", "chart"):
                        nm = pair_name(lines, i)
                        if nm:
                            path = path + "/" + nm
                        else:
                            continue  # repo root with no resolvable chart name — not a ref
                    if ver:
                        charts.add((host, path, ver, rel, i + 1))
                sp = split_image(lines, i)
                if sp:
                    images.add((sp[0], sp[1], sp[2], rel, i + 1))
                for m in IMG.finditer(line):
                    host, path, tag = m.group(1), m.group(2), m.group(3)
                    if SKIP.search(m.group(0)) or host.endswith((".krateo.dev", ".svc")):
                        continue
                    # A web link, not an image. `https://wiki.xen.org/wiki/Bus:Device.Function`
                    # in an OpenAPI description matches host/path:tag exactly, and these repos
                    # vendor tens of thousands of lines of upstream specs full of such links.
                    # No image reference is ever written with a scheme, so this discriminates
                    # precisely -- unlike skipping prose keys, which would also have to guess
                    # at block scalars and would start losing real references.
                    if line[:m.start()].rstrip().endswith("//"):
                        continue
                    if "/" not in path and host.count(".") < 1:
                        continue
                    images.add((host, path, tag, rel, i + 1))
    return charts, images


def check_all(charts, images, get=None):
    """Resolve every reference; returns (bad, unchecked), each a list of (kind, ref, rel, ln, code)."""
    get = get or registry_get
    bad, unchecked = [], []
    for kind, label, refs in (("chart", "chart references", charts), ("image", "image references", images)):
        print("%s (%d)" % (label, len(refs)))
        for host, path, ver, rel, ln in sorted(refs):
            code = get(host, path, ver)
            name = "%s/%s:%s" % (host, path, ver)
            if code == 200:
                status = "OK"
            elif unanswered(code):
                status = "SKIP"
                unchecked.append((kind, name, rel, ln, code))
            else:
                status = "FAIL"
                bad.append((kind, name, rel, ln, code))
            print("  %-4s %s   (%s:%d)" % (status, name, rel, ln))
        print()
    return bad, unchecked


def main():
    root = sys.argv[1] if len(sys.argv) > 1 else "."
    charts, images = scan(root)
    bad, unchecked = check_all(charts, images)
    if bad:
        print("UNRESOLVABLE REFERENCES: %d" % len(bad))
        for kind, ref, rel, ln, code in bad:
            print("  %-6s %s  -> HTTP %s   %s:%d" % (kind, ref, code, rel, ln))
        print()
        print("A reference that does not resolve here fails at provisioning time instead,")
        print("as an ImagePullBackOff or a composition that reports Ready=True and deploys nothing.")
    if unchecked:
        print("REGISTRY REFUSED TO ANSWER, REFERENCE NOT CHECKED: %d" % len(unchecked))
        for kind, ref, rel, ln, code in unchecked:
            print("  %-6s %s  -> %s after %d attempts   %s:%d" % (
                kind, ref, "HTTP %s" % code if code else "no HTTP response", ATTEMPTS, rel, ln))
        print()
        print("This is not a finding about the reference: the registry answered 429, a 5xx or nothing")
        print("every time. Nothing was verified for these; run the check again later.")
    if bad:
        return 1
    if unchecked:
        return 2
    print("all references resolve")
    return 0


if __name__ == "__main__":
    sys.exit(main())
