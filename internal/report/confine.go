package report

import (
	"fmt"
	"regexp"
	"strings"
)

// Confine keeps the parsed analysis v2 (ParseFix's second value) to the namespace ns, in place,
// for the analysis of a tenant's incident. It is the accepting half of the confinement: the
// request asks the agent to read ns only, and whatever comes back that names another namespace,
// or a cluster-scoped object, is dropped here, whatever the agent was told or did.
//
//   - analyzedResources keeps the entries whose namespace is ns; an entry with another namespace,
//     or none (cluster-scoped), is dropped.
//   - sources of type object keep the refs <gvr>/<namespace>/<name> whose namespace is ns. The
//     reasoningTrace's evidenceRefs are renumbered over the sources left.
//   - rootCause.ownerEvidence keeps the items whose ref names no namespace but ns.
//   - howToFix is dropped whole when its applyAction targets another namespace, or a script
//     reads another namespace or all of them (see foreignNamespace); the problems say so, which
//     sends the answer back to the agent as any unusable howToFix is.
//
// It returns what it dropped, one line each, and the howToFix problems; a non-empty first value
// is also written to missingContext, so the incident says what is not in it.
func Confine(v2 map[string]any, ns string) (dropped, fixProblems []string) {
	if ar, ok := v2["analyzedResources"].([]map[string]any); ok {
		var keep []map[string]any
		for _, r := range ar {
			if r["namespace"] == ns {
				keep = append(keep, r)
				continue
			}
			dropped = append(dropped, fmt.Sprintf("analyzedResources: %s/%s", asStr(r["namespace"]), asStr(r["name"])))
		}
		setOrDelete(v2, "analyzedResources", keep, len(keep) > 0)
	}
	if src, ok := v2["sources"].([]map[string]any); ok {
		var keep []map[string]any
		remap := map[int]int{}
		for i, s := range src {
			if s["type"] == "object" && !refInNamespace(asStr(s["ref"]), ns) {
				dropped = append(dropped, "sources: "+asStr(s["ref"]))
				continue
			}
			remap[i] = len(keep)
			keep = append(keep, s)
		}
		if len(keep) != len(src) {
			setOrDelete(v2, "sources", keep, len(keep) > 0)
			if tr, ok := v2["reasoningTrace"].([]map[string]any); ok {
				for _, step := range tr {
					var refs []int
					old, _ := step["evidenceRefs"].([]int)
					for _, r := range old {
						if n, ok := remap[r]; ok {
							refs = append(refs, n)
						}
					}
					if refs == nil {
						refs = []int{}
					}
					step["evidenceRefs"] = refs
				}
			}
		}
	}
	if rc, ok := v2["rootCause"].(map[string]any); ok {
		if ev, ok := rc["ownerEvidence"].([]map[string]any); ok {
			var keep []map[string]any
			for _, e := range ev {
				if ownerRefInNamespace(asStr(e["kind"]), asStr(e["ref"]), ns) {
					keep = append(keep, e)
					continue
				}
				dropped = append(dropped, "rootCause.ownerEvidence: "+asStr(e["ref"]))
			}
			if len(keep) == 0 {
				delete(rc, "ownerEvidence")
			} else {
				rc["ownerEvidence"] = keep
			}
		}
	}
	if fix, ok := v2["howToFix"].(map[string]any); ok {
		if why := foreignFix(fix, ns); why != "" {
			delete(v2, "howToFix")
			dropped = append(dropped, "howToFix: "+why)
			fixProblems = []string{"howToFix reads or changes outside namespace " + ns + " (" + why + "); it may touch only that namespace"}
		}
	}
	if len(dropped) > 0 {
		mc, _ := v2["missingContext"].([]string)
		if len(mc) > 63 {
			mc = mc[:63]
		}
		v2["missingContext"] = append(mc, fmt.Sprintf("%d item(s) outside namespace %s were left out of this analysis.", len(dropped), ns))
	}
	return dropped, fixProblems
}

func setOrDelete(m map[string]any, k string, v []map[string]any, ok bool) {
	if ok {
		m[k] = v
	} else {
		delete(m, k)
	}
}

func asStr(v any) string { s, _ := v.(string); return s }

// refInNamespace reads a source ref <gvr>/<namespace>/<name>: its second-to-last segment.
func refInNamespace(ref, ns string) bool {
	parts := strings.Split(strings.TrimSpace(ref), "/")
	return len(parts) >= 3 && parts[len(parts)-2] == ns
}

// ownerRefInNamespace reads an ownerEvidence ref group/Kind/namespace/name (kind component,
// config or log); a trace id names no namespace.
func ownerRefInNamespace(kind, ref, ns string) bool {
	if kind == "trace" {
		return true
	}
	parts := strings.Split(strings.TrimSpace(ref), "/")
	return len(parts) >= 4 && parts[len(parts)-2] == ns
}

var (
	allNamespacesRE = regexp.MustCompile(`(^|[\s;&|(])(-A|--all-namespaces(=\S*)?)($|[\s;&|)])`)
	namespaceArgRE  = regexp.MustCompile(`(?:^|[\s;&|(])(?:-n|--namespace)(?:[=\s]+)["']?([A-Za-z0-9.\-_$\{\}"']*)`)
	jsonNamespaceRE = regexp.MustCompile(`(?:^|[\s;&|(])-n[a-z0-9][a-z0-9.\-]*`)
)

// foreignFix says why a howToFix leaves ns, "" when it does not. A script that names another
// namespace with -n/--namespace, or reads all of them with -A/--all-namespaces, is foreign; so is
// an applyAction with another namespace, or none (a cluster-scoped write).
func foreignFix(fix map[string]any, ns string) string {
	if a, ok := fix[howToFixAction].(map[string]any); ok && a["namespace"] != ns {
		return "applyAction targets namespace " + asStr(a["namespace"])
	}
	for _, name := range append(append([]string{}, howToFixScripts...), howToFixRollback) {
		script := asStr(fix[name])
		if allNamespacesRE.MatchString(script) {
			return name + " reads all namespaces"
		}
		for _, m := range namespaceArgRE.FindAllStringSubmatch(script, -1) {
			if strings.Trim(m[1], `"'`) != ns {
				return name + " names namespace " + strings.Trim(m[1], `"'`)
			}
		}
		if jsonNamespaceRE.MatchString(script) {
			return name + " names a namespace by a joined -n flag"
		}
	}
	return ""
}
