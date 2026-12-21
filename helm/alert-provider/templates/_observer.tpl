{{/*
Refuses an observer.extraRules entry that could hand back what the default role leaves out. It
judges what a rule COVERS under RBAC semantics (a wildcard group or resource, a wildcard
subresource or a wildcard resource with a named subresource), not how it is spelled. observer.allowSensitiveRules renders
every entry as written.
*/}}
{{- define "alert-provider.observerGuard" -}}
{{- $problems := list -}}
{{- $readOnly := list "get" "list" "watch" -}}
{{- $secretForms := list "secrets" "secrets/*" "*" "*/*" -}}
{{- $sessionForms := list "*" "*/*" "pods/exec" "pods/attach" "pods/portforward" "pods/proxy" "services/proxy" "nodes/proxy" "serviceaccounts/token" "*/exec" "*/attach" "*/portforward" "*/proxy" "*/token" "pods/*" "services/*" "nodes/*" "serviceaccounts/*" -}}
{{- range $i, $r := .Values.observer.extraRules -}}
{{- $groups := default (list) $r.apiGroups -}}
{{- $resources := default (list) $r.resources -}}
{{- $verbs := default (list) $r.verbs -}}
{{- $urls := default (list) $r.nonResourceURLs -}}
{{- $coreish := or (has "" $groups) (has "*" $groups) -}}
{{- if not $verbs -}}{{- $problems = append $problems (printf "extraRules[%d] has no verbs" $i) -}}{{- end -}}
{{- if and (not $resources) (not $urls) -}}{{- $problems = append $problems (printf "extraRules[%d] names no resources and no nonResourceURLs (an empty rule)" $i) -}}{{- end -}}
{{- if and $resources (not $groups) -}}{{- $problems = append $problems (printf "extraRules[%d] names resources but no apiGroups" $i) -}}{{- end -}}
{{- if has "*" $groups -}}{{- $problems = append $problems (printf "extraRules[%d] covers every API group (apiGroups \"*\")" $i) -}}{{- end -}}
{{- range $urls -}}{{- if and (hasSuffix "*" .) (has (trimSuffix "*" .) (list "" "/")) -}}{{- $problems = append $problems (printf "extraRules[%d] covers every non-resource URL (%q)" $i .) -}}{{- end -}}{{- end -}}
{{- if $r.resourceNames -}}{{- $problems = append $problems (printf "extraRules[%d] is limited by resourceNames" $i) -}}{{- end -}}
{{- range $verbs -}}{{- if not (has . $readOnly) -}}{{- $problems = append $problems (printf "extraRules[%d] grants the verb %q, and this identity is read-only (get, list, watch)" $i .) -}}{{- end -}}{{- end -}}
{{- if $coreish -}}
{{- if has "" $groups -}}{{- if has "*" $resources -}}{{- $problems = append $problems (printf "extraRules[%d] covers every resource of the core group" $i) -}}{{- end -}}{{- end -}}
{{- range $resources -}}
{{- if has . $secretForms -}}{{- $problems = append $problems (printf "extraRules[%d] covers secrets (resource %q)" $i .) -}}{{- end -}}
{{- if has . $sessionForms -}}{{- $problems = append $problems (printf "extraRules[%d] covers a session, proxy or token subresource (resource %q)" $i .) -}}{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if $problems -}}
{{- fail (printf "observer.extraRules refused: %s. Set observer.allowSensitiveRules=true if this is intended." (join "; " $problems)) -}}
{{- end -}}
{{- end -}}
