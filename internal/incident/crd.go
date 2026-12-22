package incident

import (
	"context"
	"fmt"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// IncidentCRDName is the CustomResourceDefinition of the Incident kind (incident-controller's chart
// ships it).
const IncidentCRDName = "incidents.observability.krateo.io"

var crdGVK = schema.GroupVersionKind{Group: "apiextensions.k8s.io", Version: "v1", Kind: "CustomResourceDefinition"}

// NewResolutionReader reads the Incident CRD with reader (uncached; the chart grants get on this one
// CRD by name).
func NewResolutionReader(reader client.Reader) ResolutionReader { return crdReader{reader} }

type crdReader struct{ reader client.Reader }

// ResolutionBy is the enum of status.resolution.by in the CRD's storage version, nil when it has
// none.
func (c crdReader) ResolutionBy(ctx context.Context) ([]string, error) {
	u := &unstructured.Unstructured{}
	u.SetGroupVersionKind(crdGVK)
	if err := c.reader.Get(ctx, types.NamespacedName{Name: IncidentCRDName}, u); err != nil {
		return nil, err
	}
	versions, _, err := unstructured.NestedSlice(u.Object, "spec", "versions")
	if err != nil {
		return nil, err
	}
	for _, v := range versions {
		m, _ := v.(map[string]any)
		if storage, _ := m["storage"].(bool); !storage {
			continue
		}
		raw, found, err := unstructured.NestedSlice(m, "schema", "openAPIV3Schema", "properties", "status", "properties", "resolution", "properties", "by", "enum")
		if err != nil || !found {
			return nil, err
		}
		var out []string
		for _, e := range raw {
			s, ok := e.(string)
			if !ok {
				return nil, fmt.Errorf("status.resolution.by enum holds a %T", e)
			}
			out = append(out, s)
		}
		return out, nil
	}
	return nil, fmt.Errorf("the CRD %s has no storage version", IncidentCRDName)
}
