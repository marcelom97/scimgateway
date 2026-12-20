package scimtest

import (
	"testing"

	"github.com/marcelom97/scimgateway/plugin"
)

func TestMemoryPluginKeepsTheContract(t *testing.T) {
	TestPlugin(t, func(t *testing.T) plugin.Plugin { return NewMemoryPlugin("memory") })
}

// The known failures stay current: one that starts to pass must be removed
// from KnownClientFailures
func TestKnownClientFailuresStillFail(t *testing.T) {
	for name := range KnownClientFailures {
		r := &fixtureRunner{t: t, h: gatewayFor(t, NewMemoryPlugin("c")), prefix: "/c"}
		if len(r.run(name, map[string]string{})) == 0 {
			t.Errorf("%s passes now; remove it from KnownClientFailures", name)
		}
	}
}
