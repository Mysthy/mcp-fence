package broker

import (
	"testing"

	"mcp-fence/internal/config"
	"mcp-fence/internal/policy"
)

func TestMapPolicyConfigAllowValues(t *testing.T) {
	got := mapPolicyConfig(config.Policy{AllowValues: []config.AllowValue{{Tool: "fs__read_file", Key: "path", Value: "a/[id].js"}}})
	want := policy.AllowValue{Tool: "fs__read_file", Key: "path", Value: "a/[id].js"}
	if len(got.AllowValues) != 1 || got.AllowValues[0] != want {
		t.Fatalf("AllowValues = %+v", got.AllowValues)
	}
}
