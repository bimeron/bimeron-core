package xrayjson

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestCheckGraph(t *testing.T) {
	const input = `{"dns":{"servers":["https://example.test/dns-query"]},"outbounds":[{"protocol":"vless","tag":"pool-a"},{"protocol":"vless","tag":"pool-b"},{"protocol":"blackhole","tag":"block"}],"routing":{"rules":[{"outboundTag":"block"},{"balancerTag":"auto"}],"balancers":[{"tag":"auto","selector":["pool-"],"fallbackTag":"pool-a","strategy":{"type":"leastLoad"}}]},"burstObservatory":{"subjectSelector":["pool-"]}}`
	for _, tc := range []struct{ old, new, code, path string }{
		{"", "", "", ""},
		{`"fallbackTag":"pool-a"`, `"fallbackTag":"absent"`, "unresolved_outbound_tag", "/routing/balancers"},
		{`"balancerTag":"auto"`, `"balancerTag":"absent"`, "unresolved_outbound_tag", "/routing/rules"},
		{`"subjectSelector":["pool-"]`, `"subjectSelector":["absent"]`, "unresolved_outbound_tag", "/burstObservatory/subjectSelector"},
		{`"protocol":"vless"`, `"protocol":"wireguard"`, "unsupported_xray_feature", "/outbounds"},
	} {
		raw := json.RawMessage(strings.Replace(input, tc.old, tc.new, 1))
		got := CheckGraph(raw)
		if tc.code == "" {
			if got != nil {
				t.Fatalf("graph rejected: %+v", got)
			}
		} else if got == nil || got.Code != tc.code || got.Path != tc.path {
			t.Fatalf("got %+v, want %s %s", got, tc.code, tc.path)
		}
	}
}
