package control

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"bimeron/internal/windowsnet"
)

func TestWindowsNetworkReadScript(t *testing.T) {
	for _, tc := range []struct {
		name, dns, local, routes, expected string
	}{
		{"empty", "", "", "", `{"effective_dns":"other","local_dns_rule":"absent","routes4":0,"routes6":0}`},
		{"mixed facts", `[pscustomobject]@{Namespace=@('.');NameServers='198.18.0.2'}`, `throw 'denied'`,
			`if ($AddressFamily -eq 'IPv6') { throw 'denied' }; [pscustomobject]@{DestinationPrefix='128.0.0.0/1'}; [pscustomobject]@{DestinationPrefix='0.0.0.0/0'}`,
			`{"effective_dns":"tunnel","local_dns_rule":"unknown","routes4":1,"routes6":null}`},
		{"local only", `throw 'denied'`, `[pscustomobject]@{Comment='BimeronCore:fixture'}`, "",
			`{"effective_dns":"unknown","local_dns_rule":"present","routes4":0,"routes6":0}`},
		{"multiple resolvers", `[pscustomobject]@{Namespace='.';NameServers='198.18.0.2,127.0.0.2'}`, "", "",
			`{"effective_dns":"ambiguous","local_dns_rule":"absent","routes4":0,"routes6":0}`},
		{"scoped", `[pscustomobject]@{Namespace='.example.invalid';NameServers='198.18.0.2'}`, "", "",
			`{"effective_dns":"ambiguous","local_dns_rule":"absent","routes4":0,"routes6":0}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			fixture := "function Get-DnsClientNrptPolicy { param([switch]$Effective) " + tc.dns + " }\n" +
				"function Get-DnsClientNrptRule { " + tc.local + " }\n" +
				"function Get-NetRoute { param($PolicyStore, $AddressFamily) " + tc.routes + " }\n"
			cmd, err := windowsnet.PowerShellCommand(ctx, fixture+windowsNetworkReadScript)
			if err != nil {
				t.Fatal(err)
			}
			out, err := cmd.Output()
			if err != nil {
				t.Fatal(err)
			}
			got := decodeWindowsNetworkFacts(append(out, []byte(`{"effective_dns":`)...))
			var expected windowsNetworkObservation
			expected.ProtectionFilters = "unknown"
			if err := json.Unmarshal([]byte(tc.expected), &expected); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, expected) {
				t.Fatalf("expected %s, got %s", tc.expected, out)
			}
		})
	}
}
